"""SQLite metadata store for key labels, vault records, and app preferences.

Uses only the built-in sqlite3 module. No ORM. No private keys, passphrases,
or decrypted content are stored here (planv2.md §4.7).

All timestamps are stored as UTC ISO 8601 strings.
"""

from __future__ import annotations

import sqlite3
import sys
import threading
from collections.abc import Generator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path

from pydantic import ValidationError

from gpg_meister.models.key_info import normalise_fingerprint
from gpg_meister.models.key_unlock import MAX_KEY_UNLOCK_SLOTS, KeyUnlockSlot
from gpg_meister.storage.permissions import _fchmod_nofollow, ensure_dir, reject_symlink


class MetadataStoreError(Exception):
    """Raised on schema or constraint violations."""


def _utc_now() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


_SCHEMA = """
PRAGMA journal_mode=WAL;
PRAGMA busy_timeout=5000;
PRAGMA foreign_keys=ON;

CREATE TABLE IF NOT EXISTS key_metadata (
    fingerprint         TEXT PRIMARY KEY,
    label               TEXT NOT NULL DEFAULT '',
    purpose             TEXT NOT NULL DEFAULT '',
    platform            TEXT NOT NULL DEFAULT '',
    notes               TEXT NOT NULL DEFAULT '',
    favorite            INTEGER NOT NULL DEFAULT 0,
    import_timestamp    TEXT NOT NULL,
    last_used_timestamp TEXT
);

CREATE TABLE IF NOT EXISTS vault_record (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    filename            TEXT NOT NULL,
    creation_timestamp  TEXT NOT NULL,
    key_count           INTEGER NOT NULL DEFAULT 0,
    description         TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS app_preferences (
    key     TEXT PRIMARY KEY,
    value   TEXT NOT NULL
);

-- How a key's passphrase can be recovered: one row per unlock method, each
-- holding an AEAD-wrapped copy of the same secret (models/key_unlock.py).
-- Nothing here is a secret by itself, but it is irreplaceable: delete a key's
-- rows and the key is as locked as if its passphrase had been forgotten.
CREATE TABLE IF NOT EXISTS key_unlock_slot (
    id                 INTEGER PRIMARY KEY AUTOINCREMENT,
    fingerprint        TEXT NOT NULL,
    slot_type          TEXT NOT NULL,
    slot_json          TEXT NOT NULL,
    creation_timestamp TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_key_unlock_slot_fpr ON key_unlock_slot(fingerprint);
"""


class MetadataStore:
    """Thin wrapper over a SQLite database file.

    Open with a context manager or keep alive for the process lifetime. Concurrent
    access from multiple threads is safe; WAL mode allows one writer + many readers.
    """

    def __init__(self, path: Path) -> None:
        ensure_dir(path.parent, mode=0o700)
        # reject_symlink guards the path before connect; sqlite3.connect cannot
        # accept a pre-opened fd, so there is an unavoidable (tiny) TOCTOU window
        # between this lstat and the open. The 0700 parent directory is the real
        # mitigation — only the owner can place anything under it (L14).
        reject_symlink(path)
        self._path = path
        self._lock = threading.RLock()
        # No process-global umask juggling: that is not thread-safe (another
        # thread creating a file during the window would inherit 0o177). We
        # instead fchmod the db and every sidecar to 0o600 explicitly below.
        self._conn = sqlite3.connect(str(path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        if sys.platform != "win32":
            _fchmod_nofollow(path, 0o600)
        with self._lock, self._conn:
            self._conn.executescript(_SCHEMA)
            self._migrate_key_metadata()
        # Belt-and-suspenders: explicitly chmod any WAL/SHM files created during
        # schema setup in case the umask was not honoured by SQLite's internal open.
        if sys.platform != "win32":
            for sidecar in (path.parent / (path.name + "-wal"), path.parent / (path.name + "-shm")):
                if sidecar.exists():
                    _fchmod_nofollow(sidecar, 0o600)

    def _migrate_key_metadata(self) -> None:
        with self._lock:
            columns = {
                str(row["name"])
                for row in self._conn.execute("PRAGMA table_info(key_metadata)").fetchall()
            }
            for name in ("purpose", "platform", "notes"):
                if name not in columns:
                    self._conn.execute(
                        f"ALTER TABLE key_metadata ADD COLUMN {name} TEXT NOT NULL DEFAULT ''"
                    )
            if "favorite" not in columns:
                self._conn.execute(
                    "ALTER TABLE key_metadata ADD COLUMN favorite INTEGER NOT NULL DEFAULT 0"
                )

    @contextmanager
    def _tx(self) -> Generator[sqlite3.Connection, None, None]:
        with self._lock, self._conn:
            yield self._conn

    # ------------------------------------------------------------------
    # key_metadata
    # ------------------------------------------------------------------

    def upsert_key(
        self,
        fingerprint: str,
        *,
        label: str | None = None,
        purpose: str | None = None,
        platform: str | None = None,
        notes: str | None = None,
    ) -> None:
        """Insert or update a key metadata row."""
        with self._tx() as conn:
            conn.execute(
                "INSERT INTO key_metadata"
                " (fingerprint, label, purpose, platform, notes, import_timestamp)"
                " VALUES (?, ?, ?, ?, ?, ?)"
                " ON CONFLICT(fingerprint) DO UPDATE SET"
                " label = COALESCE(?, label),"
                " purpose = COALESCE(?, purpose),"
                " platform = COALESCE(?, platform),"
                " notes = COALESCE(?, notes)",
                (
                    fingerprint,
                    label or "",
                    purpose or "",
                    platform or "",
                    notes or "",
                    _utc_now(),
                    label,
                    purpose,
                    platform,
                    notes,
                ),
            )

    def touch_key(self, fingerprint: str) -> None:
        """Update last_used_timestamp to now."""
        with self._tx() as conn:
            conn.execute(
                "UPDATE key_metadata SET last_used_timestamp = ? WHERE fingerprint = ?",
                (_utc_now(), fingerprint),
            )

    def set_favorite(self, fingerprint: str, favorite: bool) -> None:
        with self._tx() as conn:
            conn.execute(
                "UPDATE key_metadata SET favorite = ? WHERE fingerprint = ?",
                (1 if favorite else 0, fingerprint),
            )

    def delete_key(self, fingerprint: str) -> None:
        with self._tx() as conn:
            conn.execute("DELETE FROM key_metadata WHERE fingerprint = ?", (fingerprint,))

    def get_key(self, fingerprint: str) -> dict[str, str | None] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM key_metadata WHERE fingerprint = ?", (fingerprint,)
            ).fetchone()
        return dict(row) if row else None

    def list_keys(self) -> list[dict[str, str | None]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM key_metadata ORDER BY import_timestamp DESC"
            ).fetchall()
        return [dict(r) for r in rows]

    # ------------------------------------------------------------------
    # vault_record
    # ------------------------------------------------------------------

    def add_vault_record(self, filename: str, *, key_count: int, description: str = "") -> int:
        """Insert a vault record and return its row id."""
        with self._tx() as conn:
            cursor = conn.execute(
                "INSERT INTO vault_record (filename, creation_timestamp, key_count, description)"
                " VALUES (?, ?, ?, ?)",
                (filename, _utc_now(), key_count, description),
            )
            return cursor.lastrowid  # type: ignore[return-value]

    def list_vault_records(self) -> list[dict[str, object]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM vault_record ORDER BY creation_timestamp DESC"
            ).fetchall()
        return [dict(r) for r in rows]

    def latest_vault_timestamp(self) -> str | None:
        """Return the creation_timestamp of the most recent vault record, or None."""
        with self._lock:
            row = self._conn.execute(
                "SELECT creation_timestamp FROM vault_record ORDER BY creation_timestamp DESC LIMIT 1"
            ).fetchone()
        return row["creation_timestamp"] if row else None

    # ------------------------------------------------------------------
    # key_unlock_slot
    # ------------------------------------------------------------------

    def add_unlock_slot(self, fingerprint: str, slot: KeyUnlockSlot) -> int:
        """Store one unlock method for a key and return its row id.

        The cap is enforced here rather than only in the UI: every slot is work
        the unlock path may have to try, and a store that grew without bound
        would turn a wrong passphrase into an arbitrarily long stall.
        """
        fpr = normalise_fingerprint(fingerprint)
        with self._tx() as conn:
            existing = conn.execute(
                "SELECT COUNT(*) AS n FROM key_unlock_slot WHERE fingerprint = ?", (fpr,)
            ).fetchone()["n"]
            if existing >= MAX_KEY_UNLOCK_SLOTS:
                raise MetadataStoreError(
                    f"a key cannot have more than {MAX_KEY_UNLOCK_SLOTS} unlock methods"
                )
            cursor = conn.execute(
                "INSERT INTO key_unlock_slot"
                " (fingerprint, slot_type, slot_json, creation_timestamp)"
                " VALUES (?, ?, ?, ?)",
                (fpr, slot.type.value, slot.model_dump_json(), _utc_now()),
            )
            return cursor.lastrowid  # type: ignore[return-value]

    def unlock_slots(self, fingerprint: str) -> list[tuple[int, KeyUnlockSlot]]:
        """Every stored unlock method for a key, oldest first.

        A row that no longer parses is skipped rather than raised: one corrupted
        slot must not make the remaining, working unlock methods unreachable.
        """
        fpr = normalise_fingerprint(fingerprint)
        with self._lock:
            rows = self._conn.execute(
                "SELECT id, slot_json FROM key_unlock_slot WHERE fingerprint = ? ORDER BY id",
                (fpr,),
            ).fetchall()
        slots: list[tuple[int, KeyUnlockSlot]] = []
        for row in rows:
            try:
                slots.append((int(row["id"]), KeyUnlockSlot.model_validate_json(row["slot_json"])))
            except ValidationError:
                continue
        return slots

    def has_unlock_slots(self, fingerprint: str) -> bool:
        with self._lock:
            row = self._conn.execute(
                "SELECT 1 FROM key_unlock_slot WHERE fingerprint = ? LIMIT 1",
                (normalise_fingerprint(fingerprint),),
            ).fetchone()
        return row is not None

    def unlock_fingerprints(self) -> list[str]:
        """Fingerprints of every key that has at least one stored unlock method."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT DISTINCT fingerprint FROM key_unlock_slot ORDER BY fingerprint"
            ).fetchall()
        return [str(row["fingerprint"]) for row in rows]

    def delete_unlock_slot(self, slot_id: int) -> None:
        with self._tx() as conn:
            conn.execute("DELETE FROM key_unlock_slot WHERE id = ?", (slot_id,))

    def delete_unlock_slots(self, fingerprint: str) -> None:
        """Drop every unlock method for a key — used when the key itself goes."""
        with self._tx() as conn:
            conn.execute(
                "DELETE FROM key_unlock_slot WHERE fingerprint = ?",
                (normalise_fingerprint(fingerprint),),
            )

    # ------------------------------------------------------------------
    # app_preferences
    # ------------------------------------------------------------------

    def set_preference(self, key: str, value: str) -> None:
        with self._tx() as conn:
            conn.execute(
                "INSERT INTO app_preferences (key, value) VALUES (?, ?)"
                " ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (key, value),
            )

    def get_preference(self, key: str, default: str | None = None) -> str | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT value FROM app_preferences WHERE key = ?", (key,)
            ).fetchone()
        return row["value"] if row else default

    def delete_preference(self, key: str) -> None:
        with self._tx() as conn:
            conn.execute("DELETE FROM app_preferences WHERE key = ?", (key,))

    # ------------------------------------------------------------------
    # lifecycle
    # ------------------------------------------------------------------

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def __enter__(self) -> MetadataStore:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()
