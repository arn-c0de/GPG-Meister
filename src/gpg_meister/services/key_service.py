"""Key lifecycle service.

Sits between the UI layer and `gpg_service`, adding:
- Audit-log hooks for every state-changing operation.
- Input validation that mirrors the security expectations of the UI.
- Conflict detection for imports (does the local keyring already have this key?).
"""

from __future__ import annotations

from collections.abc import Callable, Collection, Iterable
from dataclasses import dataclass
from enum import StrEnum

from gpg_meister.models.key_info import KeyAlgorithm, KeyInfo
from gpg_meister.security.secure_bytes import SecureBytes
from gpg_meister.services.errors import GPGKeyNotFoundError, ServiceError
from gpg_meister.services.gpg_service import GPGService
from gpg_meister.services.key_unlock_service import KeyUnlockService
from gpg_meister.services.validation import validate_fingerprint
from gpg_meister.storage.audit_log import (
    OUTCOME_FAILED,
    OUTCOME_OK,
    OUTCOME_WARNING,
    AuditLog,
)
from gpg_meister.storage.metadata_store import MetadataStore

MAX_PUBLIC_KEY_IMPORT_BYTES = 2 * 1024 * 1024
MAX_PUBLIC_KEY_IMPORT_COUNT = 32
PUBLIC_KEY_BLOCK = "-----BEGIN PGP PUBLIC KEY BLOCK-----"
PRIVATE_KEY_BLOCK = "-----BEGIN PGP PRIVATE KEY BLOCK-----"
SECRET_KEY_BLOCK = "-----BEGIN PGP SECRET KEY BLOCK-----"  # noqa: S105


class ImportConflict(StrEnum):
    NEW = "new"
    ALREADY_PRESENT = "already_present"
    ALREADY_HAS_PRIVATE = "already_has_private"


@dataclass(frozen=True)
class ImportPlanEntry:
    fingerprint: str
    user_ids: tuple[str, ...]
    has_private_key: bool
    conflict: ImportConflict


class KeyService:
    def __init__(
        self,
        *,
        gpg: GPGService,
        audit: AuditLog,
        metadata: MetadataStore | None = None,
        unlock: KeyUnlockService | None = None,
    ) -> None:
        self._gpg = gpg
        self._audit = audit
        self._metadata = metadata
        # Absent when no FIDO stack is available; the token-backed paths then
        # simply do not offer themselves, rather than failing at the last step.
        self._unlock = unlock

    @property
    def supports_token_unlock(self) -> bool:
        return self._unlock is not None

    # ------------------------------------------------------------------ listing

    def list_keys(self) -> list[KeyInfo]:
        keys = self._gpg.list_keys(secret=False)
        if self._metadata is None:
            return keys

        metadata_rows = {
            str(row["fingerprint"]): row
            for row in self._metadata.list_keys()
        }
        return [self._merge_key_metadata(key, metadata_rows.get(key.fingerprint)) for key in keys]

    def find(self, fingerprint: str) -> KeyInfo:
        key = self._gpg.find_key(fingerprint)
        if self._metadata is None:
            return key
        return self._merge_key_metadata(key, self._metadata.get_key(key.fingerprint))

    def update_context(
        self,
        fingerprint: str,
        *,
        label: str | None = None,
        purpose: str | None = None,
        platform: str | None = None,
        notes: str | None = None,
    ) -> KeyInfo:
        fp = validate_fingerprint(fingerprint)
        # Ensure the key exists in the keyring before persisting user context.
        self._gpg.find_key(fp)
        if self._metadata is None:
            return self.find(fp)
        self._metadata.upsert_key(
            fp,
            label=label,
            purpose=purpose,
            platform=platform,
            notes=notes,
        )
        return self.find(fp)

    # ----------------------------------------------------------------- mutation

    def create(
        self,
        *,
        name: str,
        email: str,
        algorithm: KeyAlgorithm,
        length: int,
        expiry: str,
        passphrase: SecureBytes,
        label: str | None = None,
        purpose: str | None = None,
        platform: str | None = None,
        notes: str | None = None,
    ) -> KeyInfo:
        try:
            fp = self._gpg.generate_key(
                name=name,
                email=email,
                algorithm=algorithm,
                length=length,
                expiry=expiry,
                passphrase=passphrase,
            )
        except Exception as exc:
            self._audit.emit(
                "key_generated",
                outcome=OUTCOME_FAILED,
                algorithm=algorithm.value,
                reason=type(exc).__name__,
            )
            raise
        self._audit.emit(
            "key_generated",
            outcome=OUTCOME_OK,
            fingerprint=fp,
            algorithm=algorithm.value,
            length=length,
        )
        return self._record_new_key(
            fp, label=label, purpose=purpose, platform=platform, notes=notes
        )

    def create_with_token(
        self,
        *,
        name: str,
        email: str,
        algorithm: KeyAlgorithm,
        length: int,
        expiry: str,
        pin: SecureBytes,
        emergency_passphrase: SecureBytes | None,
        on_touch: Callable[[], None] = lambda: None,
        label: str | None = None,
        purpose: str | None = None,
        platform: str | None = None,
        notes: str | None = None,
    ) -> KeyInfo:
        """Create a key whose passphrase is held by a hardware token.

        The passphrase is generated and never shown: the token reproduces it on
        demand, and ``emergency_passphrase`` — when given — is the only other
        way back to it.
        """
        if self._unlock is None:
            raise ServiceError("hardware-token unlock is not available")
        try:
            fp = self._unlock.create_key_with_token(
                name=name,
                email=email,
                algorithm=algorithm,
                length=length,
                expiry=expiry,
                pin=pin,
                emergency_passphrase=emergency_passphrase,
                on_touch=on_touch,
            )
        except Exception as exc:
            self._audit.emit(
                "key_generated",
                outcome=OUTCOME_FAILED,
                algorithm=algorithm.value,
                reason=type(exc).__name__,
            )
            raise
        self._audit.emit(
            "key_generated",
            outcome=OUTCOME_OK,
            fingerprint=fp,
            algorithm=algorithm.value,
            length=length,
            unlock="token",
        )
        return self._record_new_key(
            fp, label=label, purpose=purpose, platform=platform, notes=notes
        )

    def _record_new_key(
        self,
        fp: str,
        *,
        label: str | None,
        purpose: str | None,
        platform: str | None,
        notes: str | None,
    ) -> KeyInfo:
        if self._metadata is not None and any(
            value is not None and value.strip()
            for value in (label, purpose, platform, notes)
        ):
            self._metadata.upsert_key(
                fp,
                label=label,
                purpose=purpose,
                platform=platform,
                notes=notes,
            )
        return self.find(fp)

    def delete(
        self,
        fingerprint: str,
        *,
        including_secret: bool,
        passphrase: SecureBytes | None = None,
    ) -> None:
        fp = validate_fingerprint(fingerprint)
        try:
            self._gpg.delete_key(
                fp,
                including_secret=including_secret,
                passphrase=passphrase,
            )
        except Exception as exc:
            self._audit.emit(
                "key_deleted",
                outcome=OUTCOME_FAILED,
                fingerprint=fp,
                reason=type(exc).__name__,
            )
            raise
        self._audit.emit(
            "key_deleted",
            outcome=OUTCOME_OK,
            fingerprint=fp,
            including_secret=including_secret,
        )
        if self._metadata is not None:
            self._metadata.delete_key(fp)
        if self._unlock is not None and including_secret:
            # The unlock slots describe a secret key that no longer exists.
            # Only dropped when the secret half went: deleting just the public
            # key leaves the private one usable elsewhere, and with it the
            # passphrase those slots hold.
            self._unlock.forget_key(fp)

    # -------------------------------------------------------------------- import

    def plan_import(self, armored: str) -> tuple[ImportPlanEntry, ...]:
        """Dry-run analysis of an armored block: which keys does it carry and how
        does each compare to the existing keyring?

        The production path extracts fingerprints with `gpg --show-keys` and
        computes the conflict label without touching the keyring.
        """
        armored = _validate_public_import_blob(armored)
        # Quick pre-check: count key block headers before letting GPG parse the blob.
        # A full scan_keys_mem on a large multi-key blob is O(n) GPG work; reject
        # obvious over-sized batches here to prevent exhaustive pre-parse DoS.
        header_count = armored.count(PUBLIC_KEY_BLOCK)
        if header_count > MAX_PUBLIC_KEY_IMPORT_COUNT:
            raise ValueError("too many keys in one import batch")
        rows = self._gpg.scan_keys(armored)
        existing_pub = {k.fingerprint for k in self.list_keys()}
        existing_secret = {
            k.fingerprint
            for k in self._gpg.list_keys(secret=True)
        }

        entries: list[ImportPlanEntry] = []
        for row in rows:
            fp = str(row.get("fingerprint", "")).upper()
            if not fp:
                continue
            uids = tuple(row.get("uids", []))
            has_priv = "sec" in str(row.get("type", ""))
            if fp in existing_secret:
                conflict = ImportConflict.ALREADY_HAS_PRIVATE
            elif fp in existing_pub:
                conflict = ImportConflict.ALREADY_PRESENT
            else:
                conflict = ImportConflict.NEW
            entries.append(
                ImportPlanEntry(
                    fingerprint=fp,
                    user_ids=uids,
                    has_private_key=has_priv,
                    conflict=conflict,
                )
            )
        if len(entries) > MAX_PUBLIC_KEY_IMPORT_COUNT:
            raise ValueError("too many keys in one import batch")
        return tuple(entries)

    def import_armored(self, armored: str) -> list[str]:
        armored = _validate_public_import_blob(armored)
        planned_fingerprints = {entry.fingerprint for entry in self.plan_import(armored)}
        existing = {key.fingerprint for key in self._gpg.list_keys()}
        try:
            fps = self._gpg.import_key(armored)
        except Exception as exc:
            self._audit.emit(
                "key_imported",
                outcome=OUTCOME_FAILED,
                reason=type(exc).__name__,
            )
            raise
        retained_fps: list[str] = []
        for fp in fps:
            if fp in planned_fingerprints:
                retained_fps.append(fp)
                self._audit.emit("key_imported", outcome=OUTCOME_OK, fingerprint=fp)
                continue
            remove_smuggled_key(
                self._gpg, self._audit, fp, including_secret=False, existing=existing
            )
        return retained_fps

    # ------------------------------------------------------------------- export

    def export_public(self, fingerprint: str) -> str:
        fp = validate_fingerprint(fingerprint)
        armored = self._gpg.export_public_key(fp)
        self._audit.emit("key_exported_public", outcome=OUTCOME_OK, fingerprint=fp)
        return armored

    def export_private(self, fingerprint: str, passphrase: SecureBytes) -> str:
        fp = validate_fingerprint(fingerprint)
        try:
            armored = self._gpg.export_private_key(fp, passphrase)
        except Exception as exc:
            self._audit.emit(
                "key_exported_private",
                outcome=OUTCOME_FAILED,
                fingerprint=fp,
                reason=type(exc).__name__,
            )
            raise
        self._audit.emit(
            "key_exported_private",
            outcome=OUTCOME_OK,
            fingerprint=fp,
        )
        return armored

    # ---------------------------------------------------------------- helpers

    def collect_user_ids(self, fingerprints: Iterable[str]) -> dict[str, tuple[str, ...]]:
        """Map each fingerprint to its user IDs. Useful for the recipient panel
        (planv2.md §14.2). Raises if any fingerprint is unknown."""
        result: dict[str, tuple[str, ...]] = {}
        for fp in fingerprints:
            try:
                info = self.find(fp)
            except GPGKeyNotFoundError as exc:
                raise GPGKeyNotFoundError(str(exc)) from exc
            result[info.fingerprint] = info.user_ids
        return result

    def set_favorite(self, fingerprint: str, favorite: bool) -> None:
        fp = validate_fingerprint(fingerprint)
        if self._metadata is None:
            return
        self._metadata.upsert_key(fp)
        self._metadata.set_favorite(fp, favorite)

    def _merge_key_metadata(
        self,
        key: KeyInfo,
        row: dict[str, str | None] | None,
    ) -> KeyInfo:
        if row is None:
            return key
        return key.model_copy(update={
            "label": row.get("label") or "",
            "purpose": row.get("purpose") or "",
            "platform": row.get("platform") or "",
            "notes": row.get("notes") or "",
            "is_favorite": bool(row.get("favorite")),
        })


def remove_smuggled_key(
    gpg: GPGService,
    audit: AuditLog,
    fingerprint: str,
    *,
    including_secret: bool,
    existing: Collection[str],
) -> None:
    """Delete a key that ``gpg --import`` pulled in but the user never selected.

    A malicious armored blob can bundle extra keys alongside the requested one;
    this removes each unexpected fingerprint and records the outcome. A WARNING
    audit event marks a successful removal; a deletion failure is logged FAILED
    and re-raised as a ``ServiceError`` so a smuggled key never lingers silently.
    Shared by :meth:`KeyService.import_armored` and ``VaultService.import_keys``.

    ``existing`` names the keys that belong in the keyring regardless of this
    blob. They are never deleted: otherwise bundling someone's own key into a
    blob would be a way to destroy it, private half included.
    """
    if fingerprint in existing:
        audit.emit(
            "key_imported",
            outcome=OUTCOME_WARNING,
            fingerprint=fingerprint,
            reason="unrequested_key_already_present",
        )
        return
    try:
        gpg.delete_key(fingerprint, including_secret=including_secret)
        audit.emit(
            "key_imported",
            outcome=OUTCOME_WARNING,
            fingerprint=fingerprint,
            reason="smuggled_key_removed",
        )
    except Exception as exc:
        audit.emit(
            "key_imported",
            outcome=OUTCOME_FAILED,
            fingerprint=fingerprint,
            reason=f"smuggled_key_deletion_failed:{type(exc).__name__}",
        )
        raise ServiceError(
            f"Smuggled key {fingerprint[-16:]} could not be removed from keyring"
        ) from exc


def _validate_public_import_blob(armored: str) -> str:
    blob = armored.strip()
    if not blob:
        raise ValueError("no key data entered")
    if len(blob.encode("utf-8")) > MAX_PUBLIC_KEY_IMPORT_BYTES:
        raise ValueError("public key import is too large")
    if "\x00" in blob:
        raise ValueError("binary key data is not accepted in the public-key dialog")
    if PRIVATE_KEY_BLOCK in blob or SECRET_KEY_BLOCK in blob:
        raise ValueError("private-key material cannot be imported in the public-key dialog")
    if PUBLIC_KEY_BLOCK not in blob:
        raise ValueError("expected an armored public key block")
    if blob.count(PUBLIC_KEY_BLOCK) > MAX_PUBLIC_KEY_IMPORT_COUNT:
        raise ValueError("too many keys in one import batch")
    return blob
