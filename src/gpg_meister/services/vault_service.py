"""Vault orchestration (planv2.md §4.6).

Composes:
- `gpg_service` to export and import key material,
- `security.kdf` to derive a vault key from a passphrase,
- `security.aead` to encrypt/decrypt the manifest with AAD-bound header bytes,
- `security.vault_format` to pack/unpack the binary frame,
- `storage.atomic_write` for crash-safe writes,
- `storage.file_lock` to serialise concurrent vault writers,
- `storage.audit_log` to record every key-export and vault-creation event.

Nothing in this module ever writes plaintext key material to disk.
"""

from __future__ import annotations

import contextlib
import hashlib
import hmac
import os
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from gpg_meister import __version__ as APP_VERSION
from gpg_meister.models.kdf_params import (
    KDFParams,
    high_memory_params,
)
from gpg_meister.models.key_info import KeyInfo
from gpg_meister.models.vault import (
    MAX_VAULT_SLOT_LABEL_LENGTH,
    NONCE_LEN,
    CipherAlgorithm,
    VaultHeader,
    VaultKeyEntry,
    VaultKeySlot,
    VaultManifest,
    VaultSlotType,
)
from gpg_meister.security.aead import decrypt as aead_decrypt
from gpg_meister.security.errors import DecryptionError, VaultFormatError
from gpg_meister.security.kdf import derive_key
from gpg_meister.security.secure_bytes import (
    SecureBytes,
    _zero_bytes_object,
    zero_mutable_buffer,
)
from gpg_meister.security.vault_format import (
    HEADER_OFFSET,
    LENGTH_FIELD,
    MAX_CIPHERTEXT_SIZE,
    MAX_HEADER_SIZE,
    UnpackedFrame,
)
from gpg_meister.security.vault_format import unpack as vault_unpack
from gpg_meister.security.vault_keyslots import (
    file_key_from_bytes,
    openpgp_slot,
)
from gpg_meister.security.vault_payload import (
    CollectedEntry,
    KeySlice,
    deserialise_segmented_payload,
    serialise_segmented_payload,
)
from gpg_meister.services.errors import (
    GPGCardError,
    GPGCardPinError,
    GPGKeyNotFoundError,
    GPGPassphraseError,
    GPGProcessError,
    VaultChecksumMismatchError,
    VaultServiceError,
)
from gpg_meister.services.gpg_service import GPGService
from gpg_meister.services.key_service import remove_smuggled_key
from gpg_meister.services.key_unlock_service import KeyUnlockService, run_with_passphrase
from gpg_meister.services.validation import validate_fingerprint
from gpg_meister.services.vault_crypto import (
    encrypt_payload,
    encrypt_payload_with_slots,
    unwrap_passphrase_slot,
    validate_import_kdf,
)
from gpg_meister.storage.atomic_write import atomic_write_bytes
from gpg_meister.storage.audit_log import (
    OUTCOME_FAILED,
    OUTCOME_OK,
    AuditLog,
    audit_failure,
)
from gpg_meister.storage.file_lock import FileLock, FileLockTimeoutError
from gpg_meister.storage.metadata_store import MetadataStore
from gpg_meister.storage.permissions import ensure_dir, reject_symlink

MAX_VAULT_FRAME_SIZE = HEADER_OFFSET + MAX_HEADER_SIZE + LENGTH_FIELD + MAX_CIPHERTEXT_SIZE


@dataclass(frozen=True)
class VaultDescriptor:
    """High-level vault metadata returned to the UI."""

    path: Path
    sha256: str
    key_count: int


@dataclass(frozen=True)
class VaultPreview:
    """Read-only preview of a vault's contents (for the import wizard, §14.4)."""

    path: Path
    created_at: datetime
    app_version: str
    description: str
    keys: tuple[VaultKeyEntry, ...]


@dataclass(frozen=True)
class VaultUnlockSlot:
    """One advertised unlock method of a vault file."""

    fingerprint: str
    label: str


@dataclass(frozen=True)
class VaultUnlockInfo:
    """Which credentials open a vault — readable without decrypting anything."""

    version: int
    accepts_passphrase: bool
    smartcard_slots: tuple[VaultUnlockSlot, ...] = ()

    @property
    def accepts_smartcard(self) -> bool:
        return bool(self.smartcard_slots)


@dataclass
class _OpenedVault:
    manifest: VaultManifest
    src_path: Path
    plaintext: bytearray
    key_slices: dict[str, KeySlice]

    def key_material(self, fingerprint: str) -> memoryview:
        key_slice = self.key_slices[fingerprint]
        start, end = (
            (key_slice.private_start, key_slice.private_end)
            if key_slice.private_end > key_slice.private_start
            else (key_slice.public_start, key_slice.public_end)
        )
        return memoryview(self.plaintext)[start:end]

    def close(self) -> None:
        if self.plaintext:
            view = memoryview(self.plaintext)
            try:
                zero_mutable_buffer(view)
            finally:
                view.release()


def _utc_now() -> datetime:
    return datetime.now(UTC)


def _acquire_write_lock(target_path: Path) -> FileLock:
    try:
        lock = FileLock(target_path, exclusive=True, timeout=5.0)
        lock.acquire()
        return lock
    except FileLockTimeoutError as exc:
        raise VaultServiceError(f"another process is writing to {target_path}") from exc


def _unlock_slot_label(key: KeyInfo) -> str:
    """Human label stored with an OpenPGP slot, e.g. ``YubiKey 12345678 · Alice``."""
    return f"{key.storage_label} · {key.primary_user_id}"[:MAX_VAULT_SLOT_LABEL_LENGTH]


def _write_vault_files(target_path: Path, frame: bytes) -> str:
    """Atomically write the vault frame and its SHA-256 sidecar; return the digest."""
    atomic_write_bytes(target_path, frame, mode=0o600)
    sha = hashlib.sha256(frame).hexdigest()
    atomic_write_bytes(
        target_path.with_name(target_path.name + ".sha256"),
        f"{sha}  {target_path.name}\n".encode(),
        mode=0o600,
    )
    return sha


def _read_vault_bytes(src: Path) -> bytes:
    # Read-only media cannot hold a lock file. Reading without one is safe: vaults
    # are replaced atomically, so the open file is always a complete one.
    lock = (
        FileLock(src, exclusive=False, timeout=5.0)
        if os.access(src.parent, os.W_OK)
        else contextlib.nullcontext()
    )
    with lock, src.open("rb") as fh:
        data = fh.read(MAX_VAULT_FRAME_SIZE + 1)
    if len(data) > MAX_VAULT_FRAME_SIZE:
        raise VaultServiceError("vault file is too large")
    return data


def _read_sidecar_digest(sidecar: Path) -> str:
    with sidecar.open("rb") as _f:
        raw = _f.read(256)
    parts = raw.decode("ascii", errors="strict").split()
    if not parts:
        raise VaultServiceError("vault checksum sidecar is empty")
    digest = parts[0].lower()
    if len(digest) != 64 or any(ch not in "0123456789abcdef" for ch in digest):
        raise VaultServiceError("vault checksum sidecar is malformed")
    return digest


class VaultService:
    """Stateless façade over the vault create / open flows."""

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
        self._unlock = unlock
        self._metadata = metadata

    # ------------------------------------------------------------------- create

    def create(
        self,
        *,
        target_path: Path,
        master_passphrase: SecureBytes | None = None,
        gpg_passphrases: dict[str, SecureBytes],
        fingerprints: Iterable[str],
        description: str = "",
        created_by: str = "",
        cipher: CipherAlgorithm = CipherAlgorithm.CHACHA20_POLY1305,
        kdf_params: KDFParams | None = None,
        unlock_key_fingerprints: Sequence[str] = (),
    ) -> VaultDescriptor:
        """Build a vault from the supplied key fingerprints.

        `gpg_passphrases` maps each fingerprint to its GPG passphrase.
        Stub (smartcard) keys that have no private key to export do not need
        an entry in the dict.

        `unlock_key_fingerprints` names GPG keys — typically the encryption key
        on a YubiKey — that may open the finished vault in addition to the master
        passphrase. Supplying any switches the file to format version 3, where a
        random payload key is wrapped once per unlock method.

        `master_passphrase` may be omitted *only* when unlock keys are given, and
        the result is a vault whose sole key is on those tokens: lose them all
        and the backup is gone for good. Callers must confirm that with the user
        first — the normal path passes both, so the passphrase keeps working if
        a token is lost.

        Order of operations (planv2.md §4.6):
          1. Acquire an exclusive file lock on the target.
          2. Validate fingerprints.
          3. Export private keys via the GPG service (per-key passphrase).
          4. Build the manifest and msgpack-serialise.
          5. Generate salt+nonce, derive vault key.
          6. Encrypt with AAD = canonical header bytes.
          7. Atomically write the binary frame.
          8. Write SHA-256 sidecar atomically.
          9. Emit `vault_created` audit event.
        """
        fps = tuple(validate_fingerprint(fp) for fp in fingerprints)
        if not fps:
            raise VaultServiceError("at least one key fingerprint is required")
        unlock_fps = tuple(validate_fingerprint(fp) for fp in unlock_key_fingerprints)
        if master_passphrase is None and not unlock_fps:
            raise VaultServiceError(
                "a vault needs a master passphrase, an unlock key, or both"
            )

        params = kdf_params or high_memory_params()
        target_path = Path(target_path)
        reject_symlink(target_path)
        target_path = target_path.resolve()
        # Only a folder created here is made private. An existing one is the
        # user's own (a share, a USB stick), and its permissions are not ours.
        if not target_path.parent.exists():
            ensure_dir(target_path.parent)

        lock = _acquire_write_lock(target_path)
        try:
            with audit_failure(self._audit, "vault_created", path=str(target_path)):
                collected = self._collect_entries(fps, gpg_passphrases)
                entries = tuple(item.entry for item in collected)

                manifest = VaultManifest(
                    created_by=created_by,
                    created_at=_utc_now(),
                    app_version=APP_VERSION,
                    description=description,
                    keys=entries,
                )
                plaintext = serialise_segmented_payload(collected, manifest)
                if unlock_fps:
                    frame = encrypt_payload_with_slots(
                        plaintext,
                        master_passphrase,
                        params=params,
                        cipher=cipher,
                        wrap_for_keys=lambda file_key: self._wrap_for_keys(file_key, unlock_fps),
                    )
                elif master_passphrase is not None:
                    frame = encrypt_payload(
                        plaintext, master_passphrase, params=params, cipher=cipher
                    )
                else:  # pragma: no cover - rejected above
                    raise VaultServiceError("no unlock method for this vault")
                sha = _write_vault_files(target_path, frame)

                self._audit.emit(
                    "vault_created",
                    outcome=OUTCOME_OK,
                    path=str(target_path),
                    key_count=len(entries),
                    cipher=cipher.value,
                    sha256=sha,
                    unlock_key_count=len(unlock_fps),
                )
                if self._metadata is not None:
                    self._metadata.add_vault_record(
                        str(target_path),
                        key_count=len(entries),
                        description=description,
                    )
                return VaultDescriptor(path=target_path, sha256=sha, key_count=len(entries))
        finally:
            lock.release()

    def _collect_entries(
        self, fingerprints: tuple[str, ...], gpg_passphrases: dict[str, SecureBytes]
    ) -> tuple[CollectedEntry, ...]:
        try:
            keys = self._gpg.find_keys(fingerprints)
        except GPGKeyNotFoundError as exc:
            raise VaultServiceError(str(exc)) from exc
        return tuple(self._collect_entry(key, gpg_passphrases) for key in keys)

    def _collect_entry(
        self, key: KeyInfo, gpg_passphrases: dict[str, SecureBytes]
    ) -> CollectedEntry:
        fp = key.fingerprint
        public_key = self._gpg.export_public_key(fp).encode("utf-8")
        private_key = self._export_private_for_vault(fp, key, gpg_passphrases)
        has_private = private_key is not None

        entry = VaultKeyEntry(
            fingerprint=fp,
            user_ids=key.user_ids,
            has_private_key=has_private,
            is_stub=not has_private and (key.is_stub or key.has_private_key),
            created_at=key.created_at,
            expires_at=key.expires_at,
            unlock_slots=(
                self._unlock.export_slots(fp) if has_private and self._unlock is not None else ()
            ),
        )
        return CollectedEntry(entry=entry, public_key=public_key, private_key=private_key)

    def _export_private_for_vault(
        self, fp: str, key: KeyInfo, gpg_passphrases: dict[str, SecureBytes]
    ) -> bytes | None:
        """Export the private key armor, or None for public-only keys.

        Keys with no private part on this computer (smartcard stubs) have
        nothing to export and are skipped up front. An offline primary key does
        not count as one while its subkeys are here. Any failure after that aborts the vault: a backup that
        silently lacks a private key is worse than none.
        """
        if not key.has_private_key or key.has_nothing_to_export:
            self._audit.emit(
                "key_exported_public",
                outcome=OUTCOME_OK,
                fingerprint=fp,
                is_stub=str(key.is_stub),
            )
            return None

        key_pw = gpg_passphrases.get(fp)
        if key_pw is None:
            raise VaultServiceError(f"no passphrase provided for private key {fp[-16:]}")
        private_key = run_with_passphrase(
            self._unlock,
            lambda pw: self._gpg.export_private_key(fp, pw if pw is not None else key_pw),
            key_pw,
            fingerprint=fp,
        ).encode("utf-8")
        self._audit.emit("key_exported_private", outcome=OUTCOME_OK, fingerprint=fp)
        return private_key

    # --------------------------------------------------------------------- open

    def unlock_info(self, source_path: Path) -> VaultUnlockInfo:
        """Report how a vault can be unlocked, without touching its contents.

        Only the (unencrypted, AAD-bound) header is parsed, so the import view
        can offer "unlock with your token" before any credential is entered.
        """
        src = Path(source_path).resolve()
        if not src.exists():
            raise VaultServiceError(f"vault file does not exist: {src}")
        frame = vault_unpack(_read_vault_bytes(src))
        header = frame.header
        if not header.uses_key_slots:
            return VaultUnlockInfo(version=header.version, accepts_passphrase=True)
        return VaultUnlockInfo(
            version=header.version,
            accepts_passphrase=bool(header.slots_of(VaultSlotType.PASSPHRASE)),
            smartcard_slots=tuple(
                VaultUnlockSlot(fingerprint=slot.fingerprint or "", label=slot.label)
                for slot in header.slots_of(VaultSlotType.OPENPGP)
            ),
        )

    def preview(
        self,
        *,
        source_path: Path,
        master_passphrase: SecureBytes | None = None,
        smartcard_pin: SecureBytes | None = None,
        skip_checksum: bool = False,
    ) -> VaultPreview:
        """Decrypt the manifest and return a read-only preview.

        The local keyring is *not* modified — use `import_keys` to commit a
        subset of the preview into the keyring. Supply either the master
        passphrase or, for a vault with a smartcard slot, the card PIN.
        """
        opened = self._open(
            source_path=source_path,
            master_passphrase=master_passphrase,
            smartcard_pin=smartcard_pin,
            skip_checksum=skip_checksum,
        )
        try:
            return VaultPreview(
                path=Path(source_path).resolve(),
                created_at=opened.manifest.created_at,
                app_version=opened.manifest.app_version,
                description=opened.manifest.description,
                keys=opened.manifest.keys,
            )
        finally:
            opened.close()

    def import_keys(
        self,
        *,
        source_path: Path,
        master_passphrase: SecureBytes | None = None,
        smartcard_pin: SecureBytes | None = None,
        fingerprints: Iterable[str] | None = None,
        skip_checksum: bool = False,
    ) -> list[str]:
        """Decrypt and import (a subset of) the vault's keys into the local keyring.

        If `fingerprints` is None, every key in the manifest is imported.
        Returns the list of fingerprints that were imported successfully.
        """
        opened = self._open(
            source_path=source_path,
            master_passphrase=master_passphrase,
            smartcard_pin=smartcard_pin,
            skip_checksum=skip_checksum,
        )
        try:
            wanted = (
                {validate_fingerprint(fp) for fp in fingerprints}
                if fingerprints is not None
                else {entry.fingerprint for entry in opened.manifest.keys}
            )

            # Keys that belong in the keyring: those already there, plus each one
            # imported below. Only what is outside this set counts as smuggled.
            legitimate = {key.fingerprint for key in self._gpg.list_keys()}
            imported: list[str] = []
            for entry in opened.manifest.keys:
                if entry.fingerprint not in wanted:
                    continue
                legitimate.add(entry.fingerprint)
                if self._import_entry(opened, entry, legitimate):
                    imported.append(entry.fingerprint)

            self._audit.emit(
                "vault_imported",
                outcome=OUTCOME_OK,
                path=str(opened.src_path),
                key_count=len(imported),
            )
            return imported
        finally:
            opened.close()

    # ----------------------------------------------------------------- internal

    def _import_entry(
        self, opened: _OpenedVault, entry: VaultKeyEntry, legitimate: set[str]
    ) -> bool:
        """Import one vault entry into the keyring; True if its key landed."""
        armored = opened.key_material(entry.fingerprint)
        try:
            with audit_failure(self._audit, "key_imported", fingerprint=entry.fingerprint):
                results = self._gpg.import_key(armored)
        finally:
            armored.release()

        # Remove any smuggled keys that were not in the user's selection.
        for smuggled_fp in set(results) - {entry.fingerprint}:
            remove_smuggled_key(
                self._gpg,
                self._audit,
                smuggled_fp,
                including_secret=True,
                existing=legitimate,
            )
        landed = entry.fingerprint in results
        if landed and entry.unlock_slots and self._unlock is not None:
            self._unlock.restore_slots(entry.fingerprint, entry.unlock_slots)
        self._audit.emit(
            "key_imported",
            outcome=OUTCOME_OK,
            fingerprint=entry.fingerprint,
            has_private_key=entry.has_private_key,
        )
        return landed

    def _open(
        self,
        *,
        source_path: Path,
        master_passphrase: SecureBytes | None = None,
        smartcard_pin: SecureBytes | None = None,
        skip_checksum: bool = False,
    ) -> _OpenedVault:
        if master_passphrase is None and smartcard_pin is None:
            raise VaultServiceError("a master passphrase or a smartcard PIN is required")
        src = Path(source_path).resolve()
        if not src.exists():
            raise VaultServiceError(f"vault file does not exist: {src}")

        data = _read_vault_bytes(src)
        try:
            frame = vault_unpack(data)
        except VaultFormatError:
            self._emit_import_failed(src, reason="format")
            raise

        plaintext = self._decrypt_frame(
            frame, master_passphrase, src, smartcard_pin=smartcard_pin
        )
        try:
            if not skip_checksum:
                self._verify_sidecar(src, data)
            manifest, key_slices = deserialise_segmented_payload(plaintext)
            # NONCE_LEN sanity check defends against header tampering that survives the
            # AEAD (it should never happen — AAD covers everything — but it's cheap).
            if len(frame.header.cipher.nonce) != NONCE_LEN:
                raise VaultFormatError("vault nonce length mismatch")
            return _OpenedVault(manifest, src, plaintext, key_slices)
        except VaultFormatError:
            # The frame decrypted but its payload is malformed — record it like
            # the other import failure modes so the audit trail stays complete.
            zero_mutable_buffer(plaintext)
            self._emit_import_failed(src, reason="payload")
            raise
        except Exception:
            zero_mutable_buffer(plaintext)
            raise

    def _decrypt_frame(
        self,
        frame: UnpackedFrame,
        master_passphrase: SecureBytes | None,
        src: Path,
        *,
        smartcard_pin: SecureBytes | None = None,
    ) -> bytearray:
        """Recover the vault key and decrypt the frame into a zeroable buffer."""
        with self._vault_key(frame, master_passphrase, smartcard_pin, src) as vault_key:
            try:
                plaintext_bytes = aead_decrypt(
                    ciphertext=frame.ciphertext,
                    key=vault_key,
                    nonce=frame.header.cipher.nonce,
                    associated_data=frame.header_bytes,
                    cipher=frame.header.cipher.algorithm,
                )
            except DecryptionError:
                self._emit_import_failed(src, reason="decryption")
                raise

        plaintext = bytearray(plaintext_bytes)
        _zero_bytes_object(plaintext_bytes)
        return plaintext

    def _vault_key(
        self,
        frame: UnpackedFrame,
        master_passphrase: SecureBytes | None,
        smartcard_pin: SecureBytes | None,
        src: Path,
    ) -> SecureBytes:
        """Return the payload key for this frame, whichever way it is protected.

        A v2 vault derives it from the passphrase. A v3 vault unwraps it from a
        key slot: the smartcard slots when a PIN was supplied, the passphrase
        slots otherwise.
        """
        header = frame.header
        if not header.uses_key_slots:
            if header.kdf is None:  # pragma: no cover - the model forbids this
                raise VaultFormatError("vault header is missing KDF parameters")
            if master_passphrase is None:
                raise VaultServiceError(
                    "this vault predates smartcard unlocking — enter its master passphrase"
                )
            kdf_params = header.kdf.to_params()
            validate_import_kdf(kdf_params)
            return derive_key(master_passphrase, header.kdf.salt, kdf_params)

        if smartcard_pin is not None:
            return self._unwrap_openpgp_slot(header, smartcard_pin, src)
        if master_passphrase is None:  # pragma: no cover - guarded in _open
            raise VaultServiceError("a master passphrase or a smartcard PIN is required")
        try:
            return unwrap_passphrase_slot(
                header, master_passphrase, cipher=header.cipher.algorithm
            )
        except DecryptionError:
            self._emit_import_failed(src, reason="decryption")
            raise

    def _unwrap_openpgp_slot(
        self, header: VaultHeader, smartcard_pin: SecureBytes, src: Path
    ) -> SecureBytes:
        """Open the first OpenPGP slot the token accepts and return the file key."""
        slots = header.slots_of(VaultSlotType.OPENPGP)
        if not slots:
            raise VaultServiceError(
                "this vault has no smartcard unlock method — open it with its master passphrase"
            )
        last_error: Exception | None = None
        for slot in slots:
            try:
                plaintext, _signer, _status, _decrypted_with = self._gpg.decrypt(
                    slot.wrapped_key, passphrase=smartcard_pin
                )
            except (GPGCardError, GPGPassphraseError, GPGProcessError) as exc:
                last_error = exc
                if isinstance(exc, GPGCardPinError):
                    # A wrong PIN is wrong for every slot of this card; trying
                    # the next one would only use up its remaining attempts.
                    break
                continue
            return file_key_from_bytes(plaintext)
        self._emit_import_failed(src, reason="smartcard")
        raise last_error or DecryptionError("no smartcard key slot could be opened")

    def _wrap_for_keys(
        self, file_key: SecureBytes, fingerprints: Sequence[str]
    ) -> tuple[VaultKeySlot, ...]:
        """Seal the file key to each additional unlock key (usually a token key)."""
        slots: list[VaultKeySlot] = []
        for key in self._gpg.find_keys(fingerprints):
            if key.is_revoked:
                raise VaultServiceError("a revoked key cannot be used to unlock a vault")
            if key.is_expired:
                raise VaultServiceError("an expired key cannot be used to unlock a vault")
            raw = file_key.to_bytes()
            try:
                armored = self._gpg.encrypt(
                    raw,
                    recipient_fingerprints=[key.fingerprint],
                    # The user picked one of their own keys out of the local
                    # keyring, so the ownertrust of that key is not a meaningful
                    # gate here — an untrusted-but-selected key would otherwise
                    # make the vault unopenable by the token that holds it.
                    always_trust=True,
                )
            finally:
                _zero_bytes_object(raw)
            slots.append(
                openpgp_slot(
                    armored.encode("utf-8"),
                    fingerprint=key.fingerprint,
                    label=_unlock_slot_label(key),
                )
            )
        return tuple(slots)

    def _verify_sidecar(self, src: Path, data: bytes) -> None:
        """Check the .sha256 sidecar — best-effort: a missing sidecar is fine."""
        sidecar = src.with_name(src.name + ".sha256")
        if not sidecar.exists():
            return
        expected = _read_sidecar_digest(sidecar)
        actual = hashlib.sha256(data).hexdigest().lower()
        if not hmac.compare_digest(expected, actual):
            self._emit_import_failed(src, reason="checksum")
            raise VaultChecksumMismatchError(
                f"vault checksum mismatch: expected {expected[:16]}…"
            )

    def _emit_import_failed(self, src: Path, *, reason: str) -> None:
        self._audit.emit(
            "vault_import_failed",
            outcome=OUTCOME_FAILED,
            path=str(src),
            reason=reason,
        )

