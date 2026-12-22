"""ViewModel for vault export (planv2.md §4.8)."""

from __future__ import annotations

import contextlib
from pathlib import Path

from PySide6.QtCore import QObject, Signal

from gpg_meister.models.kdf_params import KDFProfile, params_for_profile
from gpg_meister.models.key_info import KeyInfo
from gpg_meister.models.vault import CipherAlgorithm
from gpg_meister.security.secure_bytes import SecureBytes, secure_from_text
from gpg_meister.services.key_service import KeyService
from gpg_meister.services.key_unlock_service import KeyUnlockService
from gpg_meister.services.vault_service import VaultDescriptor, VaultService
from gpg_meister.ui.operation_viewmodel import OperationViewModel


class VaultExportViewModel(OperationViewModel):
    """Manages vault-export tab state with per-key passphrase unlocking.

    Signals
    -------
    operation_succeeded     Carries the VaultDescriptor after a successful export.
    operation_failed        Human-readable error string.
    loading_changed         True while the background worker is running.
    keys_loaded             Private keys available for vault inclusion.
    key_unlock_state_changed  (fingerprint, is_unlocked) when a key is locked/unlocked.
    """

    key_unlock_state_changed: Signal = Signal(str, bool)

    def __init__(
        self,
        vault_service: VaultService,
        key_service: KeyService,
        parent: QObject | None = None,
        *,
        unlock: KeyUnlockService | None = None,
    ) -> None:
        super().__init__(parent)
        self._vault_svc = vault_service
        self._key_svc = key_service
        # Present when security-key unlocking is wired up. Without it the token
        # route simply never appears, and a key whose passphrase only its token
        # knows cannot be exported — which is what it was before.
        self._unlock = unlock

        self._selected_fps: list[str] = []
        self._target_path: Path | None = None
        self._master_passphrase = ""
        self._confirm_passphrase = ""
        self._description = ""

        # Per-key state: fp → plaintext passphrase (cleared before worker starts).
        self._key_passphrases: dict[str, str] = {}
        # fp → passphrase a security key derived. Kept apart from the typed ones
        # because it arrives already in a wiped buffer and must never be turned
        # back into a str, and because this view owns it until submit hands it
        # over: dropping the reference without closing it leaks the passphrase.
        self._key_secrets: dict[str, SecureBytes] = {}
        # fps that have been explicitly unlocked by the user.
        self._unlocked_fps: set[str] = set()
        # Loaded key info for stub detection (fp → KeyInfo).
        self._key_map: dict[str, KeyInfo] = {}
        # Keys that may open the finished vault in addition to the master
        # passphrase — in practice the encryption key on a hardware token.
        self._unlock_fps: list[str] = []
        # True once the user has explicitly accepted a token-only vault, which
        # has no passphrase to fall back on.
        self._token_only = False
        self._cipher = CipherAlgorithm.CHACHA20_POLY1305
        self._kdf_profile = KDFProfile.HIGH_MEMORY

    def set_crypto(self, cipher: CipherAlgorithm, kdf_profile: KDFProfile) -> None:
        """Apply the cipher and KDF profile chosen in Settings to new vaults."""
        self._cipher = cipher
        self._kdf_profile = kdf_profile

    # ------------------------------------------------------------------ loading

    def load_keys(self) -> None:
        self._load_keys(self._key_svc, private_only=True)

    def _on_keys(self, keys: object) -> None:
        if isinstance(keys, list):
            self._key_map = {k.fingerprint: k for k in keys if isinstance(k, KeyInfo)}
        super()._on_keys(keys)

    # ---------------------------------------------------------------- selection

    def set_selected(self, fingerprints: list[str]) -> None:
        removed = set(self._selected_fps) - set(fingerprints)
        self._selected_fps = fingerprints
        # Clear stored passphrases for keys that were deselected.
        for fp in removed:
            self._key_passphrases.pop(fp, None)
            self._discard_secret(fp)
            if fp in self._unlocked_fps:
                self._unlocked_fps.discard(fp)
                self.key_unlock_state_changed.emit(fp, False)
        # Auto-unlock stub keys (no passphrase needed).
        for fp in fingerprints:
            key = self._key_map.get(fp)
            if key and key.is_stub and fp not in self._unlocked_fps:
                self._unlocked_fps.add(fp)
                self.key_unlock_state_changed.emit(fp, True)

    def set_unlock_keys(self, fingerprints: list[str]) -> None:
        """Choose extra keys (tokens) that may open the vault later."""
        self._unlock_fps = list(fingerprints)

    @property
    def unlock_keys(self) -> list[str]:
        return list(self._unlock_fps)

    def set_token_only(self, token_only: bool) -> None:
        """Drop the master-passphrase slot, making the token the only way in."""
        self._token_only = token_only

    @property
    def token_only(self) -> bool:
        """True when the vault will carry no passphrase slot at all.

        Only ever true while at least one token key is selected — a vault with
        neither would be unopenable, so the flag falls back to False rather than
        letting a stale tick-box produce one.
        """
        return self._token_only and bool(self._unlock_fps)

    def set_target_path(self, path: Path | None) -> None:
        self._target_path = path

    def set_master_passphrase(self, value: str) -> None:
        self._master_passphrase = value

    def set_confirm_passphrase(self, value: str) -> None:
        self._confirm_passphrase = value

    def set_description(self, value: str) -> None:
        self._description = value.strip()

    # ---------------------------------------------------------- per-key unlock

    def set_key_passphrase(self, fp: str, passphrase: str) -> None:
        """Store the candidate passphrase for a key (does not yet unlock it)."""
        self._key_passphrases[fp] = passphrase

    def unlock_key(self, fp: str) -> bool:
        """Mark a key as unlocked. Returns True if passphrase is non-empty."""
        passphrase = self._key_passphrases.get(fp, "")
        if not passphrase:
            return False
        self._unlocked_fps.add(fp)
        self.key_unlock_state_changed.emit(fp, True)
        return True

    def is_token_backed(self, fp: str) -> bool:
        """Whether a security key can supply this key's passphrase.

        The interesting case is a key created with a token and no emergency
        passphrase: its passphrase was generated, never shown, and sealed under
        the token. There is nothing for the user to type, so without this route
        such a key can never go into a vault.
        """
        if self._unlock is None:
            return False
        key = self._key_map.get(fp)
        if key is not None and key.is_stub:
            return False
        return self._unlock.methods_for(fp).has_token

    @property
    def unlock_service(self) -> KeyUnlockService | None:
        """The service the view needs to drive the token dialog itself."""
        return self._unlock

    def key_info(self, fp: str) -> KeyInfo | None:
        return self._key_map.get(fp)

    def set_key_secret(self, fp: str, secret: SecureBytes) -> None:
        """Take ownership of a passphrase a security key derived, and unlock.

        The caller hands over the buffer and must not touch it afterwards: it
        is closed here when it is replaced, dropped, or the form is reset, and
        on submit it travels into the worker that closes it there.
        """
        self._discard_secret(fp)
        self._key_secrets[fp] = secret
        self._key_passphrases.pop(fp, None)
        self._unlocked_fps.add(fp)
        self.key_unlock_state_changed.emit(fp, True)

    def _discard_secret(self, fp: str) -> None:
        secret = self._key_secrets.pop(fp, None)
        if secret is not None:
            secret.close()

    def lock_key(self, fp: str) -> None:
        self._key_passphrases.pop(fp, None)
        self._discard_secret(fp)
        if fp in self._unlocked_fps:
            self._unlocked_fps.discard(fp)
            self.key_unlock_state_changed.emit(fp, False)

    def reset_secrets(self) -> None:
        """Drop every stored passphrase string (best-effort, L7).

        The per-key unlock UX needs candidate passphrases held until submit;
        this clears them when the form is abandoned or finished so they do not
        outlive the operation. Plain ``str`` cannot be truly zeroed in CPython;
        the token-derived buffers can be, and are.
        """
        self._master_passphrase = ""
        self._confirm_passphrase = ""
        self._key_passphrases.clear()
        for fp in list(self._key_secrets):
            self._discard_secret(fp)
        self._unlocked_fps.clear()

    def is_key_unlocked(self, fp: str) -> bool:
        key = self._key_map.get(fp)
        if key and key.is_stub:
            return True
        return fp in self._unlocked_fps

    # ----------------------------------------------------------------- submit

    def can_submit(self) -> bool:
        if self.busy or not self._selected_fps or self._target_path is None:
            return False
        if not self.token_only and (
            not self._master_passphrase or self._master_passphrase != self._confirm_passphrase
        ):
            return False
        return all(self.is_key_unlocked(fp) for fp in self._selected_fps)

    def submit(self) -> None:
        if not self.can_submit() or self._target_path is None:
            return
        self.loading_changed.emit(True)

        fps = list(self._selected_fps)
        target = self._target_path
        desc = self._description
        unlock_fps = list(self._unlock_fps)

        from gpg_meister.security.password_policy import normalise_passphrase

        master_secure: SecureBytes | None = None
        if not self.token_only:
            master_secure = secure_from_text(normalise_passphrase(self._master_passphrase.strip()))
        self._master_passphrase = ""
        self._confirm_passphrase = ""

        # Capture per-key SecureBytes and wipe plaintext.
        gpg_secure: dict[str, SecureBytes] = {}
        for fp in fps:
            if fp in self._key_passphrases:
                gpg_secure[fp] = secure_from_text(
                    normalise_passphrase(self._key_passphrases[fp].strip())
                )
        # Token-derived passphrases are moved, not copied and not normalised:
        # they are the key's passphrase byte for byte, generated rather than
        # typed, and nothing about them survives here once the worker owns them.
        for fp in fps:
            secret = self._key_secrets.pop(fp, None)
            if secret is not None:
                gpg_secure[fp] = secret
        for fp in fps:
            self._key_passphrases.pop(fp, None)
        self._unlocked_fps.difference_update(fps)
        for fp in fps:
            if not self.is_key_unlocked(fp):
                self.key_unlock_state_changed.emit(fp, False)

        cipher = self._cipher
        kdf_profile = self._kdf_profile

        def _do() -> VaultDescriptor:
            with contextlib.ExitStack() as stack:
                master_pp = stack.enter_context(master_secure) if master_secure else None
                gpg_pps: dict[str, SecureBytes] = {
                    fp: stack.enter_context(pw)
                    for fp, pw in gpg_secure.items()
                }
                return self._vault_svc.create(
                    target_path=target,
                    master_passphrase=master_pp,
                    gpg_passphrases=gpg_pps,
                    fingerprints=fps,
                    description=desc,
                    cipher=cipher,
                    kdf_params=params_for_profile(kdf_profile),
                    unlock_key_fingerprints=unlock_fps,
                )

        self._run(_do, expect=VaultDescriptor)

    def _emit_success(self, result: object, expect: type | tuple[type, ...]) -> None:
        self.reset_secrets()
        super()._emit_success(result, expect)
