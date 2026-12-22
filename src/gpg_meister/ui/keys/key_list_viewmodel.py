"""ViewModel for the key list tab (planv2.md §4.8)."""

from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import QObject, Signal

from gpg_meister.models.key_info import KeyInfo, KeyStorage
from gpg_meister.security.secure_bytes import SecureBytes
from gpg_meister.services.key_service import KeyService
from gpg_meister.services.smartcard_service import SmartcardService
from gpg_meister.ui.card_probe import CardProbeMixin
from gpg_meister.ui.worker import start_worker


class KeyListViewModel(QObject, CardProbeMixin):
    """Owns the key-list state. Views bind to its signals; they never call services.

    Signals
    -------
    keys_changed        Emitted with the refreshed list after any mutation.
    loading_changed     True while a background operation is running.
    operation_failed    Human-readable error string.
    key_created         Emitted after a successful create; carries the new KeyInfo.
                        The main window listens to this to show the backup banner.
    card_changed        Carries the CardSyncResult of the last smartcard probe
                        (or None when no smartcard service is configured).
    """

    keys_changed: Signal = Signal(list)
    loading_changed: Signal = Signal(bool)
    operation_failed: Signal = Signal(str)
    key_created: Signal = Signal(object)
    card_changed: Signal = Signal(object)

    def __init__(
        self,
        key_service: KeyService,
        *,
        require_delete_text_confirmation: bool = True,
        smartcard_service: SmartcardService | None = None,
        keyring_dir: Path | None = None,
        parent: QObject | None = None,
    ) -> None:
        super().__init__(parent)
        self._svc = key_service
        self._smartcard = smartcard_service
        self._keyring_dir = keyring_dir
        self._keys: list[KeyInfo] = []
        self._require_delete_text_confirmation = require_delete_text_confirmation

    @property
    def keys(self) -> list[KeyInfo]:
        return list(self._keys)

    def refresh(self) -> None:
        self.loading_changed.emit(True)
        start_worker(
            self._svc.list_keys,
            on_result=self._on_keys_loaded,
            on_error=self._on_error,
            on_finished=self._on_finished,
        )

    @property
    def smartcard_service(self) -> SmartcardService | None:
        return self._smartcard

    def storage_location(self, key: KeyInfo) -> Path | None:
        """The folder on this computer that holds ``key``, or None when there is none.

        GnuPG keeps every public key in one keybox file in the keyring folder and
        each secret key (or card/offline stub) as its own file under
        ``private-keys-v1.d``. A smartcard key's material is on the token, so it
        has no meaningful local location.
        """
        if self._keyring_dir is None or key.storage is KeyStorage.SMARTCARD:
            return None
        if key.storage is not KeyStorage.PUBLIC_ONLY:
            secret_dir = self._keyring_dir / "private-keys-v1.d"
            if secret_dir.is_dir():
                return secret_dir
        return self._keyring_dir

    @property
    def require_delete_text_confirmation(self) -> bool:
        return self._require_delete_text_confirmation

    def set_require_delete_text_confirmation(self, on: bool) -> None:
        self._require_delete_text_confirmation = on

    def toggle_favorite(self, fingerprint: str) -> None:
        current = next((k for k in self._keys if k.fingerprint == fingerprint), None)
        if current is None:
            return
        new_state = not current.is_favorite
        self._svc.set_favorite(fingerprint, new_state)
        self.refresh()

    def _on_keys_loaded(self, keys: object) -> None:
        if not isinstance(keys, list):
            return
        self._keys = sorted(keys, key=lambda k: (0 if k.is_favorite else 1))
        self.keys_changed.emit(self._keys)

    def request_delete(
        self,
        fingerprint: str,
        *,
        including_secret: bool,
        passphrase: SecureBytes | None = None,
    ) -> None:
        self.loading_changed.emit(True)

        def _do() -> str:
            self._svc.delete(
                fingerprint,
                including_secret=including_secret,
                passphrase=passphrase,
            )
            return fingerprint

        start_worker(
            _do,
            on_result=self._on_delete_succeeded,
            on_error=self._on_error,
            on_finished=self._on_finished,
        )

    def notify_key_created(self, key: KeyInfo) -> None:
        self.key_created.emit(key)
        self.refresh()

    def _on_delete_succeeded(self, _fingerprint: object) -> None:
        self.refresh()

    def _on_finished(self) -> None:
        self.loading_changed.emit(False)

    def _on_error(self, msg: str) -> None:
        self.operation_failed.emit(msg)
