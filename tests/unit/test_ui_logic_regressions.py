"""Regressions where the UI showed one thing and did another."""

from __future__ import annotations

import os
import threading
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import pytest
from PySide6.QtWidgets import QDialogButtonBox, QLabel
from pytestqt.qtbot import QtBot

from gpg_meister.i18n import install_translator
from gpg_meister.models.kdf_params import (
    MAX_IMPORT_MEMORY_COST_KB,
    MAX_IMPORT_PARALLELISM,
    MAX_IMPORT_TIME_COST,
    KDFProfile,
    params_for_profile,
)
from gpg_meister.models.key_info import KeyInfo
from gpg_meister.models.message import (
    DecryptResult,
    EncryptResult,
    SignatureStatus,
    VerifyResult,
)
from gpg_meister.models.vault import CipherAlgorithm
from gpg_meister.security.secure_bytes import SecureBytes
from gpg_meister.services.key_unlock_service import UnlockMethods
from gpg_meister.ui import clipboard, qt_helpers
from gpg_meister.ui.backup_reminder import is_backup_overdue
from gpg_meister.ui.keys.key_create_view import KeyCreateDialog
from gpg_meister.ui.keys.key_list_view import KeyListView
from gpg_meister.ui.keys.key_list_viewmodel import KeyListViewModel
from gpg_meister.ui.main_window import MainWindow
from gpg_meister.ui.messages import encrypt_view as encrypt_view_module
from gpg_meister.ui.messages import folder_view as folder_view_module
from gpg_meister.ui.messages import sign_view as sign_view_module
from gpg_meister.ui.messages.decrypt_view import DecryptView
from gpg_meister.ui.messages.decrypt_viewmodel import DecryptViewModel
from gpg_meister.ui.messages.encrypt_view import EncryptView
from gpg_meister.ui.messages.encrypt_viewmodel import EncryptViewModel
from gpg_meister.ui.messages.folder_view import FolderView
from gpg_meister.ui.messages.folder_viewmodel import FolderViewModel
from gpg_meister.ui.messages.sign_view import SignView
from gpg_meister.ui.messages.sign_viewmodel import SignViewModel
from gpg_meister.ui.messages.verify_view import VerifyView
from gpg_meister.ui.messages.verify_viewmodel import VerifyViewModel
from gpg_meister.ui.vault.vault_export_view import VaultExportView
from gpg_meister.ui.vault.vault_export_viewmodel import VaultExportViewModel
from gpg_meister.ui.widgets.token_unlock_dialog import TokenUnlockDialog
from tests.helpers import make_key

NOW = datetime(2026, 1, 1, tzinfo=UTC)


def _key(letter: str, name: str) -> KeyInfo:
    return make_key(
        letter * 40,
        user_ids=(f"{name} <{name}@example.org>",),
        created_at=NOW,
        has_private_key=True,
    )


ANNA = _key("A", "anna")
BOB = _key("B", "bob")


class _Keys:
    supports_token_unlock = True

    def __init__(self) -> None:
        self.keys = [ANNA, BOB]

    def list_keys(self) -> list[KeyInfo]:
        return list(self.keys)

    def set_favorite(self, fingerprint: str, on: bool) -> None:
        self.keys = [
            k.model_copy(update={"is_favorite": on}) if k.fingerprint == fingerprint else k
            for k in self.keys
        ]

    def create_with_token(self, **_: object) -> object:
        raise ValueError("wrong PIN")


class _Messages:
    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []
        self.gate = threading.Event()
        self.gate.set()

    def encrypt(self, _data: object, **kwargs: Any) -> EncryptResult:
        passphrase = kwargs.get("passphrase")
        kwargs["seen"] = passphrase.to_bytes() if passphrase is not None else None
        self.calls.append(kwargs)
        self.gate.wait(5)
        return EncryptResult(
            armored_ciphertext="CIPHERTEXT",
            recipient_fingerprints=tuple(kwargs["recipient_fingerprints"]),
            signing_fingerprint=kwargs.get("sign_with"),
            created_at=NOW,
        )

    def sign(self, _data: object, **kwargs: Any) -> object:
        self.calls.append(kwargs)
        raise ValueError("stop here")

    def verify(self, _data: object, **_: Any) -> VerifyResult:
        self.gate.wait(5)
        return VerifyResult(
            signature_status=SignatureStatus.VALID,
            signer_fingerprint=ANNA.fingerprint,
            signed_at=NOW,
        )


class _Unlock:
    """Only anna's key has a security key enrolled."""

    def methods_for(self, fingerprint: str) -> UnlockMethods:
        if fingerprint == ANNA.fingerprint:
            return UnlockMethods(token_labels=("YubiKey",))
        return UnlockMethods()


def _token_secret(*_: object) -> SecureBytes:
    return SecureBytes.from_bytes(b"derived")


# ------------------------------------------------------------------- encrypt


def _encrypt(qtbot: QtBot, unlock: object = None) -> tuple[EncryptView, _Messages, _Keys]:
    messages, keys = _Messages(), _Keys()
    view = EncryptView(
        EncryptViewModel(messages, keys),  # type: ignore[arg-type]
        unlock=unlock,  # type: ignore[arg-type]
    )
    qtbot.addWidget(view)
    qtbot.waitUntil(lambda: view._recip_combo.count() == 2)
    view._plaintext.setPlainText("hello")
    return view, messages, keys


def _add(view: EncryptView, index: int) -> None:
    view._recip_combo.setCurrentIndex(index)
    view._add_recipient()


def test_adding_a_recipient_withdraws_the_confirmation(qtbot: QtBot) -> None:
    view, _, _ = _encrypt(qtbot)
    _add(view, 0)
    view._verify_check.setChecked(True)
    assert view._btn_encrypt.isEnabled()

    _add(view, 1)

    assert not view._verify_check.isChecked()
    assert not view._btn_encrypt.isEnabled()


def test_encrypting_uses_up_the_confirmation(qtbot: QtBot) -> None:
    view, messages, _ = _encrypt(qtbot)
    _add(view, 0)
    view._verify_check.setChecked(True)
    view._submit()
    qtbot.waitUntil(lambda: view._output.toPlainText() == "CIPHERTEXT")

    assert len(messages.calls) == 1
    assert not view._verify_check.isChecked()


def test_unticking_and_reticking_sign_still_signs(qtbot: QtBot) -> None:
    view, messages, _ = _encrypt(qtbot)
    _add(view, 0)
    view._sign_combo.setCurrentIndex(1)
    view._sign_box.setChecked(True)
    view._sign_box.setChecked(False)
    view._sign_box.setChecked(True)
    view._verify_check.setChecked(True)
    view._submit()
    qtbot.waitUntil(lambda: bool(messages.calls))

    assert messages.calls[0]["sign_with"] == BOB.fingerprint


def test_sign_without_a_key_is_refused_instead_of_sent_unsigned(qtbot: QtBot) -> None:
    view, messages, _ = _encrypt(qtbot)
    _add(view, 0)
    view._sign_combo.clear()
    view._sign_box.setChecked(True)
    view._verify_check.setChecked(True)
    view._submit()

    assert "signing key" in view._error_label.text()
    assert messages.calls == []


def test_key_refresh_keeps_signer_and_drops_deleted_recipient(qtbot: QtBot) -> None:
    view, _, keys = _encrypt(qtbot)
    _add(view, 0)
    _add(view, 1)
    view._sign_box.setChecked(True)
    view._sign_combo.setCurrentIndex(1)
    view._verify_check.setChecked(True)
    keys.keys = [BOB]
    view._vm.load_keys()
    qtbot.waitUntil(lambda: view._recip_combo.count() == 1)

    assert [k.fingerprint for k in view._recipient_keys] == [BOB.fingerprint]
    assert view._recip_list.count() == 1
    assert not view._verify_check.isChecked()
    assert view._vm._sign_with == BOB.fingerprint


def test_a_running_encryption_cannot_be_started_twice(qtbot: QtBot) -> None:
    view, messages, _ = _encrypt(qtbot)
    messages.gate.clear()
    _add(view, 0)
    view._verify_check.setChecked(True)
    view._submit()
    try:
        view._verify_check.setChecked(True)
        assert not view._btn_encrypt.isEnabled()
        view._submit()
    finally:
        messages.gate.set()
    qtbot.waitUntil(lambda: not view._vm.busy)
    assert len(messages.calls) == 1


def test_encrypt_and_sign_with_a_security_key(
    qtbot: QtBot, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(encrypt_view_module, "request_token_secret", _token_secret)
    view, messages, _ = _encrypt(qtbot, _Unlock())
    _add(view, 1)
    view._sign_combo.setCurrentIndex(1)
    view._sign_box.setChecked(True)
    assert view._btn_token.isHidden()  # bob has no security key
    view._sign_combo.setCurrentIndex(0)
    assert not view._btn_token.isHidden()
    view._verify_check.setChecked(True)
    view._submit_with_token()
    qtbot.waitUntil(lambda: bool(messages.calls))

    assert messages.calls[0]["sign_with"] == ANNA.fingerprint
    assert messages.calls[0]["seen"] == b"derived"


# ------------------------------------------------------------ sign and folders


def test_sign_with_a_security_key_needs_no_passphrase(
    qtbot: QtBot, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(sign_view_module, "request_token_secret", _token_secret)
    messages = _Messages()
    view = SignView(
        SignViewModel(messages, _Keys()),  # type: ignore[arg-type]
        unlock=_Unlock(),  # type: ignore[arg-type]
    )
    qtbot.addWidget(view)
    qtbot.waitUntil(lambda: view._key_combo.count() == 2)
    view._key_combo.setCurrentIndex(0)
    view._vm.set_data("text")
    view._update_button()

    assert not view._btn_token.isHidden()
    assert view._btn_token.isEnabled()
    assert not view._btn_sign.isEnabled()
    view._submit_with_token()
    qtbot.waitUntil(lambda: bool(messages.calls))


def _folder(qtbot: QtBot, service: object = None, unlock: object = None) -> FolderView:
    view = FolderView(
        FolderViewModel(service, _Keys()),  # type: ignore[arg-type]
        unlock=unlock,  # type: ignore[arg-type]
    )
    qtbot.addWidget(view)
    qtbot.waitUntil(lambda: view._recip_combo.count() == 2)
    return view


def test_switching_the_folder_recipient_withdraws_the_confirmation(qtbot: QtBot) -> None:
    view = _folder(qtbot)
    view._recip_combo.setCurrentIndex(0)
    view._verify_check.setChecked(True)
    view._recip_combo.setCurrentIndex(1)
    assert not view._verify_check.isChecked()


def test_folder_decrypts_with_a_security_key(
    qtbot: QtBot, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(folder_view_module, "request_token_secret", _token_secret)
    seen: list[bytes] = []

    def decrypt_folder(*_: object, passphrase: SecureBytes, **__: object) -> object:
        seen.append(passphrase.to_bytes())
        raise ValueError("stop here")

    view = _folder(qtbot, SimpleNamespace(decrypt_folder=decrypt_folder), _Unlock())
    assert not view._btn_token.isHidden()
    view._dec_file.setText("/data/x.tar.gpg")
    view._ask_destination = lambda _source: "/data/out"  # type: ignore[method-assign,assignment]
    view._submit_decrypt_with_token()
    qtbot.waitUntil(lambda: bool(seen))
    assert seen == [b"derived"]


# ---------------------------------------------------------- verify and decrypt


def test_editing_the_text_removes_the_verdict(qtbot: QtBot) -> None:
    view = VerifyView(VerifyViewModel(_Messages()))  # type: ignore[arg-type]
    qtbot.addWidget(view)
    view._data.setPlainText("original")
    view._submit()
    qtbot.waitUntil(lambda: not view._result_label.isHidden())
    assert "VALID" in view._result_label.text()

    view._data.setPlainText("tampered")
    assert view._result_label.isHidden()


def test_a_verdict_for_text_changed_meanwhile_is_not_shown(qtbot: QtBot) -> None:
    messages = _Messages()
    messages.gate.clear()
    view = VerifyView(VerifyViewModel(messages))  # type: ignore[arg-type]
    qtbot.addWidget(view)
    view._data.setPlainText("original")
    view._submit()
    view._data.setPlainText("tampered")
    messages.gate.set()
    qtbot.waitUntil(lambda: not view._error_label.isHidden())
    assert view._result_label.isHidden()


def test_unknown_signer_is_shown_after_decrypting(qtbot: QtBot) -> None:
    view = DecryptView(DecryptViewModel(_Messages()))  # type: ignore[arg-type]
    qtbot.addWidget(view)
    view._on_success(
        DecryptResult(plaintext=b"hello", signature_status=SignatureStatus.ERROR)
    )
    texts = " ".join(
        label.text() for label in view.findChildren(QLabel) if label.text()
    )
    assert "public key may be missing" in texts


# ----------------------------------------------------------------------- keys


def test_selection_follows_the_key_when_the_list_is_reordered(qtbot: QtBot) -> None:
    keys = _Keys()
    view = KeyListView(KeyListViewModel(keys))  # type: ignore[arg-type]
    qtbot.addWidget(view)
    qtbot.waitUntil(lambda: view._table.rowCount() == 2)
    view._table.selectRow(0)
    before = view._selected_key()
    assert before is not None

    keys.keys = [BOB, ANNA]
    view._on_keys_changed([BOB, ANNA])

    after = view._selected_key()
    assert after is not None
    assert after.fingerprint == before.fingerprint


def test_a_successful_reload_clears_the_old_error(qtbot: QtBot) -> None:
    view = KeyListView(KeyListViewModel(_Keys()))  # type: ignore[arg-type]
    qtbot.addWidget(view)
    qtbot.waitUntil(lambda: view._table.rowCount() == 2)
    view._vm.operation_failed.emit("boom")
    assert not view._error_label.isHidden()
    view._on_keys_changed([ANNA])
    assert view._error_label.isHidden()


def test_failed_token_creation_empties_the_pin_field(qtbot: QtBot) -> None:
    dialog = KeyCreateDialog(_Keys())  # type: ignore[arg-type]
    qtbot.addWidget(dialog)
    dialog._name_field.setText("anna")
    dialog._email_field.setText("anna@example.org")
    dialog._use_token.setChecked(True)
    dialog._token_only.setChecked(True)
    dialog._pin_field._field.setText("1234")
    dialog._on_submit()
    qtbot.waitUntil(lambda: not dialog._error_label.isHidden())
    assert dialog._pin_field.text() == ""

    dialog._pin_field._field.setText("5678")
    assert dialog._buttons.button(QDialogButtonBox.StandardButton.Ok).isEnabled()


# ---------------------------------------------------------------------- vault


def test_failed_export_locks_keys_again_and_uses_the_settings(qtbot: QtBot) -> None:
    seen: list[dict[str, Any]] = []

    def create(**kwargs: Any) -> object:
        seen.append(kwargs)
        raise ValueError("wrong key passphrase")

    vm = VaultExportViewModel(SimpleNamespace(create=create), _Keys())  # type: ignore[arg-type]
    vm.set_crypto(CipherAlgorithm.AES_256_GCM, KDFProfile.BALANCED)
    view = VaultExportView(vm)
    qtbot.addWidget(view)
    qtbot.waitUntil(lambda: view._key_list.count() == 2)
    item = view._key_list.item(0)
    view._on_item_clicked(item)  # active, but not selected in the list
    view._unlock_pp._field.setText("pw")
    view._on_unlock_clicked()
    assert item.isSelected()
    assert item.text().startswith("✓")
    view._path_field.setText("/data/x.gpgm")
    view._master_pp._field.setText("one two three four")
    view._confirm_pp._field.setText("one two three four")
    view._submit()
    qtbot.waitUntil(lambda: not view._error_label.isHidden())

    assert not item.text().startswith("✓")
    assert seen[0]["cipher"] is CipherAlgorithm.AES_256_GCM
    assert seen[0]["kdf_params"] == params_for_profile(KDFProfile.BALANCED)


@pytest.mark.parametrize("profile", list(KDFProfile))
def test_every_kdf_profile_stays_importable(profile: KDFProfile) -> None:
    params = params_for_profile(profile)
    assert params.time_cost <= MAX_IMPORT_TIME_COST
    assert params.memory_cost <= MAX_IMPORT_MEMORY_COST_KB
    assert params.parallelism <= MAX_IMPORT_PARALLELISM


# ------------------------------------------------------------------- settings


def test_backup_interval_setting_is_honoured() -> None:
    stamp = "2026-01-01T00:00:00Z"
    assert not is_backup_overdue(stamp, 30, NOW + timedelta(days=29))
    assert is_backup_overdue(stamp, 30, NOW + timedelta(days=31))


def test_new_clipboard_delay_applies_without_restart(qtbot: QtBot) -> None:
    view = DecryptView(DecryptViewModel(_Messages()))  # type: ignore[arg-type]
    qtbot.addWidget(view)
    before = clipboard.default_clear_seconds()
    try:
        clipboard.set_default_clear_seconds(7)
        view._on_success(DecryptResult(plaintext=b"hello"))
        assert view._output_clear_timer.interval() == 7000
    finally:
        clipboard.set_default_clear_seconds(before)


def test_reduce_animations_stops_busy_bars(qtbot: QtBot) -> None:
    bar = qt_helpers.busy_bar()
    qtbot.addWidget(bar)
    assert bar.maximum() == 0
    try:
        qt_helpers.set_reduce_motion(True)
        assert bar.maximum() == 1
    finally:
        qt_helpers.set_reduce_motion(False)
    assert bar.maximum() == 0


def test_language_setting_translates_the_interface(qtbot: QtBot) -> None:
    try:
        assert install_translator("de")
        window = MainWindow()
        qtbot.addWidget(window)
        assert window._tabs.tabText(0) == "Schlüssel"
    finally:
        install_translator("en")


# --------------------------------------------------------------- token dialog


def test_touch_hint_is_set_on_the_ui_thread_and_escape_waits(
    qtbot: QtBot, monkeypatch: pytest.MonkeyPatch
) -> None:
    gate = threading.Event()

    class _Slow(_Unlock):
        def unlock_with_token(self, _fp: str, *, pin: SecureBytes, on_touch: Any) -> SecureBytes:
            on_touch()
            gate.wait(5)
            return SecureBytes.from_bytes(b"derived")

    threads: list[int] = []
    original = TokenUnlockDialog._on_touch_requested

    def _record(self: TokenUnlockDialog) -> None:
        threads.append(threading.get_ident())
        original(self)

    monkeypatch.setattr(TokenUnlockDialog, "_on_touch_requested", _record)
    dialog = TokenUnlockDialog(_Slow(), [ANNA])  # type: ignore[arg-type]
    qtbot.addWidget(dialog)
    dialog.show()
    dialog._pin._field.setText("1234")
    dialog._start()
    try:
        qtbot.waitUntil(lambda: bool(threads))
        dialog.reject()
        assert dialog.isVisible()
    finally:
        gate.set()
    qtbot.waitUntil(lambda: not dialog.isVisible())
    assert threads == [threading.get_ident()]
    secret = dialog.take_secret()
    assert secret is not None
    secret.close()


def test_import_wizard_carries_the_checksum_decision_into_the_import(
    qtbot: QtBot, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    from gpg_meister.ui.vault import vault_import_view as module

    calls: list[dict[str, Any]] = []

    def import_keys(**kwargs: Any) -> list[str]:
        calls.append(kwargs)
        return [ANNA.fingerprint]

    wizard = module.VaultImportWizard(
        SimpleNamespace(import_keys=import_keys)  # type: ignore[arg-type]
    )
    qtbot.addWidget(wizard)
    page = wizard._pp_page
    page._skip_checksum = True
    page._pp_field._field.setText("one two three four")
    monkeypatch.setattr(page, "preview", lambda: object())
    monkeypatch.setattr(wizard._select_page, "selected_fingerprints", lambda: [ANNA.fingerprint])
    monkeypatch.setattr(wizard._result_page, "field", lambda _name: str(tmp_path / "v.gpgm"))
    wizard._result_page.initializePage()
    qtbot.waitUntil(lambda: bool(wizard.imported_fingerprints()))

    assert calls[0]["skip_checksum"] is True


def test_creating_a_key_keeps_the_label_the_user_chose(qtbot: QtBot, tmp_path: Path) -> None:
    from PySide6.QtWidgets import QApplication

    from gpg_meister.app import _build_main_window
    from gpg_meister.models.config import AppConfig
    from gpg_meister.startup.environment_check import CheckResult
    from gpg_meister.storage.metadata_store import MetadataStore

    store = MetadataStore(tmp_path / "metadata.sqlite3")
    services = SimpleNamespace(
        gpg=None,
        keys=_Keys(),
        messages=_Messages(),
        folders=None,
        vault=None,
        smartcard=None,
        unlock=_Unlock(),
        metadata=store,
    )
    try:
        store.upsert_key(ANNA.fingerprint, label="Work laptop")
        window, key_vm = _build_main_window(
            QApplication.instance(),  # type: ignore[arg-type]
            AppConfig(),
            SimpleNamespace(gnupg_home=tmp_path, config_file=tmp_path / "config.toml"),  # type: ignore[arg-type]
            services,  # type: ignore[arg-type]
            CheckResult(),
        )
        qtbot.addWidget(window)
        key_vm.key_created.emit(ANNA)
        labels = {row["fingerprint"]: row["label"] for row in store.list_keys()}
        assert labels[ANNA.fingerprint] == "Work laptop"
        qtbot.wait(50)
    finally:
        store.close()


def test_known_public_keys_can_be_updated(qtbot: QtBot) -> None:
    from gpg_meister.services.key_service import ImportConflict, ImportPlanEntry
    from gpg_meister.ui.keys.public_key_import_view import PublicKeyImportDialog

    entry = ImportPlanEntry(
        fingerprint=ANNA.fingerprint,
        user_ids=ANNA.user_ids,
        has_private_key=False,
        conflict=ImportConflict.ALREADY_PRESENT,
    )
    service = SimpleNamespace(plan_import=lambda _data: [entry])
    dialog = PublicKeyImportDialog(service)  # type: ignore[arg-type]
    qtbot.addWidget(dialog)
    dialog._text_edit.setPlainText("-----BEGIN PGP PUBLIC KEY BLOCK-----")
    dialog._analyze()
    assert dialog._buttons.button(QDialogButtonBox.StandardButton.Ok).isEnabled()


# ----------------------------------------------------------- shared UI helpers


def test_key_refresh_keeps_the_folder_recipient(qtbot: QtBot) -> None:
    view = _folder(qtbot)
    view._recip_combo.setCurrentIndex(1)
    with qtbot.waitSignal(view._vm.keys_loaded):
        view._vm.load_keys()
    assert view._recip_combo.currentData() == BOB


def test_decrypt_tab_lists_keys_off_the_ui_thread(qtbot: QtBot) -> None:
    threads: list[int] = []

    class _Recorded(_Keys):
        def list_keys(self) -> list[KeyInfo]:
            threads.append(threading.get_ident())
            return super().list_keys()

    view = DecryptView(
        DecryptViewModel(_Messages()),  # type: ignore[arg-type]
        unlock=_Unlock(),  # type: ignore[arg-type]
        key_service=_Recorded(),  # type: ignore[arg-type]
    )
    qtbot.addWidget(view)
    view.show()
    qtbot.waitUntil(lambda: not view._btn_token.isHidden())
    assert view._token_keys == [ANNA]
    assert threading.get_ident() not in threads


def test_checksum_mismatch_is_asked_once_per_attempt(
    qtbot: QtBot, monkeypatch: pytest.MonkeyPatch
) -> None:
    from PySide6.QtWidgets import QMessageBox

    from gpg_meister.ui.vault.vault_import_view import _PassphrasePage

    skipped: list[bool] = []

    def preview(*, skip_checksum: bool, **_: object) -> object:
        skipped.append(skip_checksum)
        raise ValueError("vault checksum mismatch")

    asked: list[bool] = []

    def _yes(*_: object, **__: object) -> QMessageBox.StandardButton:
        asked.append(True)
        return QMessageBox.StandardButton.Yes

    monkeypatch.setattr(QMessageBox, "warning", _yes)
    page = _PassphrasePage(SimpleNamespace(preview=preview))  # type: ignore[arg-type]
    qtbot.addWidget(page)
    monkeypatch.setattr(page, "field", lambda _name: "/data/v.gpgm")
    page._pp_field._field.setText("one two three four")

    for attempt in (1, 2):
        assert not page.validatePage()
        qtbot.waitUntil(lambda n=attempt: len(skipped) == 2 * n and not page._working)  # type: ignore[misc]
        assert len(asked) == attempt
    assert skipped == [False, True, False, True]
