"""Vault export view (planv2.md §4.8, §14.3)."""

from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import Qt
from PySide6.QtGui import QColor
from PySide6.QtWidgets import (
    QCheckBox,
    QFileDialog,
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from gpg_meister.models.key_info import KeyInfo
from gpg_meister.services.vault_service import VaultDescriptor
from gpg_meister.ui.qt_helpers import busy_bar, error_label
from gpg_meister.ui.theme import COLOR_ERROR, COLOR_MUTED, COLOR_NEUTRAL, COLOR_OK, text_style
from gpg_meister.ui.vault.vault_export_viewmodel import VaultExportViewModel
from gpg_meister.ui.widgets.passphrase_field import PassphraseField
from gpg_meister.ui.widgets.token_unlock_dialog import request_token_secret

_COLOR_UNLOCKED = QColor("#1a7a1a")
_COLOR_LOCKED = QColor("#8a4a00")
_COLOR_STUB = QColor(COLOR_NEUTRAL)


class VaultExportView(QWidget):
    """Export tab: select keys, unlock each key, choose file, create vault."""

    def __init__(self, viewmodel: VaultExportViewModel, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._vm = viewmodel
        self._active_fp: str | None = None
        self._build_ui()
        self._connect_signals()
        self._vm.load_keys()

    def _build_ui(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(8, 8, 8, 8)
        layout.setSpacing(6)
        self._build_key_section(layout)
        self._build_unlock_section(layout)
        self._build_path_section(layout)
        self._build_passphrase_section(layout)
        self._build_token_unlock_section(layout)

        btn_row = QHBoxLayout()
        self._btn_export = QPushButton(self.tr("Create Vault"))
        self._btn_export.setEnabled(False)
        btn_row.addWidget(self._btn_export)
        btn_row.addStretch()
        layout.addLayout(btn_row)

        self._progress = busy_bar()
        layout.addWidget(self._progress)

        self._error_label = error_label()
        layout.addWidget(self._error_label)

        self._result_label = QLabel()
        self._result_label.setWordWrap(True)
        self._result_label.hide()
        layout.addWidget(self._result_label)

    def _build_key_section(self, layout: QVBoxLayout) -> None:
        key_box = QGroupBox(self.tr("Keys to include in vault"))
        key_layout = QVBoxLayout(key_box)
        key_layout.addWidget(
            QLabel("Select keys (Ctrl+click for multiple). Click a key to enter its passphrase.")
        )
        self._key_list = QListWidget()
        self._key_list.setSelectionMode(QListWidget.SelectionMode.MultiSelection)
        key_layout.addWidget(self._key_list)
        layout.addWidget(key_box, stretch=1)

    def _build_unlock_section(self, layout: QVBoxLayout) -> None:
        unlock_box = QGroupBox("Unlock key for export")
        unlock_layout = QVBoxLayout(unlock_box)
        self._unlock_label = QLabel("Click a key above to enter its passphrase.")
        self._unlock_label.setWordWrap(True)
        unlock_layout.addWidget(self._unlock_label)
        unlock_row = QHBoxLayout()
        self._unlock_pp = PassphraseField(show_strength=False)
        self._unlock_pp.setPlaceholderText("Key passphrase…")
        self._unlock_pp.setEnabled(False)
        self._btn_unlock = QPushButton("Unlock")
        self._btn_unlock.setEnabled(False)
        # Shown only for a key a security key is enrolled for. Such a key may
        # have no passphrase the user could type at all, so this is not a
        # convenience — it is the only way it gets into a vault.
        self._btn_token_unlock = QPushButton("Unlock with security key…")
        self._btn_token_unlock.hide()
        unlock_row.addWidget(self._unlock_pp, stretch=1)
        unlock_row.addWidget(self._btn_unlock)
        unlock_row.addWidget(self._btn_token_unlock)
        unlock_layout.addLayout(unlock_row)
        stub_hint = QLabel(
            "Smartcard keys (YubiKey etc.) are included as public-key only — no passphrase needed."
        )
        stub_hint.setWordWrap(True)
        stub_hint.setStyleSheet("font-size: 10px; " + text_style(COLOR_MUTED))
        unlock_layout.addWidget(stub_hint)
        layout.addWidget(unlock_box)

    def _build_path_section(self, layout: QVBoxLayout) -> None:
        path_box = QGroupBox(self.tr("Output file"))
        path_layout = QHBoxLayout(path_box)
        self._path_field = QLineEdit()
        self._path_field.setPlaceholderText("Choose vault file path…")
        self._path_field.setReadOnly(True)
        self._btn_browse = QPushButton(self.tr("Browse…"))
        path_layout.addWidget(self._path_field, stretch=1)
        path_layout.addWidget(self._btn_browse)
        layout.addWidget(path_box)

        desc_box = QGroupBox("Description (optional)")
        desc_layout = QVBoxLayout(desc_box)
        self._desc_field = QLineEdit()
        self._desc_field.setPlaceholderText("e.g. Home workstation backup 2026-05-15")
        desc_layout.addWidget(self._desc_field)
        layout.addWidget(desc_box)

    def _build_passphrase_section(self, layout: QVBoxLayout) -> None:
        pp_box = QGroupBox("Vault master passphrase")
        pp_layout = QVBoxLayout(pp_box)
        pp_layout.addWidget(QLabel("New passphrase to encrypt this vault:"))
        self._master_pp = PassphraseField(show_strength=True)
        self._master_pp.setPlaceholderText("Vault passphrase…")
        pp_layout.addWidget(self._master_pp)
        pp_layout.addWidget(QLabel("Confirm passphrase:"))
        self._confirm_pp = PassphraseField(show_strength=False)
        self._confirm_pp.setPlaceholderText("Repeat vault passphrase…")
        pp_layout.addWidget(self._confirm_pp)
        self._pp_mismatch = QLabel("")
        self._pp_mismatch.setStyleSheet(text_style(COLOR_ERROR))
        pp_layout.addWidget(self._pp_mismatch)
        pp_box.setMinimumHeight(200)
        self._pp_box = pp_box
        layout.addWidget(pp_box)

    def _build_token_unlock_section(self, layout: QVBoxLayout) -> None:
        """Optional second way into the finished vault: a hardware token."""
        self._token_box = QGroupBox("Also unlock with a smartcard (optional)")
        token_layout = QVBoxLayout(self._token_box)
        hint = QLabel(
            "Tick a token key to store a second copy of the vault key for it. The vault "
            "can then be opened either with the master passphrase above or with that "
            "token and its PIN. The passphrase always keeps working, so losing the token "
            "never locks you out of your backup."
        )
        hint.setWordWrap(True)
        hint.setStyleSheet(text_style(COLOR_MUTED))
        token_layout.addWidget(hint)
        self._token_list = QListWidget()
        self._token_list.setMaximumHeight(80)
        token_layout.addWidget(self._token_list)

        self._token_only_check = QCheckBox("Token only — do not add a master passphrase")
        self._token_only_check.setEnabled(False)
        token_layout.addWidget(self._token_only_check)
        self._token_only_warning = QLabel(
            "Without a passphrase slot the ticked token is the only way into this vault. "
            "If it is lost, broken, or wiped, the backup is gone for good — keep a second "
            "token or an independent backup."
        )
        self._token_only_warning.setWordWrap(True)
        self._token_only_warning.setStyleSheet(text_style(COLOR_ERROR, bold=True))
        self._token_only_warning.hide()
        token_layout.addWidget(self._token_only_warning)

        self._token_box.hide()
        layout.addWidget(self._token_box)

    def _populate_token_unlock(self, keys: list[KeyInfo]) -> None:
        self._token_list.clear()
        card_keys = [key for key in keys if key.is_on_smartcard]
        self._token_box.setVisible(bool(card_keys))
        for key in card_keys:
            item = QListWidgetItem(f"{key.storage_label} · {key.display_label}")
            item.setData(Qt.ItemDataRole.UserRole, key.fingerprint)
            item.setFlags(item.flags() | Qt.ItemFlag.ItemIsUserCheckable)
            item.setCheckState(Qt.CheckState.Unchecked)
            self._token_list.addItem(item)
        self._on_token_selection_changed()

    def _on_token_selection_changed(self) -> None:
        fingerprints = [
            item.data(Qt.ItemDataRole.UserRole)
            for index in range(self._token_list.count())
            if (item := self._token_list.item(index)) is not None
            and item.checkState() is Qt.CheckState.Checked
        ]
        self._vm.set_unlock_keys([fp for fp in fingerprints if fp])
        # Dropping the passphrase is only offered while a token is ticked;
        # un-ticking the last one silently re-arms the passphrase requirement
        # so the form can never ask for a vault nothing can open.
        has_token = bool(self._vm.unlock_keys)
        self._token_only_check.setEnabled(has_token)
        if not has_token and self._token_only_check.isChecked():
            self._token_only_check.setChecked(False)
        self._update_button()

    def _on_token_only_toggled(self, checked: bool) -> None:
        self._vm.set_token_only(checked)
        self._token_only_warning.setVisible(checked)
        self._pp_box.setEnabled(not checked)
        if checked:
            self._master_pp.clear()
            self._confirm_pp.clear()
            self._vm.set_master_passphrase("")
            self._vm.set_confirm_passphrase("")
            self._pp_mismatch.setText("")
        self._update_button()

    def _connect_signals(self) -> None:
        self._vm.keys_loaded.connect(self._on_keys_loaded)
        self._token_list.itemChanged.connect(lambda _item: self._on_token_selection_changed())
        self._token_only_check.toggled.connect(self._on_token_only_toggled)
        self._vm.loading_changed.connect(self._on_loading)
        self._vm.operation_succeeded.connect(self._on_success)
        self._vm.operation_failed.connect(self._on_error)
        self._vm.key_unlock_state_changed.connect(self._on_key_unlock_changed)

        self._key_list.itemSelectionChanged.connect(self._on_key_selection)
        self._key_list.itemClicked.connect(self._on_item_clicked)
        self._btn_browse.clicked.connect(self._browse)
        self._path_field.textChanged.connect(self._on_path_changed)
        self._desc_field.textChanged.connect(self._vm.set_description)
        self._master_pp.passphrase_changed.connect(self._on_master_changed)
        self._confirm_pp.passphrase_changed.connect(self._on_confirm_changed)
        self._unlock_pp.passphrase_changed.connect(self._on_unlock_pp_changed)
        self._btn_unlock.clicked.connect(self._on_unlock_clicked)
        self._btn_token_unlock.clicked.connect(self._on_token_unlock_clicked)
        self._btn_export.clicked.connect(self._submit)

    # ------------------------------------------------------------------ keys

    # The display name is stored in this data role so prefix changes never
    # corrupt it (the previous approach sliced it back out of the item text).
    _NAME_ROLE = Qt.ItemDataRole.UserRole + 2
    # Where the key's private half lives, e.g. "YubiKey 12345678".
    _STORAGE_ROLE = Qt.ItemDataRole.UserRole + 3

    def _refresh_item_text(
        self, item: QListWidgetItem, fp: str, *, unlocked: bool, is_stub: bool
    ) -> None:
        name_part = item.data(self._NAME_ROLE) or fp[-16:]

        if is_stub:
            prefix = "☁ "
            item.setForeground(_COLOR_STUB)
        elif unlocked:
            prefix = "✓ "
            item.setForeground(_COLOR_UNLOCKED)
        else:
            prefix = "\U0001f512 "  # 🔒 (escaped: non-BMP literals trip some toolchains)
            item.setForeground(_COLOR_LOCKED)

        item.setText(prefix + name_part)

    def _item_for_fp(self, fp: str) -> QListWidgetItem | None:
        for i in range(self._key_list.count()):
            item = self._key_list.item(i)
            if item and item.data(Qt.ItemDataRole.UserRole) == fp:
                return item
        return None

    def _on_key_unlock_changed(self, fp: str, unlocked: bool) -> None:
        item = self._item_for_fp(fp)
        if item is None:
            return
        is_stub = bool(item.data(Qt.ItemDataRole.UserRole + 1))
        self._refresh_item_text(item, fp, unlocked=unlocked, is_stub=is_stub)
        self._update_button()

    # --------------------------------------------------------- item init text

    def _init_item_name(self, item: QListWidgetItem, key: KeyInfo) -> None:
        name_part = key.display_label
        is_stub = key.has_nothing_to_export
        prefix = "☁ " if is_stub else "\U0001f512 "
        color = _COLOR_STUB if is_stub else _COLOR_LOCKED
        item.setData(self._NAME_ROLE, name_part)
        item.setText(prefix + name_part)
        item.setForeground(color)

    def _on_keys_loaded(self, keys: list[KeyInfo]) -> None:
        self._key_list.clear()
        for key in keys:
            item = QListWidgetItem()
            item.setData(Qt.ItemDataRole.UserRole, key.fingerprint)
            item.setData(Qt.ItemDataRole.UserRole + 1, key.has_nothing_to_export)
            item.setData(self._STORAGE_ROLE, key.storage_label)
            self._init_item_name(item, key)
            self._key_list.addItem(item)
        self._populate_token_unlock(keys)

    # -------------------------------------------------------------- selection

    def _on_key_selection(self) -> None:
        fps = [
            item.data(Qt.ItemDataRole.UserRole)
            for item in self._key_list.selectedItems()
            if item.data(Qt.ItemDataRole.UserRole)
        ]
        self._vm.set_selected(fps)
        self._update_button()

    def _on_item_clicked(self, item: QListWidgetItem) -> None:
        fp: str | None = item.data(Qt.ItemDataRole.UserRole)
        if not fp:
            return
        is_stub = bool(item.data(Qt.ItemDataRole.UserRole + 1))
        self._active_fp = fp
        uid_text = item.text()[2:]  # strip prefix
        token_backed = not is_stub and self._vm.is_token_backed(fp)
        self._btn_token_unlock.setVisible(token_backed)
        if is_stub:
            device = item.data(self._STORAGE_ROLE) or "a smartcard"
            self._unlock_label.setText(
                f"☁ {uid_text}\n(Private key stays on {device} — the vault stores the "
                "public part only, so no passphrase is needed.)"
            )
            self._unlock_pp.setEnabled(False)
            self._btn_unlock.setEnabled(False)
        elif token_backed:
            # The passphrase field stays usable: a key enrolled with a token may
            # still have an emergency passphrase, and someone who knows it
            # should not have to go and find the token.
            self._unlock_label.setText(
                f"Unlock with your security key, or type the passphrase, for:\n{uid_text}"
            )
            self._unlock_pp.setEnabled(True)
            self._unlock_pp.clear()
            self._btn_unlock.setEnabled(False)
        else:
            self._unlock_label.setText(f"Enter passphrase for:\n{uid_text}")
            self._unlock_pp.setEnabled(True)
            self._unlock_pp.clear()
            self._btn_unlock.setEnabled(False)
            self._unlock_pp.setFocus()

    # --------------------------------------------------------- unlock actions

    def _on_unlock_pp_changed(self) -> None:
        has_text = bool(self._unlock_pp.text())
        self._btn_unlock.setEnabled(has_text and self._active_fp is not None)
        if self._active_fp:
            self._vm.set_key_passphrase(self._active_fp, self._unlock_pp.text())

    def _select_item(self, fp: str) -> None:
        """Include the key being unlocked; a second click had deselected it."""
        item = self._item_for_fp(fp)
        if item is not None:
            item.setSelected(True)

    def _on_unlock_clicked(self) -> None:
        if not self._active_fp:
            return
        fp = self._active_fp
        self._select_item(fp)
        self._vm.set_key_passphrase(fp, self._unlock_pp.text())
        if self._vm.unlock_key(fp):
            # Null active_fp BEFORE clear() so the passphrase_changed signal that
            # clear() fires does not call set_key_passphrase(fp, "") and wipe the
            # passphrase we just stored.
            self._active_fp = None
            self._unlock_pp.clear()
            self._unlock_pp.setEnabled(False)
            self._btn_unlock.setEnabled(False)
            self._unlock_label.setText("✓ Unlocked — click another key to continue.")
            self._btn_token_unlock.hide()

    def _on_token_unlock_clicked(self) -> None:
        """Let the token hand over the passphrase the user never had.

        The dialog does the PIN, the touch and the derivation on a worker
        thread; what comes back is the key's real passphrase, so from here on
        this key is unlocked exactly like a typed one.
        """
        unlock = self._vm.unlock_service
        fp = self._active_fp
        if unlock is None or not fp:
            return
        key = self._vm.key_info(fp)
        if key is None:  # pragma: no cover - the list is built from these
            return
        secret = request_token_secret(unlock, [key], self)
        if secret is None:
            return
        # Null active_fp before clearing the field, for the same reason the
        # typed path does: clear() fires passphrase_changed.
        self._active_fp = None
        self._select_item(fp)
        self._vm.set_key_secret(fp, secret)
        self._unlock_pp.clear()
        self._unlock_pp.setEnabled(False)
        self._btn_unlock.setEnabled(False)
        self._btn_token_unlock.hide()
        self._unlock_label.setText("✓ Unlocked with your security key — click another key.")

    # ------------------------------------------------------------------ path

    def _browse(self) -> None:
        path, _ = QFileDialog.getSaveFileName(
            self,
            "Save Vault File",
            "",
            "GPG Meister Vault (*.gpgm);;All Files (*)",
        )
        if path:
            if not path.endswith(".gpgm"):
                path += ".gpgm"
            self._path_field.setText(path)

    def _on_path_changed(self, text: str) -> None:
        self._vm.set_target_path(Path(text) if text else None)
        self._update_button()

    # ----------------------------------------------------------- passphrases

    def _on_master_changed(self) -> None:
        self._vm.set_master_passphrase(self._master_pp.text())
        self._check_pp_match()
        self._update_button()

    def _on_confirm_changed(self) -> None:
        self._vm.set_confirm_passphrase(self._confirm_pp.text())
        self._check_pp_match()
        self._update_button()

    def _check_pp_match(self) -> None:
        a = self._master_pp.text()
        b = self._confirm_pp.text()
        if b and a != b:
            self._pp_mismatch.setText("Passphrases do not match.")
        else:
            self._pp_mismatch.setText("")

    def _update_button(self) -> None:
        self._btn_export.setEnabled(self._vm.can_submit())

    # ---------------------------------------------------------------- loading

    def _on_loading(self, loading: bool) -> None:
        self._progress.setVisible(loading)
        self._btn_export.setEnabled(not loading and self._vm.can_submit())
        self._btn_browse.setEnabled(not loading)

    # ---------------------------------------------------------------- results

    def _on_success(self, result: object) -> None:
        if not isinstance(result, VaultDescriptor):
            return
        self._error_label.hide()
        self._result_label.setText(
            self.tr("Vault created successfully.") + "\n"
            f"File: {result.path}\n"
            f"Keys: {result.key_count}\n"
            f"SHA-256: {result.sha256[:32]}…"
        )
        self._result_label.setStyleSheet(text_style(COLOR_OK))
        self._result_label.show()
        self._unlock_label.setText("Click a key above to enter its passphrase.")
        self._btn_token_unlock.hide()
        self._active_fp = None

    def _on_error(self, msg: str) -> None:
        self._error_label.setText(msg)
        self._error_label.show()
        self._result_label.hide()
        # Passphrases never outlive an attempt, so the keys are locked again.
        self._active_fp = None
        self._unlock_pp.clear()
        self._unlock_pp.setEnabled(False)
        self._btn_unlock.setEnabled(False)
        self._btn_token_unlock.hide()
        self._unlock_label.setText("Click a key above to enter its passphrase.")

    def _submit(self) -> None:
        self._vm.submit()
        self._master_pp.clear()
        self._confirm_pp.clear()
