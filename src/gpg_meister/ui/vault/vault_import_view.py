"""Vault import wizard (planv2.md §14.4)."""

from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import QCoreApplication, Qt
from PySide6.QtWidgets import (
    QAbstractItemView,
    QFileDialog,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QRadioButton,
    QTableWidget,
    QTextEdit,
    QVBoxLayout,
    QWidget,
    QWizard,
    QWizardPage,
)

from gpg_meister.models.vault import VaultKeyEntry
from gpg_meister.security.vault_format import MAGIC
from gpg_meister.services.vault_service import VaultPreview, VaultService
from gpg_meister.ui.qt_helpers import read_only_cell
from gpg_meister.ui.theme import COLOR_ERROR, COLOR_MUTED, COLOR_OK, set_status, text_style
from gpg_meister.ui.vault.vault_credential import VaultCredential
from gpg_meister.ui.widgets.passphrase_field import PassphraseField
from gpg_meister.ui.worker import start_worker

_PAGE_FILE = 0
_PAGE_PREVIEW = 1
_PAGE_SELECT = 2
_PAGE_RESULT = 3


class _FilePage(QWizardPage):
    def __init__(self) -> None:
        super().__init__()
        self.setTitle(QCoreApplication.translate("VaultImportWizard", "Select vault file"))
        self.setSubTitle("Choose the .gpgm vault file to import from.")
        self._valid_vault = False
        layout = QVBoxLayout(self)

        path_row = QHBoxLayout()
        self._path_field = QLineEdit()
        self._path_field.setPlaceholderText("Vault file path…")
        self._path_field.setReadOnly(True)
        self._btn_browse = QPushButton("Browse…")
        path_row.addWidget(self._path_field, stretch=1)
        path_row.addWidget(self._btn_browse)
        layout.addLayout(path_row)

        self._info_label = QLabel()
        self._info_label.setWordWrap(True)
        layout.addWidget(self._info_label)

        layout.addStretch()

        self._btn_browse.clicked.connect(self._browse)
        self._path_field.textChanged.connect(self._on_path_changed)
        self.registerField("vault_path*", self._path_field)

    def _browse(self) -> None:
        path, _ = QFileDialog.getOpenFileName(
            self,
            "Open Vault File",
            "",
            "GPG Meister Vault (*.gpgm);;All Files (*)",
        )
        if path:
            self._path_field.setText(path)

    def _on_path_changed(self, text: str) -> None:
        self._valid_vault = False
        p = Path(text)
        if not p.exists():
            self._info_label.setText("")
            self._info_label.setStyleSheet("")
            self.completeChanged.emit()
            return

        if p.is_dir():
            set_status(self._info_label, "Please select a vault file, not a directory.", COLOR_ERROR)
            self.completeChanged.emit()
            return

        try:
            with p.open("rb") as fh:
                data = fh.read(len(MAGIC))
            if data != MAGIC:
                if p.suffix.lower() == ".sha256":
                    self._info_label.setText(
                        "This is a checksum file (.sha256). Please select the main vault file (.gpgm)."
                    )
                else:
                    set_status(self._info_label, "This does not appear to be a valid GPG Meister vault file.", COLOR_ERROR)
            else:
                size_kb = p.stat().st_size // 1024
                set_status(self._info_label, f"Valid vault format detected.  Size: {size_kb} KB", COLOR_OK)
                self._valid_vault = True
        except OSError:
            # Do not echo the raw OSError (it embeds the full path) into the UI.
            set_status(self._info_label, "Cannot read the selected file. Check that it exists and is readable.", COLOR_ERROR)
        self.completeChanged.emit()

    def isComplete(self) -> bool:
        return self._valid_vault


class _PassphrasePage(QWizardPage):
    def __init__(self, vault_svc: VaultService) -> None:
        super().__init__()
        self.setTitle("Unlock vault")
        self.setSubTitle(
            "Enter the master passphrase for this vault. "
            "The vault will be decrypted to preview its contents."
        )
        self._vault_svc = vault_svc
        self._preview: VaultPreview | None = None
        self._validated = False
        self._working = False
        # Whether this vault advertises a token slot. Tracked as state rather
        # than read back from widget visibility: the result page asks for the
        # unlock method after the wizard has moved on, at which point every
        # widget on this page reports itself hidden.
        self._card_available = False
        # Set once the user chose to open a vault despite a checksum mismatch;
        # the import re-opens the file and has to honour the same decision.
        self._skip_checksum = False

        layout = QVBoxLayout(self)

        # Shown only for vaults that were created with a token slot.
        self._mode_box = QWidget()
        mode_layout = QVBoxLayout(self._mode_box)
        mode_layout.setContentsMargins(0, 0, 0, 0)
        self._mode_hint = QLabel()
        self._mode_hint.setWordWrap(True)
        self._mode_hint.setStyleSheet(text_style(COLOR_OK))
        mode_layout.addWidget(self._mode_hint)
        self._mode_passphrase = QRadioButton("Master passphrase")
        self._mode_passphrase.setChecked(True)
        self._mode_card = QRadioButton("Smartcard PIN")
        mode_layout.addWidget(self._mode_passphrase)
        mode_layout.addWidget(self._mode_card)
        self._mode_box.hide()
        layout.addWidget(self._mode_box)

        self._pp_label = QLabel("Master passphrase:")
        self._pp_field = PassphraseField(show_strength=False)
        self._pp_field.setPlaceholderText("Vault master passphrase…")
        layout.addWidget(self._pp_label)
        layout.addWidget(self._pp_field)

        self._status_label = QLabel()
        self._status_label.setWordWrap(True)
        layout.addWidget(self._status_label)
        layout.addStretch()

        self._mode_passphrase.toggled.connect(lambda _on: self._on_mode_changed())
        self._mode_card.toggled.connect(lambda _on: self._on_mode_changed())

    def initializePage(self) -> None:
        self._validated = False
        self._working = False
        self._preview = None
        self._skip_checksum = False
        self._show_unlock_methods()

    def _show_unlock_methods(self) -> None:
        """Offer the token as an unlock method when the vault advertises one.

        Only the vault header is read here — no credential is needed to learn
        which methods a file supports.
        """
        self._mode_box.hide()
        self._card_available = False
        self._mode_passphrase.setChecked(True)
        try:
            info = self._vault_svc.unlock_info(Path(self.field("vault_path")))
        except Exception:
            # An unreadable or malformed header is reported by the unlock
            # attempt itself; here it just means "offer the default".
            return
        if not info.accepts_smartcard:
            return
        devices = ", ".join(slot.label or slot.fingerprint[-16:] for slot in info.smartcard_slots)
        self._mode_hint.setText(f"This vault can also be opened with: {devices}")
        self._mode_passphrase.setEnabled(info.accepts_passphrase)
        self._card_available = True
        self._mode_card.setChecked(not info.accepts_passphrase)
        self._mode_box.show()
        self._on_mode_changed()

    def _on_mode_changed(self) -> None:
        if self.uses_smartcard():
            self._pp_label.setText("Smartcard PIN:")
            self._pp_field.setPlaceholderText("PIN of the token that unlocks this vault…")
        else:
            self._pp_label.setText("Master passphrase:")
            self._pp_field.setPlaceholderText("Vault master passphrase…")

    def uses_smartcard(self) -> bool:
        return self._card_available and self._mode_card.isChecked()

    def preview(self) -> VaultPreview | None:
        return self._preview

    def skips_checksum(self) -> bool:
        return self._skip_checksum

    def passphrase(self) -> str:
        return self._pp_field.text()

    def clear_passphrase(self) -> None:
        self._pp_field.clear()

    def validatePage(self) -> bool:
        if self._validated:
            return True
        if self._working:
            return False
        if not self._pp_field.text().strip():
            self._status_label.setText(
                "PIN is required." if self.uses_smartcard() else "Passphrase is required."
            )
            self._status_label.setStyleSheet(text_style(COLOR_ERROR))
            return False

        self._skip_checksum = False
        set_status(self._status_label, "Decrypting vault… (this may take a moment)", COLOR_MUTED)
        self._start_preview()
        return False

    def _start_preview(self) -> None:
        """Decrypt the manifest in the background with the typed credential."""
        self._set_next_enabled(False)
        self._working = True
        vault_path = Path(self.field("vault_path"))
        credential = VaultCredential(
            self._pp_field.text().strip(), smartcard=self.uses_smartcard()
        )
        skip_checksum = self._skip_checksum

        def _do() -> VaultPreview:
            return credential.run(
                self._vault_svc.preview, source_path=vault_path, skip_checksum=skip_checksum
            )

        start_worker(_do, on_result=self._on_preview_result, on_error=self._on_preview_error)

    def _on_preview_result(self, result: object) -> None:
        self._working = False
        if not isinstance(result, VaultPreview):
            self._on_preview_error("Unexpected result from preview")
            return
        self._preview = result
        self._validated = True
        set_status(self._status_label, "Vault decrypted successfully.", COLOR_OK)
        self._set_next_enabled(True)
        self.wizard().next()

    def _on_preview_error(self, msg: str) -> None:
        self._working = False
        # VaultChecksumMismatchError surfaces as a specific message; show dialog.
        if "checksum" in msg.lower() and not self._skip_checksum:
            self._set_next_enabled(True)
            reply = QMessageBox.warning(
                self,
                "Vault Checksum Mismatch",
                "The vault's checksum does not match.\n"
                "The file may have been damaged during transfer.\n\n"
                "The vault content is cryptographically intact (AEAD verified).\n"
                "Open it anyway?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No,
            )
            if reply == QMessageBox.StandardButton.Yes:
                self._skip_checksum = True
                self._start_preview()
                return
            set_status(self._status_label, "Import cancelled.", COLOR_MUTED)
            return
        set_status(self._status_label, msg, COLOR_ERROR)
        self._set_next_enabled(True)

    def _set_next_enabled(self, enabled: bool) -> None:
        wiz = self.wizard()
        if wiz is not None:
            btn = wiz.button(QWizard.WizardButton.NextButton)
            if btn is not None:
                btn.setEnabled(enabled)


class _SelectPage(QWizardPage):
    def __init__(self) -> None:
        super().__init__()
        self.setTitle(QCoreApplication.translate("VaultImportWizard", "Select keys to import"))
        self.setSubTitle("Choose which keys from the vault to import into your keyring.")
        self._keys: tuple[VaultKeyEntry, ...] = ()

        layout = QVBoxLayout(self)
        self._meta_label = QLabel()
        self._meta_label.setTextFormat(Qt.TextFormat.PlainText)
        self._meta_label.setWordWrap(True)
        layout.addWidget(self._meta_label)

        self._table = QTableWidget(0, 4)
        self._table.setHorizontalHeaderLabels(["User ID", "Fingerprint", "Has private key", "Expires"])
        self._table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self._table.setSelectionMode(QAbstractItemView.SelectionMode.MultiSelection)
        self._table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self._table.horizontalHeader().setStretchLastSection(True)
        self._table.verticalHeader().hide()
        layout.addWidget(self._table, stretch=1)

        sel_row = QHBoxLayout()
        btn_all = QPushButton("Select All")
        btn_none = QPushButton("Select None")
        btn_all.clicked.connect(self._table.selectAll)
        btn_none.clicked.connect(self._table.clearSelection)
        sel_row.addWidget(btn_all)
        sel_row.addWidget(btn_none)
        sel_row.addStretch()
        layout.addLayout(sel_row)

        self._table.itemSelectionChanged.connect(self.completeChanged.emit)

    def initializePage(self) -> None:
        pp_page = self.wizard().page(_PAGE_PREVIEW)
        if not isinstance(pp_page, _PassphrasePage):
            return
        preview = pp_page.preview()
        if preview is None:
            return
        self._keys = preview.keys
        self._meta_label.setText(
            f"Vault created: {preview.created_at.strftime('%Y-%m-%d %H:%M UTC')}  |  "
            f"App version: {preview.app_version}  |  "
            f"Description: {preview.description or '(none)'}"
        )
        self._table.setRowCount(len(self._keys))
        for row, entry in enumerate(self._keys):
            exp = entry.expires_at.strftime("%Y-%m-%d") if entry.expires_at else "no expiry"
            self._table.setItem(row, 0, read_only_cell(entry.primary_user_id))
            self._table.setItem(row, 1, read_only_cell(entry.fingerprint[-16:]))
            self._table.setItem(row, 2, read_only_cell("yes" if entry.has_private_key else ""))
            self._table.setItem(row, 3, read_only_cell(exp))
        self._table.selectAll()

    def selected_fingerprints(self) -> list[str]:
        rows = {idx.row() for idx in self._table.selectedIndexes()}
        return [self._keys[r].fingerprint for r in sorted(rows) if r < len(self._keys)]

    def isComplete(self) -> bool:
        return bool({idx.row() for idx in self._table.selectedIndexes()})


class _ResultPage(QWizardPage):
    def __init__(self, vault_svc: VaultService) -> None:
        super().__init__()
        self.setTitle(QCoreApplication.translate("VaultImportWizard", "Import complete"))
        self._vault_svc = vault_svc
        self._imported: list[str] = []

        layout = QVBoxLayout(self)
        self._log = QTextEdit()
        self._log.setReadOnly(True)
        layout.addWidget(self._log)

    def initializePage(self) -> None:
        wizard = self.wizard()
        pp_page = wizard.page(_PAGE_PREVIEW)
        sel_page = wizard.page(_PAGE_SELECT)
        if not isinstance(pp_page, _PassphrasePage) or not isinstance(sel_page, _SelectPage):
            return

        preview = pp_page.preview()
        if preview is None:
            self._log.setPlainText("No vault preview available.")
            return

        fps = sel_page.selected_fingerprints()
        if not fps:
            self._log.setPlainText("No keys were selected.")
            return

        vault_path = Path(self.field("vault_path"))

        skip_checksum = pp_page.skips_checksum()
        credential = VaultCredential(
            pp_page.passphrase().strip(), smartcard=pp_page.uses_smartcard()
        )
        # The passphrase is now held in SecureBytes; clear the input field
        # immediately rather than from a worker callback, which could fire
        # after the wizard (and the field) has been destroyed.
        pp_page.clear_passphrase()

        self._log.setPlainText("Importing keys…")
        self._set_finish_enabled(False)

        def _do() -> list[str]:
            return credential.run(
                self._vault_svc.import_keys,
                source_path=vault_path,
                fingerprints=fps,
                skip_checksum=skip_checksum,
            )

        start_worker(
            _do,
            on_result=self._on_import_done,
            on_error=self._on_import_error,
            on_finished=lambda: self._set_finish_enabled(True),
        )

    def _on_import_done(self, result: object) -> None:
        if not isinstance(result, list):
            self._log.setPlainText("Import failed: unexpected result.")
            return
        self._imported = result
        lines = [f"Successfully imported {len(result)} key(s):\n"]
        for fp in result:
            lines.append(f"  • {fp}")
        self._log.setPlainText("\n".join(lines))

    def _on_import_error(self, msg: str) -> None:
        self._log.setPlainText(f"Import failed: {msg}")

    def _set_finish_enabled(self, enabled: bool) -> None:
        wiz = self.wizard()
        if wiz is not None:
            btn = wiz.button(QWizard.WizardButton.FinishButton)
            if btn is not None:
                btn.setEnabled(enabled)

    def imported_fingerprints(self) -> list[str]:
        return list(self._imported)


class VaultImportWizard(QWizard):
    """Multi-step vault import wizard (planv2.md §14.4)."""

    def __init__(
        self,
        vault_service: VaultService,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.setWindowTitle(QCoreApplication.translate("VaultImportWizard", "Import from Vault"))
        self.setWizardStyle(QWizard.WizardStyle.ModernStyle)
        self.setMinimumSize(640, 480)

        self._file_page = _FilePage()
        self._pp_page = _PassphrasePage(vault_service)
        self._select_page = _SelectPage()
        self._result_page = _ResultPage(vault_service)

        self.addPage(self._file_page)
        self.addPage(self._pp_page)
        self.addPage(self._select_page)
        self.addPage(self._result_page)

    def imported_fingerprints(self) -> list[str]:
        return self._result_page.imported_fingerprints()
