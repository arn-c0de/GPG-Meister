"""Small shared Qt construction helpers used across views.

These were previously copy-pasted into individual views — a monospace-font
probe in four places and a non-editable table cell in four. Centralised here so
the font candidate list and the cell flag are defined exactly once.
"""

from __future__ import annotations

import contextlib
import weakref
from collections.abc import Callable, Iterable

from PySide6.QtCore import Qt
from PySide6.QtGui import QFont, QFontDatabase
from PySide6.QtWidgets import QApplication, QComboBox, QLabel, QProgressBar, QTableWidgetItem

from gpg_meister.models.key_info import KeyInfo
from gpg_meister.ui.theme import COLOR_ERROR, text_style

_MONOSPACE_CANDIDATES = ("Cascadia Code", "Fira Code", "Consolas", "Courier New", "Monospace")


def monospace_font(point_size: int = 9) -> QFont:
    """Return a fixed-pitch font, preferring a known-good monospace family."""
    families = QFontDatabase.families()
    for candidate in _MONOSPACE_CANDIDATES:
        if candidate in families:
            font = QFont(candidate)
            font.setPointSize(point_size)
            return font
    font = QFont()
    font.setFixedPitch(True)
    font.setPointSize(point_size)
    return font


def read_only_cell(text: str) -> QTableWidgetItem:
    """A ``QTableWidgetItem`` the user cannot edit in place."""
    item = QTableWidgetItem(text)
    item.setFlags(item.flags() & ~Qt.ItemFlag.ItemIsEditable)
    return item


def error_label(*, word_wrap: bool = True) -> QLabel:
    """A hidden, red-text label for displaying error messages."""
    lbl = QLabel()
    lbl.setStyleSheet(text_style(COLOR_ERROR))
    if word_wrap:
        lbl.setWordWrap(True)
    lbl.hide()
    return lbl


def signing_key_label(key: KeyInfo) -> str:
    """Picker label for a private key, flagging the ones held on a token.

    Which device a signing key lives on changes what the user has to do (plug in
    the token, type a PIN, maybe touch it), so it belongs in the choice itself.
    """
    if key.is_on_smartcard:
        return f"{key.display_label} — {key.storage_label}"
    return key.display_label


def fill_key_combo(
    combo: QComboBox,
    keys: Iterable[KeyInfo],
    *,
    label: Callable[[KeyInfo], str] = lambda key: key.display_label,
) -> None:
    """Reload a key picker without quietly dropping the key the user chose."""
    selected = combo.currentData()
    combo.clear()
    for key in keys:
        combo.addItem(label(key), key)
        if isinstance(selected, KeyInfo) and selected.fingerprint == key.fingerprint:
            combo.setCurrentIndex(combo.count() - 1)


_reduce_motion = False
_busy_bars: weakref.WeakSet[QProgressBar] = weakref.WeakSet()


def _apply_motion(bar: QProgressBar) -> None:
    # Range 0..0 is Qt's animated "indeterminate" mode; a full static bar says
    # "busy" without moving.
    if _reduce_motion:
        bar.setRange(0, 1)
        bar.setValue(1)
    else:
        bar.setRange(0, 0)


def set_reduce_motion(on: bool) -> None:
    """Apply the "Reduce animations" setting to existing and future widgets."""
    global _reduce_motion
    if on == _reduce_motion:
        return
    _reduce_motion = on
    for effect in (
        Qt.UIEffect.UI_AnimateMenu,
        Qt.UIEffect.UI_FadeMenu,
        Qt.UIEffect.UI_AnimateCombo,
        Qt.UIEffect.UI_AnimateTooltip,
        Qt.UIEffect.UI_FadeTooltip,
    ):
        QApplication.setEffectEnabled(effect, not on)
    for bar in list(_busy_bars):
        with contextlib.suppress(RuntimeError):  # the C++ widget is already gone
            _apply_motion(bar)


def busy_bar() -> QProgressBar:
    """A hidden 4px progress bar for background operations of unknown length."""
    bar = QProgressBar()
    bar.setTextVisible(False)
    _apply_motion(bar)
    _busy_bars.add(bar)
    bar.setFixedHeight(4)
    bar.hide()
    return bar
