"""Application-wide palette and stylesheet for the configured appearance."""

from __future__ import annotations

from PySide6.QtGui import QColor, QPalette
from PySide6.QtWidgets import QApplication

from gpg_meister.models.config import AppConfig, AppearanceMode
from gpg_meister.ui.qt_helpers import set_reduce_motion

_DEFAULT_STYLESHEET: str | None = None
_DEFAULT_PALETTE: QPalette | None = None


def apply_appearance(app: QApplication, config: AppConfig) -> None:
    set_reduce_motion(config.reduce_motion)
    remember_default_appearance(app)
    if config.appearance == AppearanceMode.LIGHT:
        app.setPalette(_light_palette(config.high_contrast))
        app.setStyleSheet(_DEFAULT_STYLESHEET or "")
        return

    if _DEFAULT_PALETTE is not None:
        app.setPalette(_DEFAULT_PALETTE)
    app.setStyleSheet(
        _default_mode_stylesheet(config.high_contrast)
        if config.high_contrast
        else (_DEFAULT_STYLESHEET or "")
    )


def remember_default_appearance(app: QApplication) -> None:
    global _DEFAULT_STYLESHEET, _DEFAULT_PALETTE
    if _DEFAULT_STYLESHEET is None:
        _DEFAULT_STYLESHEET = app.styleSheet()
    if _DEFAULT_PALETTE is None:
        _DEFAULT_PALETTE = QPalette(app.palette())


def _light_palette(high_contrast: bool) -> QPalette:
    palette = QPalette()
    window = QColor("#ffffff")
    base = QColor("#ffffff")
    text = QColor("#000000") if high_contrast else QColor("#1e1e1e")
    button = QColor("#ffffff")
    accent = QColor("#005fcc") if high_contrast else QColor("#2f6feb")
    mid = QColor("#000000") if high_contrast else QColor("#d0d7de")

    palette.setColor(QPalette.ColorRole.Window, window)
    palette.setColor(QPalette.ColorRole.WindowText, text)
    palette.setColor(QPalette.ColorRole.Base, base)
    palette.setColor(QPalette.ColorRole.AlternateBase, QColor("#f6f8fa"))
    palette.setColor(QPalette.ColorRole.ToolTipBase, base)
    palette.setColor(QPalette.ColorRole.ToolTipText, text)
    palette.setColor(QPalette.ColorRole.Text, text)
    palette.setColor(QPalette.ColorRole.Button, button)
    palette.setColor(QPalette.ColorRole.ButtonText, text)
    palette.setColor(QPalette.ColorRole.BrightText, QColor("#ffffff"))
    palette.setColor(QPalette.ColorRole.Link, accent)
    palette.setColor(QPalette.ColorRole.Highlight, accent)
    palette.setColor(QPalette.ColorRole.HighlightedText, QColor("#ffffff"))
    palette.setColor(QPalette.ColorRole.Mid, mid)
    return palette


def _default_mode_stylesheet(high_contrast: bool) -> str:
    if not high_contrast:
        return _DEFAULT_STYLESHEET or ""
    focus = "#ffd60a"
    return (_DEFAULT_STYLESHEET or "") + f"""
QLineEdit, QTextEdit, QPlainTextEdit, QComboBox, QSpinBox, QTableWidget, QTabWidget::pane, QGroupBox {{
    border: 1px solid #ffffff;
}}
QPushButton:focus, QLineEdit:focus, QTextEdit:focus, QComboBox:focus, QSpinBox:focus, QTableWidget:focus {{
    border: 2px solid {focus};
}}
"""
