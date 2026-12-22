"""Shared text colours for labels, so each meaning is defined exactly once."""

from __future__ import annotations

from PySide6.QtWidgets import QLabel

from gpg_meister.models.key_info import TrustLevel

COLOR_OK = "#006600"
COLOR_WARN = "#cc6600"
COLOR_ERROR = "#cc0000"
COLOR_MUTED = "#666666"
COLOR_TOKEN = "#006666"  # noqa: S105 - a colour, not a credential
COLOR_NEUTRAL = "#444444"
COLOR_PLACEHOLDER = "#888888"

TRUST_COLORS: dict[TrustLevel, str] = {
    TrustLevel.ULTIMATE: "#004400",
    TrustLevel.FULL: COLOR_OK,
    TrustLevel.MARGINAL: "#887700",
    TrustLevel.NEVER: COLOR_ERROR,
    TrustLevel.UNKNOWN: COLOR_MUTED,
}


def text_style(color: str, *, bold: bool = False) -> str:
    """Stylesheet for a label in ``color``."""
    return f"color: {color};" + (" font-weight: bold;" if bold else "")


def set_status(label: QLabel, text: str, color: str, *, bold: bool = False) -> None:
    """Set a label's text together with the colour that belongs to it."""
    label.setText(text)
    label.setStyleSheet(text_style(color, bold=bold))
