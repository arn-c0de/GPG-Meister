"""Builders shared by the test modules."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from PySide6.QtWidgets import QApplication

from gpg_meister.models.key_info import KeyAlgorithm, KeyInfo


def qt_app() -> QApplication:
    """The process-wide QApplication, created on first use."""
    app = QApplication.instance() or QApplication([])
    assert isinstance(app, QApplication)
    return app


def make_key(fingerprint: str = "A" * 40, **overrides: Any) -> KeyInfo:
    """A valid Ed25519 key belonging to Alice; ``overrides`` replace any field."""
    fields: dict[str, Any] = {
        "user_ids": ("Alice <alice@example.org>",),
        "algorithm": KeyAlgorithm.EDDSA,
        "length": 255,
        "created_at": datetime(2026, 1, 1, tzinfo=UTC),
        **overrides,
    }
    return KeyInfo(fingerprint=fingerprint, **fields)
