"""Background smartcard probe shared by the viewmodels that show card state."""

from __future__ import annotations

from PySide6.QtCore import SignalInstance

from gpg_meister.services.smartcard_service import CardSyncResult, SmartcardService
from gpg_meister.ui.worker import start_worker


class CardProbeMixin:
    """Adds :meth:`refresh_card` to a ``QObject`` with a ``card_changed`` signal."""

    card_changed: SignalInstance
    _smartcard: SmartcardService | None

    def refresh_card(self) -> None:
        """Probe the smartcard in the background and emit ``card_changed``.

        Silent by design: a missing reader or an unplugged token is a normal
        state, not an error worth interrupting the user with.
        """
        if self._smartcard is None:
            self.card_changed.emit(None)
            return
        start_worker(self._smartcard.sync, on_result=self._on_card_result)

    def _on_card_result(self, result: object) -> None:
        if isinstance(result, CardSyncResult):
            self.card_changed.emit(result)
