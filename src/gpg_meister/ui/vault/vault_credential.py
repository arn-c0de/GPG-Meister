"""The credential a vault is opened with: its master passphrase or a card PIN."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any, TypeVar

from gpg_meister.security.errors import DecryptionError
from gpg_meister.security.password_policy import normalise_passphrase
from gpg_meister.security.secure_bytes import SecureBytes, secure_from_text

_T = TypeVar("_T")


class VaultCredential:
    """Holds one typed credential for exactly one vault operation.

    Built on the UI thread and handed to the worker, whose :meth:`run` wipes
    every buffer whatever the outcome.
    """

    def __init__(self, text: str, *, smartcard: bool) -> None:
        self._keyword = "smartcard_pin" if smartcard else "master_passphrase"
        typed = text if smartcard else normalise_passphrase(text)
        self._candidates: list[SecureBytes] = [secure_from_text(typed)]
        if typed != text:
            # Older vaults were sealed with the passphrase exactly as typed. A
            # PIN never gets a second candidate: it would cost a card attempt.
            self._candidates.append(secure_from_text(text))

    def run(self, operation: Callable[..., _T], **kwargs: Any) -> _T:
        """Call ``operation`` with the credential, then wipe it."""
        try:
            for candidate in self._candidates[:-1]:
                try:
                    return operation(**{self._keyword: candidate}, **kwargs)
                except DecryptionError:
                    continue
            return operation(**{self._keyword: self._candidates[-1]}, **kwargs)
        finally:
            self.close()

    def close(self) -> None:
        for candidate in self._candidates:
            candidate.close()
