from __future__ import annotations

from typing import Any

import pytest

from gpg_meister.security.errors import DecryptionError
from gpg_meister.security.secure_bytes import SecureBytes
from gpg_meister.ui.vault.vault_credential import VaultCredential

# "é" typed as e + combining accent; normalisation turns it into one code point.
DECOMPOSED = "cafe\u0301 au lait"
COMPOSED = "caf\u00e9 au lait"


class _Vault:
    def __init__(self, opens_with: str) -> None:
        self._secret = opens_with.encode()
        self.tried: list[tuple[str, bytes]] = []
        self.buffers: list[SecureBytes] = []

    def open(self, **kwargs: Any) -> object:
        path = kwargs.pop("source_path")
        ((name, secret),) = kwargs.items()
        self.buffers.append(secret)
        self.tried.append((name, secret.to_bytes()))
        if secret.to_bytes() != self._secret:
            raise DecryptionError("wrong")
        return path


def test_normalised_passphrase_opens_the_vault_first() -> None:
    vault = _Vault(COMPOSED)
    credential = VaultCredential(DECOMPOSED, smartcard=False)
    assert credential.run(vault.open, source_path="v") == "v"
    assert vault.tried == [("master_passphrase", COMPOSED.encode())]


def test_vault_sealed_with_the_raw_passphrase_still_opens() -> None:
    vault = _Vault(DECOMPOSED)
    VaultCredential(DECOMPOSED, smartcard=False).run(vault.open, source_path="v")
    assert [secret for _, secret in vault.tried] == [COMPOSED.encode(), DECOMPOSED.encode()]


def test_a_wrong_pin_is_tried_only_once() -> None:
    vault = _Vault("other")
    with pytest.raises(DecryptionError):
        VaultCredential(DECOMPOSED, smartcard=True).run(vault.open, source_path="v")
    assert vault.tried == [("smartcard_pin", DECOMPOSED.encode())]


@pytest.mark.parametrize("opens_with", [COMPOSED, DECOMPOSED, "neither"])
def test_every_buffer_is_wiped_afterwards(opens_with: str) -> None:
    vault = _Vault(opens_with)
    credential = VaultCredential(DECOMPOSED, smartcard=False)
    if opens_with == "neither":
        with pytest.raises(DecryptionError):
            credential.run(vault.open, source_path="v")
    else:
        credential.run(vault.open, source_path="v")
    for buffer in credential._candidates:
        with pytest.raises(RuntimeError, match="closed"):
            buffer.view()
