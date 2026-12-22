"""Slots written by an earlier release must keep opening.

``tests/data/passphrase_slots.json`` was generated once, by the code as it was
before both slot kinds shared ``security.passphrase_seal``. Never regenerate it
to make a test pass: a failure here means existing vaults or keys are locked out.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from gpg_meister.models.key_unlock import KeyUnlockSlot
from gpg_meister.models.vault import CipherAlgorithm, VaultKeySlot
from gpg_meister.security import key_unlock, vault_keyslots
from gpg_meister.security.errors import DecryptionError
from gpg_meister.security.secure_bytes import SecureBytes

VECTORS = json.loads(
    (Path(__file__).parent.parent / "data" / "passphrase_slots.json").read_text()
)


@pytest.mark.parametrize("cipher", list(CipherAlgorithm))
def test_existing_vault_slot_still_opens(cipher: CipherAlgorithm) -> None:
    slot = VaultKeySlot.model_validate(VECTORS[cipher.value]["vault_slot"])
    assert slot.kdf is not None
    with (
        SecureBytes.from_bytes(b"vector passphrase") as passphrase,
        vault_keyslots.unwrap_with_passphrase(
            slot, passphrase, params=slot.kdf.to_params(), cipher=cipher
        ) as file_key,
    ):
        assert file_key.to_bytes() == bytes(range(32))


@pytest.mark.parametrize("cipher", list(CipherAlgorithm))
def test_existing_key_slot_still_opens(cipher: CipherAlgorithm) -> None:
    slot = KeyUnlockSlot.model_validate(VECTORS[cipher.value]["key_slot"])
    assert slot.kdf is not None
    with (
        SecureBytes.from_bytes(b"vector passphrase") as passphrase,
        key_unlock.unwrap_with_passphrase(
            slot, passphrase, params=slot.kdf.to_params(), cipher=cipher
        ) as secret,
    ):
        assert secret.to_bytes() == b"key secret"


def test_a_vault_slot_cannot_be_replayed_as_a_key_slot() -> None:
    """The two kinds stay separated by the data bound into the AEAD tag."""
    cipher = CipherAlgorithm.CHACHA20_POLY1305
    vault = VECTORS[cipher.value]["vault_slot"]
    forged = KeyUnlockSlot.model_validate(
        {
            **VECTORS[cipher.value]["key_slot"],
            "wrapped_secret_b64": vault["wrapped_key_b64"],
            "nonce_b64": vault["nonce_b64"],
            "kdf": vault["kdf"],
        }
    )
    assert forged.kdf is not None
    with (
        SecureBytes.from_bytes(b"vector passphrase") as passphrase,
        pytest.raises(DecryptionError),
    ):
        key_unlock.unwrap_with_passphrase(
            forged, passphrase, params=forged.kdf.to_params(), cipher=cipher
        )
