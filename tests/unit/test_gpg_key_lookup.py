from __future__ import annotations

import pytest

from gpg_meister.models.key_info import KeyInfo, TrustLevel
from gpg_meister.services.errors import GPGKeyNotFoundError
from gpg_meister.services.gpg_service import GPGService
from gpg_meister.services.message_service import enforce_recipient_policy
from tests.helpers import make_key

KEYS = [make_key(letter * 40, trust=TrustLevel.FULL) for letter in "ABC"]


class _CountingGPG(GPGService):
    def __init__(self) -> None:
        self.listings = 0

    def list_keys(self, *, secret: bool = False) -> list[KeyInfo]:
        self.listings += 1
        return KEYS


def test_several_keys_need_one_listing_and_keep_their_order() -> None:
    gpg = _CountingGPG()
    assert gpg.find_keys(["C" * 40, "A" * 40]) == [KEYS[2], KEYS[0]]
    assert gpg.listings == 1


def test_a_missing_key_is_named() -> None:
    with pytest.raises(GPGKeyNotFoundError, match="D" * 40):
        _CountingGPG().find_keys(["A" * 40, "D" * 40])


def test_checking_many_recipients_lists_the_keyring_once() -> None:
    gpg = _CountingGPG()
    enforce_recipient_policy(gpg, [key.fingerprint for key in KEYS], trust_confirmed=True)
    assert gpg.listings == 1
