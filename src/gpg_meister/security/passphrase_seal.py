"""Sealing a secret under a passphrase, shared by vault and key-unlock slots.

Callers supply the associated data that separates their format from every other,
and check the opened secret themselves. Neither belongs here: a shared default
would let a slot of one kind be replayed as the other.
"""

from __future__ import annotations

import base64
from dataclasses import dataclass

from gpg_meister.models.kdf_params import KDFParams
from gpg_meister.models.vault import CipherAlgorithm, KDFFields
from gpg_meister.security.aead import decrypt as aead_decrypt
from gpg_meister.security.aead import encrypt as aead_encrypt
from gpg_meister.security.aead import generate_nonce
from gpg_meister.security.kdf import derive_key, generate_salt
from gpg_meister.security.secure_bytes import SecureBytes


@dataclass(frozen=True)
class PassphraseSeal:
    """A sealed secret in the encoding both slot models store."""

    wrapped_b64: str
    nonce_b64: str
    kdf: KDFFields


def seal(
    secret: SecureBytes,
    passphrase: SecureBytes,
    *,
    params: KDFParams,
    associated_data: bytes,
    cipher: CipherAlgorithm,
) -> PassphraseSeal:
    """Encrypt ``secret`` under ``Argon2id(passphrase)`` with a fresh salt and nonce."""
    salt = generate_salt(params.salt_len)
    nonce = generate_nonce()
    with derive_key(passphrase, salt, params) as key:
        wrapped = aead_encrypt(
            plaintext=secret.view(),
            key=key,
            nonce=nonce,
            associated_data=associated_data,
            cipher=cipher,
        )
    return PassphraseSeal(
        wrapped_b64=base64.b64encode(wrapped).decode("ascii"),
        nonce_b64=base64.b64encode(nonce).decode("ascii"),
        kdf=KDFFields.from_params(params, salt),
    )


def unseal(
    wrapped: bytes,
    passphrase: SecureBytes,
    *,
    salt: bytes,
    nonce: bytes,
    params: KDFParams,
    associated_data: bytes,
    cipher: CipherAlgorithm,
) -> bytes:
    """Decrypt a sealed secret; the caller must wipe the returned bytes."""
    with derive_key(passphrase, salt, params) as key:
        return aead_decrypt(
            ciphertext=wrapped,
            key=key,
            nonce=nonce,
            associated_data=associated_data,
            cipher=cipher,
        )
