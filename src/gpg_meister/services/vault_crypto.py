"""Encrypts vault payloads and recovers their keys from passphrase slots."""

from __future__ import annotations

import base64
from collections.abc import Callable

from gpg_meister.models.kdf_params import (
    MAX_IMPORT_MEMORY_COST_KB,
    MAX_IMPORT_PARALLELISM,
    MAX_IMPORT_TIME_COST,
    MIN_MEMORY_COST_KB,
    MIN_TIME_COST,
    KDFParams,
)
from gpg_meister.models.vault import (
    MAX_VAULT_KEY_SLOTS,
    VAULT_FORMAT_VERSION_SLOTS,
    CipherAlgorithm,
    CipherParams,
    KDFFields,
    VaultHeader,
    VaultKeySlot,
    VaultSlotType,
)
from gpg_meister.security.aead import encrypt as aead_encrypt
from gpg_meister.security.aead import generate_nonce
from gpg_meister.security.errors import DecryptionError, VaultFormatError
from gpg_meister.security.kdf import derive_key, generate_salt
from gpg_meister.security.secure_bytes import (
    SecureBytes,
    zero_mutable_buffer,
)
from gpg_meister.security.vault_format import pack as vault_pack
from gpg_meister.security.vault_keyslots import (
    generate_file_key,
    unwrap_with_passphrase,
    wrap_with_passphrase,
)
from gpg_meister.services.errors import (
    VaultServiceError,
)


def _build_header(
    *,
    cipher: CipherAlgorithm,
    salt: bytes,
    nonce: bytes,
    params: KDFParams,
) -> VaultHeader:
    return VaultHeader(
        kdf=KDFFields.from_params(params, salt),
        cipher=CipherParams(
            algorithm=cipher,
            nonce_b64=base64.b64encode(nonce).decode("ascii"),
        ),
    )


def validate_import_kdf(params: KDFParams) -> None:
    if params.time_cost < MIN_TIME_COST or params.memory_cost < MIN_MEMORY_COST_KB:
        raise VaultFormatError("vault KDF parameters are below the import safety floor")
    if (
        params.time_cost > MAX_IMPORT_TIME_COST
        or params.memory_cost > MAX_IMPORT_MEMORY_COST_KB
        or params.parallelism > MAX_IMPORT_PARALLELISM
    ):
        raise VaultFormatError("vault KDF parameters exceed import safety limits")


def encrypt_payload(
    plaintext: bytearray,
    master_passphrase: SecureBytes,
    *,
    params: KDFParams,
    cipher: CipherAlgorithm,
) -> bytes:
    """Derive the vault key and pack ``plaintext`` into an encrypted binary frame.

    ``plaintext`` is zeroed as soon as the ciphertext exists.
    """
    salt = generate_salt(params.salt_len)
    nonce = generate_nonce()
    header = _build_header(cipher=cipher, salt=salt, nonce=nonce, params=params)

    with derive_key(master_passphrase, salt, params) as vault_key:
        frame, header_bytes = vault_pack(header, b"")
        ciphertext = aead_encrypt(
            plaintext=plaintext,
            key=vault_key,
            nonce=nonce,
            associated_data=header_bytes,
            cipher=cipher,
        )
        zero_mutable_buffer(plaintext)
        # Repack with the real ciphertext now that we have it. The header
        # bytes are deterministic, so the second pack yields the same
        # AAD bytes used during encryption.
        frame, _ = vault_pack(header, ciphertext)
    return frame


def encrypt_payload_with_slots(
    plaintext: bytearray,
    master_passphrase: SecureBytes | None,
    *,
    params: KDFParams,
    cipher: CipherAlgorithm,
    wrap_for_keys: Callable[[SecureBytes], tuple[VaultKeySlot, ...]],
) -> bytes:
    """Encrypt ``plaintext`` under a random file key wrapped into several slots.

    The passphrase slot comes first when there is one: it is the fallback that
    keeps a lost or broken token from taking the backup with it. Omitting it
    yields a token-only vault, which the caller must have had confirmed.
    ``wrap_for_keys`` adds the OpenPGP slots (one per smartcard key) and is
    injected so this function stays free of the GPG subprocess.

    ``plaintext`` is zeroed as soon as the ciphertext exists.
    """
    nonce = generate_nonce()
    with generate_file_key() as file_key:
        passphrase_slots = (
            ()
            if master_passphrase is None
            else (wrap_with_passphrase(file_key, master_passphrase, params=params, cipher=cipher),)
        )
        slots = (*passphrase_slots, *wrap_for_keys(file_key))
        if not slots:  # pragma: no cover - callers reject this earlier
            raise VaultServiceError("a vault needs at least one unlock method")
        if len(slots) > MAX_VAULT_KEY_SLOTS:
            raise VaultServiceError("too many unlock methods for one vault")
        header = VaultHeader(
            version=VAULT_FORMAT_VERSION_SLOTS,
            cipher=CipherParams(
                algorithm=cipher,
                nonce_b64=base64.b64encode(nonce).decode("ascii"),
            ),
            key_slots=slots,
        )
        _frame, header_bytes = vault_pack(header, b"")
        ciphertext = aead_encrypt(
            plaintext=plaintext,
            key=file_key,
            nonce=nonce,
            associated_data=header_bytes,
            cipher=cipher,
        )
        zero_mutable_buffer(plaintext)
        frame, _ = vault_pack(header, ciphertext)
    return frame


def unwrap_passphrase_slot(
    header: VaultHeader,
    master_passphrase: SecureBytes,
    *,
    cipher: CipherAlgorithm,
) -> SecureBytes:
    """Recover a v3 vault's file key from the first passphrase slot that opens.

    Slots are tried in order; a slot whose KDF parameters are outside the import
    safety limits is skipped rather than allowed to allocate on our behalf.
    """
    slots = header.slots_of(VaultSlotType.PASSPHRASE)
    if not slots:
        raise VaultServiceError("this vault cannot be opened with a passphrase")
    last_error: Exception | None = None
    for slot in slots:
        if slot.kdf is None:
            continue
        slot_params = slot.kdf.to_params()
        try:
            validate_import_kdf(slot_params)
            return unwrap_with_passphrase(
                slot, master_passphrase, params=slot_params, cipher=cipher
            )
        except (DecryptionError, VaultFormatError) as exc:
            last_error = exc
    raise last_error or DecryptionError("no key slot accepted this passphrase")
