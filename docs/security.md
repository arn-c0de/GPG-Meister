---
title: Security modules
---

# Security modules

`src/gpg_meister/security` holds the cryptographic primitives. It has no Qt,
GnuPG, or UI dependency, so it can be tested in isolation. Library exceptions
are wrapped in the classes from `errors.py` before they leave the package.

For what these primitives defend against, see the [threat model](threat-model.md).
To report a vulnerability, see the
[security policy](https://github.com/arn-c0de/GPG-Meister/blob/main/SECURITY.md).

| Module | Purpose |
| --- | --- |
| `secure_bytes.py` | Short-lived buffer for secrets |
| `kdf.py` | Argon2id key derivation |
| `aead.py` | Authenticated encryption |
| `vault_format.py` | Binary vault frame |
| `vault_payload.py` | Byte layout of a decrypted vault payload, including the legacy one |
| `passphrase_seal.py` | Passphrase sealing shared by both kinds of key slot |
| `vault_keyslots.py` | Key slots for version 3 vaults ([smartcards](smartcard.md#vaults-with-a-smartcard-slot)) |
| `key_unlock.py` | Wrapping a local key's passphrase per unlock method ([security keys](security-key.md)) |
| `password_policy.py` | Strength feedback for the vault master passphrase |

## `SecureBytes`

A writable in-memory buffer used as a context manager. It is zeroized on close,
locked with `mlock` where the system supports it, and cannot be pickled.

**Limitation:** Python cannot guarantee that no copy of a secret remains inside
CPython or a third-party library. `SecureBytes` shortens the exposure window; it
does not eliminate it.

## Key derivation (`kdf.py`)

Derives vault keys with Argon2id into a `SecureBytes`. Parameters are validated
before use, here and again in the [models](models.md), and salts are random. The
default is the high-memory profile; a benchmark helper supports profile tuning.

## Authenticated encryption (`aead.py`)

Supports `chacha20-poly1305` (default) and `aes-256-gcm` through
`generate_nonce()`, `encrypt()`, and `decrypt()`.

Every decryption failure returns the same generic error, so a caller cannot tell
whether the passphrase, the ciphertext, or the header was wrong.

## Vault frame (`vault_format.py`)

```
magic "GPGV" | version byte | header length | header JSON | ciphertext length | ciphertext
```

- Version 2 derives the payload key from the master passphrase. Version 3
  encrypts with a random key stored once per unlock method.
- The header is canonical JSON and is passed verbatim as AEAD associated data,
  so any change to it breaks decryption.
- Header and ciphertext sizes are capped, and oversized input is rejected before
  it is read.
- Trailing bytes are not allowed.

The models behind the header and manifest are described under
[Models](models.md#vault-models); the export and import workflow is under
[Services](services.md#vault_servicepy).

---
[Docs home](index.md) · Related: [Services](services.md) · [Storage](storage.md) · [Startup](startup.md)
