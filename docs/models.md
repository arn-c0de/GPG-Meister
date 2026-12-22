---
title: Models
---

# Models

`src/gpg_meister/models` defines the validated data shapes every layer shares.
Most are immutable Pydantic `BaseModel` classes (`frozen=True`).

**Models are the trust boundary.** Raw data from GPG output, the TOML config,
vault files, or user input becomes a validated model before anything else
depends on it.

| Module | Defines |
| --- | --- |
| `key_info.py` | `KeyInfo`, the key record used by the UI and services |
| `message.py` | Result objects for encrypt, decrypt, sign, and verify |
| `vault.py` | Vault header, key entries, and manifest |
| `kdf_params.py` | `KDFParams` and the `high_memory` / `balanced` Argon2id profiles |
| `key_unlock.py` | `KeyUnlockSlot` and `FidoCredential`: how a local key's passphrase is handed back ([security keys](security-key.md)) |
| `smartcard.py` | `CardInfo`, card slots and PINs, and parsers for `gpg --card-status` and the card AID ([smartcards](smartcard.md)) |
| `config.py` | `AppConfig`, the non-secret settings |

## `KeyInfo`

Holds what GnuPG reports about a key: fingerprint, user IDs, algorithm, length,
creation and expiry time, revoked state, trust level, and whether the private
key is available. `KeyInfo.storage` says where the secret key lives: on this
computer, on a smartcard, offline, or public only.

It also carries four user context fields, `label`, `purpose`, `platform`, and
`notes`. These are not part of GPG; they come from the
[metadata database](storage.md) and are merged in by `KeyService`.

## Vault models

`CipherAlgorithm`, `CipherParams`, `KDFFields`, `VaultHeader`, `VaultKeyEntry`,
and `VaultManifest`.

- The **header** is unencrypted but authenticated. It holds only what is needed
  to derive or unwrap the vault key and locate the nonce.
- The **manifest** is encrypted and contains the key material.

Validation rejects unsafe input: base64 fields are checked, nonce length is
fixed, KDF values are bounded, and fingerprints are normalized. The on-disk
frame is described under [Security](security.md).

## `AppConfig`

Locale, appearance, cipher, KDF profile, clipboard clear timeout, backup
reminder interval, accessibility options, the pinned GPG binary
([startup](startup.md)), and audit settings. Passphrases are never part of it.

---
[Docs home](index.md) · Related: [Services](services.md) · [Security](security.md) · [Storage](storage.md)
