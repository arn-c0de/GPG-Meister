---
title: Services
---

# Services

`src/gpg_meister/services` holds the application logic. It sits between the
[UI](ui.md) and the [security](security.md), [storage](storage.md), and GnuPG
code. Services raise the classes in `errors.py`; the UI turns them into
user-facing messages.

| Module | Role |
| --- | --- |
| `gpg_service.py` | Adapter around GnuPG; the only place GPG commands are built |
| `gpg_process.py` | Starts GnuPG in a clean environment and serves its pipes |
| `gpg_parsing.py` | Turns raw GnuPG output into models and errors |
| `validation.py` | Input checks applied before any value reaches GPG |
| `key_service.py` | Key lifecycle with audit logging and metadata |
| `message_service.py` | Encrypt, decrypt, sign, verify |
| `folder_service.py` | Encrypt and decrypt whole folders |
| `vault_service.py` | Vault export and import |
| `vault_crypto.py` | Encrypts vault payloads, recovers keys from passphrase slots |
| `smartcard_service.py`, `card_scripts.py` | OpenPGP cards: detection, linking, card management ([smartcards](smartcard.md)) |
| `fido_service.py`, `key_unlock_service.py` | FIDO2 tokens as an unlock method for a local key ([security keys](security-key.md)) |
| `config_service.py` | Load and save `AppConfig` |

## `gpg_service.py`

One of the most security-sensitive files in the project.

- Runs GnuPG against the app's own home directory, never `~/.gnupg`.
- Enforces `--batch` and `--pinentry-mode loopback`, so no external Pinentry is spawned.
- Passes passphrases through an app-owned pipe, and asserts that none appears in `argv` rather than trusting the library.
- Converts raw GPG output into [models](models.md).

## `validation.py`

Pure functions that validate fingerprints, emails, user names, key lengths, and
expiry strings, and reject a passphrase that leaked into `argv`. They guard the
subprocess boundary and never call GPG themselves.

## `key_service.py`

The key API the UI uses. On top of `GPGService` it adds audit logging, import
conflict analysis, and local metadata.

- `list_keys()` and `find()` return `KeyInfo` with the user context merged in
  from the metadata database, so the UI never joins the two itself.
- `update_context()` saves `label`, `purpose`, `platform`, and `notes`.
- `plan_import()` classifies import conflicts against the current keyring
  without changing it.

## `message_service.py`

A thin wrapper for encrypt, decrypt, sign, and verify that adds audit logging
and stable result models. The sensitive subprocess handling stays in
`GPGService`.

## `folder_service.py`

- `encrypt_folder()` packs a folder into a tar archive and encrypts it to a
  recipient key (same recipient checks as messages) or symmetrically with a
  passphrase (AES-256). The output is a binary `*.tar.gpg` file.
- `decrypt_folder()` reverses that into a destination directory.

The plaintext archive exists only as a short-lived `0600` temp file next to the
output. Packing skips symlinks and special files. Unpacking accepts only regular
files and directories under one top-level folder, refuses to overwrite an
existing folder, and stages into a temp directory first, so a crafted archive
cannot write outside the destination.

## `vault_service.py`

The highest-level security workflow. It never writes plaintext key material to
disk.

**Export**

1. Validate fingerprints.
2. Acquire a file lock.
3. Export public or private key material from GPG.
4. Build a `VaultManifest`, including the unlock slots of keys bound to a security key.
5. Derive the vault key from the master passphrase, or generate one and wrap it per unlock method.
6. Encrypt the manifest.
7. Write the vault atomically, plus a SHA-256 sidecar.
8. Emit audit events.

**Import**

1. Open the vault and read its unlock methods from the header.
2. Decrypt and validate the manifest.
3. Preview the keys without changing the keyring.
4. Import the selected entries into GPG and restore their unlock slots.

The frame and ciphers are described under [Security](security.md#vault-frame-vault_formatpy);
locking and atomic writes under [Storage](storage.md).

## `config_service.py`

Loads and saves `AppConfig` as TOML. A missing file yields the defaults, loaded
data is validated by Pydantic, and writes are atomic. `None` values are omitted
because TOML has no null.

---
[Docs home](index.md) · Related: [UI](ui.md) · [Models](models.md) · [Security](security.md) · [Storage](storage.md)
