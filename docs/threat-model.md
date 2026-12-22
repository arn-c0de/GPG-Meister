---
title: Threat model
---

# Threat model

GPG Meister protects keys, messages, and backups against mistakes and against
attackers who get hold of your files. It does not protect against an attacker
who already controls your computer.

## Protected against

| Threat | Mitigation | Details |
| --- | --- | --- |
| Encrypting to the wrong recipient | Fingerprints must be confirmed before encrypting | [Getting started](getting-started.md#3-encrypt-and-decrypt) |
| Tampered or substituted GnuPG binary | Whitelisted paths; SHA-256 pinning for anything else | [Startup](startup.md#gpg-binary-trust-gpg_detectorpy) |
| Passphrase visible in the process list | Passed through an app-owned pipe, never `argv`; asserted at runtime | [Services](services.md#gpg_servicepy) |
| Shell or argument injection into GPG | No shell; every value validated before it reaches GPG | [Services](services.md#validationpy) |
| Tampering with a vault's payload or header | Authenticated encryption, with the header bound as associated data | [Security](security.md#vault-frame-vault_formatpy) |
| Guessing a vault passphrase | Argon2id with enforced parameter floors, plus a passphrase policy | [Security](security.md#key-derivation-kdfpy) |
| Learning why a decryption failed | One generic error for every failure | [Security](security.md#authenticated-encryption-aeadpy) |
| Half-written or concurrently written vaults | Atomic writes and a file lock | [Storage](storage.md#safe-file-handling) |
| A vault corrupted in transfer | SHA-256 sidecar file | [Services](services.md#vault_servicepy) |
| Secrets in logs | Shared deny-list for the audit and the diagnostic log | [Storage](storage.md#audit-log-audit_logpy) |
| Log edits hiding security events | Separate append-only audit log with hash chaining | [Storage](storage.md#audit-log-audit_logpy) |
| Other local users reading app files | `0700` directories and `0600` files, checked at startup | [Storage](storage.md#safe-file-handling) |
| Secrets lingering in memory, swap, or core dumps | Zeroized buffers, `mlock`, core dumps disabled, swap-encryption warning | [Security](security.md#securebytes), [Startup](startup.md#environment-checks-environment_checkpy) |
| Plaintext left in the clipboard | Automatic clearing after a timeout | [Getting started](getting-started.md#3-encrypt-and-decrypt) |
| Malicious folder archives | Unpacking is confined to one staged destination folder | [Services](services.md#folder_servicepy) |
| Losing keys with the computer | Encrypted vault backups and backup reminders | [Getting started](getting-started.md#5-back-up-your-keys) |

Memory protection is best effort: Python cannot guarantee that no copy of a
secret remains. Folder encryption is the one operation that writes plaintext to
disk, as a short-lived `0600` archive next to the output.

## Not protected against

| Threat | Why |
| --- | --- |
| Keyloggers and screen capture | Malware running as you can record passphrases as you type them. |
| Root or administrator access | Such a process can read memory and key files regardless of encryption. |
| A compromised operating system | A backdoored kernel or library can intercept any operation. |
| A GnuPG that was malicious when installed | Path and hash checks detect later tampering, not a backdoor shipped by the source. |
| Physical access without full-disk encryption | The keyring can be read from the disk. Use LUKS, BitLocker, or FileVault. |
| A very weak passphrase | Argon2id slows guessing; it cannot save a trivial passphrase. |
| Forged public keys | Keys are never fetched automatically. Verifying a fingerprint with its owner is up to you. |
| Quantum computers | RSA and Ed25519 are not quantum-resistant. |
| CPU side channels | A hardware-level threat outside the application. |

Hardware tokens change this picture in different ways. A key on an OpenPGP card
never leaves the card; a key unlocked by a FIDO2 token is still on disk. See
[Smartcards and YubiKeys](smartcard.md#limits) and
[Security keys (FIDO2)](security-key.md#what-this-does-not-protect-against).

## Deliberately not built

- Key server uploads or downloads.
- Cloud storage or any remote access.
- Storing a passphrase on disk.
- Unlocking GPG keys with the vault master passphrase.
- Custom cryptographic algorithms.

---
[Docs home](index.md) · Related: [Security modules](security.md) · [Getting started](getting-started.md) · [Security policy](https://github.com/arn-c0de/GPG-Meister/blob/main/SECURITY.md)
