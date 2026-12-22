---
title: Storage
---

# Storage

`src/gpg_meister/storage` handles local files and non-secret application state.
It is part of the security posture, not only persistence: safe permissions,
crash-safe writes, audit integrity, and minimal metadata.

| Module | Role |
| --- | --- |
| `paths.py` | Platform-aware locations |
| `metadata_store.py` | SQLite metadata database |
| `audit_log.py` | Append-only audit trail |
| `log_config.py`, `secret_keys.py` | Diagnostic logging with redaction, and the deny-list both logs share |
| `atomic_write.py` | Crash-safe file writes |
| `file_lock.py` | Advisory locking for vault files |
| `permissions.py` | Permission checks and creation |
| `factory_reset.py` | Clearing all app-managed state |

## Where things live (`paths.py`)

POSIX systems follow the XDG Base Directory layout; Windows keeps everything
under `%APPDATA%\GPGMeister`.

| Directory | Contents |
| --- | --- |
| config | `config.toml` |
| data | `gnupg/` (the app's own GPG home), `vaults/`, `metadata.sqlite3` |
| state | `audit.log`, `diagnostic.log` |

## Metadata database (`metadata_store.py`)

Plain `sqlite3`, no ORM, timestamps as UTC ISO 8601.

| Table | Holds |
| --- | --- |
| `key_metadata` | Per fingerprint: `label`, `purpose`, `platform`, `notes`, import and last-used timestamps |
| `vault_record` | Vault exports that were made |
| `app_preferences` | Key-value preferences |
| `key_unlock_slot` | Sealed unlock slots for keys enrolled with a [security key](security-key.md) |

It never stores private keys, passphrases, or decrypted vault content. Unlock
slots hold only sealed copies of a key's passphrase. Older databases gain newer
columns through a migration step on open.

## Audit log (`audit_log.py`)

A separate channel from the diagnostic log, and deliberately stricter:

- only whitelisted event names are accepted,
- payload keys on the shared deny-list are rejected,
- records can be hash-chained,
- every record is flushed and synced when written.

The diagnostic log (`log_config.py`) redacts the same deny-listed keys.

## Safe file handling

- **`atomic_write.py`** writes to a temp file in the same directory, `fsync()`s
  it, replaces the target atomically, and syncs the parent directory on POSIX.
  Used for the config and for vaults.
- **`file_lock.py`** stops two app instances from writing the same vault. It
  uses `fcntl.flock` on POSIX and `msvcrt.locking` on Windows, on a lock file
  separate from the vault. The lock is advisory.
- **`permissions.py`** creates directories as `0700` and sensitive files as
  `0600`. On Windows the NTFS ACL of the user's profile is the real control, so
  nothing is enforced there.
- **`factory_reset.py`** works in two phases: the running app only writes a
  marker, and the next [startup](startup.md) deletes the data before the
  database, logs, or GPG home are opened.

---
[Docs home](index.md) · Related: [Services](services.md) · [Security](security.md) · [Startup](startup.md)
