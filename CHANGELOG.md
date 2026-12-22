# Changelog

All notable changes to this project will be documented in this file.

## [Unreleased]

### Security

- Importing a vault or public key no longer deletes a key you already had when
  the imported data happens to contain it as well. For a vault, that included the
  private key.
- A vault backup now includes the unlock methods of a key created with a security
  key. Its passphrase is generated and exists nowhere else, so the restored key
  could not be opened by anything, not even its emergency passphrase. **Create a
  new vault for such keys: earlier ones do not contain the unlock methods.**
- A vault backup now includes the private subkeys of a key whose primary key is
  kept offline. They were left out as if the key were on a smartcard.
- Importing a vault no longer reports success when GnuPG stored only the public
  half of a key.
- An encrypted folder containing a file name with a backslash can be decrypted
  again. Such files were encrypted without complaint and then refused.
- A user ID containing a Unicode line separator can no longer forge GnuPG status
  records, such as the report of which keys were imported.
- Binding a security key to an existing key now really checks the passphrase.
  While gpg-agent had the right one cached, a wrong one was accepted and sealed.
- A vault is no longer opened slot by slot with a card PIN the card has already
  rejected, which could use up all its attempts.
- Raised the `cryptography` floor to 50.0.0 for CVE-2026-69247
  (GHSA-g6cj-pr64-35w5): PKCS#7 `EnvelopedData` decryption reported
  `RecipientInfo` failures in distinguishable ways, giving an application that
  reflects the outcome a Bleichenbacher oracle against the content-encryption
  key. GPG Meister does not decrypt PKCS#7 — `cryptography` is used only for
  AES-GCM and ChaCha20-Poly1305 in `security/aead.py` — so no released version
  was exposed. The bump keeps the dependency floor out of the affected range.

### Added

**Encrypt and decrypt whole folders**

A new *Folders* sub-tab under Messages encrypts a complete folder, either to a
recipient key or with a passphrase, into a single `*.tar.gpg` file, and
decrypts such a file back into a folder.

- The folder is packed into a tar archive and encrypted by GnuPG; passphrase
  mode uses AES-256 and `--no-symkey-cache`, so gpg-agent does not remember
  the passphrase. Passphrases must pass the same strength policy as keys.
- Symlinks and special files are skipped when packing. Unpacking accepts only
  regular files and directories under one top-level folder and never
  overwrites an existing folder.
- Audit events: `folder_encrypted`, `folder_decrypted`, `folder_decrypt_failed`.

**Unlock a key with a FIDO2 security key**

Hardware tokens without the OpenPGP applet — the Security Key Series and other
FIDO-only devices — can now take the place of a key passphrase. Enter the
token's PIN, touch it, and the key opens. This needs no `scdaemon`, no `pcscd`,
and no card reader; the only new dependency is `fido2`.

- A GPG key has one passphrase, so the token does not become it. The passphrase
  is a random secret, and each unlock method stores its own AEAD-wrapped copy:
  one slot sealed under the 32 bytes the token derives through the WebAuthn
  `prf` extension, one under `Argon2id(emergency passphrase)`. Both yield the
  same secret, so enrolling a second token or retiring a lost one never
  rewrites the key. Same construction as version 3 vault key slots.
- Key creation offers *Unlock this key with a security key*. The passphrase is
  generated and never shown. An emergency passphrase is kept by default;
  dropping it produces a key only that token can ever open, and the dialog says
  so before the tick-box takes effect. Un-ticking the option re-arms the
  passphrase requirement, so the form cannot submit a key nothing can open.
- Existing keys can be bound to a token without being modified at all: the slot
  seals the passphrase the key already has. The passphrase is verified against
  the key first, so a slot can never hand back something GnuPG rejects.
- The Decrypt tab offers *Decrypt with security key…* once any key is enrolled.
  Derivation runs on a worker thread, because touching blocks for up to thirty
  seconds and a frozen window invites the user to unplug the token mid-operation.
- Recovered passphrases travel the existing hardened path — `SecureBytes` to an
  app-owned pipe to `--passphrase-fd`, never in `argv` — so no code in the
  encrypt, decrypt, or sign paths changed.
- Failures are separated by what the user must do about them: a missed touch (a
  YubiKey reports it with the same code as a refusal), a wrong PIN, a blocked
  PIN, a token that does not hold this key's credential, and missing Linux udev
  rules each say something different. A wrong PIN or missed touch stops
  immediately rather than trying the next enrolled token, because each retry
  spends another of the few attempts the token allows.
- Creating a key is ordered so it cannot leave one behind that nobody can open:
  if the slots cannot be stored after generation, the key — whose passphrase
  exists nowhere else — is deleted again rather than left in the keyring.

Documented in [docs/security-key.md](docs/security-key.md), including what this
does *not* protect against: the private key stays on disk, so an OpenPGP card
remains the stronger option where the hardware supports one.

### Fixed

**Lost data and misleading results**

- A private key that GnuPG could export only in part, or not at all, now stops the
  vault backup instead of leaving an incomplete backup that looks successful.
- Encrypting a folder no longer drops hard-linked files, and a failed run leaves
  an existing encrypted file of the same name untouched.
- Creating or opening a vault no longer changes the permissions of the folder it
  is in. Saving to folders owned by someone else (such as `/tmp`) works.
- Signatures made with a signing subkey show the signer's trust.
- GnuPG errors are recognised when the system language is not English.
- A locked audit log no longer makes a completed operation look failed.
- Opening the Decrypt tab no longer freezes the window while GnuPG lists keys.
- The Folders tab keeps the chosen recipient when the key list is refreshed.
- Encrypting to several recipients and exporting several keys to a vault list the
  keyring once instead of once per key.

**Logic and usability errors in the interface**

- Encrypt and Folders: changing the recipients withdraws the "verified"
  confirmation, and sending uses it up. Turning *Sign* off and on again no
  longer sends the message unsigned.
- Verify: the verdict disappears as soon as the text or signature is edited.
- Decrypt: messages from a signer whose public key is missing can be read; the
  signature is reported as not verifiable.
- The emergency passphrase of a key created with a security key now works
  wherever a passphrase is asked for. Signing, *Encrypt and sign*, and folder
  decryption can also use the security key directly.
- Vault import: "Open anyway" after a checksum mismatch now applies to the
  import as well, not only to the preview.
- Vault export: after a failed attempt the keys are shown as locked again.
- Settings that had no effect now work: vault cipher, KDF profile, backup
  reminder interval, reduced animations, and language (strings present in the
  catalogs). The clipboard delay applies without a restart. The import limit
  was raised to four Argon2 iterations so that vaults written with the
  *Balanced* profile can be opened.
- Keys: a custom label survives key creation, known public keys can be imported
  again to update them, the selection stays on the same key after a refresh,
  and old errors disappear after a successful reload.
- The key list is refreshed after the first-launch wizard and a vault import.
- An operation can no longer be started twice while it is running.
- A startup banner warns about libgcrypt 1.12.0 (shipped with Ubuntu 26.04),
  which can reject imported Curve25519 keys with "Bad passphrase" although the
  passphrase is right.

## [1.0.5] - 2026-07-29

Smartcard release: hardware tokens (YubiKey, Nitrokey, and other OpenPGP cards)
can now hold the keys GPG Meister works with, and can act as a second way to
unlock a vault backup.

### Added

**Smartcard-held keys**

- Keys whose private half lives on a token are recognised and labelled
  throughout the UI. A new **Storage** column on the Keys tab shows the device
  (`YubiKey 12345678`), with `Local`, `Public only`, and `Secret key elsewhere`
  for the other cases; the key details dialog and the signing-key pickers show
  the same information.
- Decrypting and signing with a card key ask for the **card PIN** instead of a
  passphrase, with the field, placeholder, and hint changing accordingly. The
  PIN travels the existing hardened path — `SecureBytes` to an app-owned pipe to
  `--passphrase-fd`, never in `argv` — because loopback pinentry lets gpg-agent
  ask us for the card PIN just as it asks for a passphrase.
- New **Smartcard** panel on the Keys tab shows the inserted card (device,
  serial, cardholder, reader, remaining PIN attempts) and the keys in its three
  slots, and links them into the app's isolated keyring. Slots whose public key
  is missing locally are called out, with the card's key URL when it has one.
- Card-specific failures are now distinguished from passphrase failures: an
  unplugged token or unavailable reader says so and asks for the token, and a
  rejected PIN warns that cards lock themselves after a few attempts.

**Card management**

- The smartcard panel can now change the user or admin PIN, unblock a locked
  user PIN with the admin PIN, move an existing private key onto the card, and
  generate a fresh key set on the device.
- These drive GnuPG's interactive editors through `--command-fd`, answering
  prompts **by keyword** rather than position, so a script that no longer matches
  a GnuPG version cannot answer the wrong question — notably "Replace existing
  keys?". An unscripted prompt aborts the run and reports which prompt was
  asked. `--batch` is dropped for these runs (GnuPG refuses its editors under
  it); loopback pinentry is kept, so PINs still never leave an app-owned pipe.
- Destructive actions are gated twice: the service refuses an occupied slot
  unless the caller passes an explicit overwrite flag, and the dialogs only pass
  it after the user types `REPLACE`. Moving a key also requires typing `MOVE`,
  since GnuPG leaves only a stub behind. Generating on-card keeps GnuPG's
  off-card backup of the encryption key on by default.
- Not verified against physical hardware — see `docs/smartcard.md`.

**Vaults unlockable by a smartcard**

- A vault can now be created with a token as an additional unlock method. Such
  vaults use format **version 3**: the payload is encrypted with a random file
  key that is wrapped once per unlock method ("key slot") — one slot for the
  master passphrase, one per selected token key. Opening the vault needs either.
- The master passphrase slot is written by default, so a lost or broken token
  cannot orphan a backup. Ticking *Token only* omits it, producing a vault the
  token alone can open; the option becomes available only once a token key is
  selected, and states plainly that losing the token destroys the backup.
- The vault import wizard offers "Smartcard PIN" as an unlock method when the
  file advertises one. Which methods a vault supports is read from its header
  alone, before any credential is entered.
- Vaults created without a token keep format version 2, byte-for-byte as before,
  so they remain readable by earlier releases.

### Fixed

- Field 15 of GnuPG's secret-key listing was read as "token serial" when it is
  in fact overloaded: `+` (secret key present locally), `#` (not available
  here), or a serial. Local keys were consequently flagged as stubs in the
  secret listing.
- The token serial is now carried into the public key listing as well, so
  smartcard-backed keys are recognisable everywhere instead of only in the
  secret listing. A serial that appears on a subkey (the common layout: offline
  primary, encryption subkey on the card) is attributed to its primary key.
- The smartcard panel explained why no token was found only when `gpg` happened
  to exit successfully. On the path GnuPG actually takes — exit code 2 — the
  cause was normalised to "no smartcard is available" before the panel saw it,
  so every specific hint was unreachable and the most common first-run failure,
  a missing `scdaemon` package, showed up as a bare "no token". GnuPG's own
  diagnostics now travel with the error.

### Documentation

- `docs/smartcard.md` names the tokens that work and the host packages needed.
  FIDO-only devices (the Security Key Series by Yubico) have no OpenPGP applet
  and cannot be used, and on Debian/Ubuntu `scdaemon` and `pcscd` are separate
  packages that `gnupg` does not pull in.

## [1.0.4] - 2026-05-29

Security and quality release following a full multi-angle audit. No remotely
exploitable vulnerabilities were found; the fixes below close locally-scoped
weaknesses and harden defense-in-depth.

### Security

**Signature verification**

- Signature validity is now derived from GnuPG's `[GNUPG:]` status records
  rather than the process exit code. Previously a message signed by a **revoked
  or expired key** (`REVKEYSIG` / `EXPKEYSIG` / `EXPSIG`) — for which gpg still
  exits 0 — was reported end-to-end as a valid signature, defeating revocation.
  A new `SignatureStatus` (`VALID` / `INVALID` / `REVOKED_KEY` / `EXPIRED_KEY` /
  `EXPIRED_SIG` / `ERROR` / `NONE`) is surfaced in the decrypt and verify views
  with the specific rejection reason. A signature is `VALID` only with
  `GOODSIG` + `VALIDSIG` and no downgrade record.

**Audit log**

- Added a monotonic `seq` counter to hash-chained records so front/middle
  truncation and record removal are detectable even if an attacker recomputes
  the hash links; `verify_chain` enforces seq contiguity. The chain is now
  documented honestly as "internally consistent", not cryptographically
  authentic (unkeyed SHA-256 is forgeable by a same-uid actor).
- `verify_chain` and the tail scan open the log and `.tip` with `O_NOFOLLOW`.
- Write failures are tracked and surfaced (`dropped_records` + an in-band
  `dropped_audit_records` field) instead of being silently swallowed.
- The sensitive-key deny-list is unified in one module, matched
  case-insensitively, and the diagnostic filter redacts recursively through
  nested dicts/lists.

**Clipboard**

- Copied secrets are now cleared from the clipboard on application quit (an
  `aboutToQuit` flush), not only by a timer that is lost if the app closes
  first. The configured auto-clear delay is honoured at every call site.

**In-memory secrets**

- `_zero_bytes_object` refuses to wipe length-≤1 `bytes` (CPython caches these
  as shared singletons; zeroing one corrupted interpreter-wide state, reachable
  from single-character passphrases), bails out on non-CPython runtimes, and
  reports failures instead of swallowing them. `SecureBytes` gained a `__del__`
  backstop and surfaces mlock failures.
- `kdf.derive_key` feeds the mutable bytearray to argon2 directly, only copying
  to immutable `bytes` on a real `TypeError`.
- The legacy "all-in-manifest" vault import keeps private-key armor as `bytes`
  (never decoded to an unzeroable `str`) and wipes the intermediates.

**UI**

- Unexpected exceptions no longer echo their raw text (file paths, key ids, gpg
  stderr) into the UI; a generic message with a correlation reference is shown
  and the detail is logged.
- The signing passphrase is read once at submit and never stored on the
  encrypt ViewModel; decrypted plaintext auto-clears after the clipboard delay
  and is scrubbed on hide; the passphrase "Show" toggle auto-reverts after 10 s.

**Storage & startup**

- Factory reset overwrites the metadata DB (and `-wal`/`-shm`), the audit and
  diagnostic logs, and vault files before deletion — not just the GPG home —
  and documents that secure erase is best-effort on SSD/CoW storage.
- `GPGService` pins the binary's SHA-256 for the session (including whitelisted
  binaries) and re-hashes before each invocation, catching an in-place rewrite
  of the same inode.
- The "core dumps could not be disabled" check is a strong warning instead of a
  hard startup block, so the app still launches on seccomp/musl/hardened hosts.
- `atomic_write` fchmods the fd after open so the mode is not weakened by umask;
  `MetadataStore` drops the thread-unsafe global umask juggling.

### Tooling

- `ruff` is clean across `src` and `mypy --strict` on `src` reports zero errors.
- Added a GitHub Actions CI workflow gating ruff, mypy(src) and pytest.
- The macOS bundle version is single-sourced from `gpg_meister.__version__`;
  `install.sh` detects non-Debian systems and exits with guidance.

## [1.0.3] - 2026-05-17

### Security

**Passphrase and key material lifetime in memory**

- Rewrote the GPG subprocess interface to deliver passphrases exclusively via OS
  pipes (`--passphrase-fd`). The passphrase is written to a kernel pipe and
  zeroed immediately after the pipe is flushed, rather than being held on the heap
  for the full duration of the GPG operation (up to 60 s).
- Zeroed all intermediate `bytes` objects produced by `.encode()` before they are
  abandoned to the garbage collector. Fixed 9+ call sites across all viewmodels
  (key creation, message decrypt/encrypt/sign, vault export, vault import) and the
  service layer (KDF, vault create/open).
- Zeroed the argon2 input bytes copy (`_secret`) in `kdf.derive_key()` via
  `_zero_bytes_object()` immediately after `hash_secret_raw()` returns.
- Zeroed `manifest_bytes` (full msgpack-serialised vault manifest containing all
  private key armored blocks) immediately after AEAD encryption, inside
  `vault_service.create()`.
- Zeroed the AEAD-decrypted vault plaintext (`plaintext`) after manifest parsing
  in `vault_service._open()`.
- Replaced loop-based memory zeroing with `ctypes.memset()` throughout, preventing
  JIT or compiler optimizations from eliding the wipe.
- Extracted `_zero_bytes_object()` as a shared helper in `secure_bytes.py` to
  eliminate duplicated CPython-internal zeroing code.

**Clipboard**

- Added platform-specific MIME sensitivity hints to all clipboard writes so that
  clipboard history managers (KDE, Windows, macOS) suppress capture of sensitive
  text (`x-kde-passwordManagerHint: secret`,
  `ExcludeClipboardContentFromMonitorProcessing`, `org.nspasteboard.TransientType`,
  etc.).
- Clipboard auto-clear uses independent per-copy timers with a snapshot comparison
  before clearing, so concurrent copies do not interfere with each other's timers.

**Vault**

- Added import KDF floor validation: vault headers with `time_cost` or
  `memory_cost` below the application minimum are rejected before AEAD decryption
  is attempted, preventing resource-exhaustion via crafted vault headers.
- Enforced 0o700 permissions on the vault parent directory at creation time (was
  world-readable 0o755).
- Vault format now explicitly rejects zero-length ciphertext before handing off to
  AEAD, producing a clearer error than a generic authentication failure.
- Tightened msgpack deserialization limits inside the vault service: `max_str_len`
  reduced from 256 MiB to 64 KiB (sufficient for any armored key string).
- Fixed TOCTOU race in `factory_reset.py`: `is_symlink()` check added immediately
  before `shutil.rmtree()` to close the window between the earlier `reject_symlink`
  call and the actual deletion.

**Key import — smuggled-key handling**

- Vault import now aborts with `ServiceError` and records `OUTCOME_FAILED` in the
  audit log if an unexpected key (not in the planned fingerprint set) cannot be
  removed from the keyring after import. Previously, the exception was swallowed
  and the audit entry was written before the deletion was even attempted.
- `key_service.import_armored()` applies the same fix: smuggled-key deletion
  failure is now audited and raises `ServiceError` instead of silently continuing.

**Audit log**

- Forbidden-key checks in `_check_payload_keys()` now recurse into nested
  `list`/`tuple` values, closing a bypass where sensitive data inside a sequence
  was not inspected.
- Hash-chained audit log writes a `.tip` file after each append;
  `verify_chain()` now compares the final hash against the tip file so tail
  truncation of the log is detectable.
- Audit log write failures (e.g. disk full) now fall back to stderr instead of
  propagating the `OSError`, preventing a storage error from appearing as a failed
  key operation to the user.
- Audit log and diagnostic log files are opened with `O_NOFOLLOW` on POSIX.

**GPG binary trust**

- GPG binary inode and device number are recorded at startup and verified before
  every invocation to detect binary substitution at runtime.

**SQLite / metadata store**

- Added `PRAGMA busy_timeout = 5000` so a second concurrent app instance waits up
  to 5 s for the write lock rather than immediately raising "database is locked".

### Added

- Per-key passphrase unlock UI for vault export: each private key selected for
  backup can be individually unlocked with its own GPG passphrase before the vault
  is written.
- App icon and logo displayed in the taskbar and title bar.
- Help view with inline tooltips on technical terms.
- Decryption help instructions in the Messages tab.
- `gpgmeister` entry-point alias; `install.sh` links it globally and bootstraps
  `uv` automatically using the official Astral installer.
- Two-key vault backup create/decrypt/import integration test.
- zram devices whitelisted in the swap encryption check (swap-in-RAM, no disk
  persistence).

### Fixed

- Passphrase for per-key vault unlock was cleared by a `QLineEdit.clear()` signal
  race: `active_fp` is now nulled before calling `clear()` so the resulting
  `passphrase_changed` signal cannot overwrite the stored passphrase with an empty
  string.
- Background `Worker` kept its `_Signals` QObject alive until cross-thread signal
  events are delivered via `QTimer.singleShot(0, _release)`, preventing silent
  signal drops under GC pressure.
- Smartcard (stub) key export errors in vault backup are handled gracefully; the
  key is included as public-only instead of aborting the backup.
- Vault export layout no longer clips the passphrase section on smaller windows.
- Inherited `VIRTUAL_ENV` environment variable cleared in the start script to
  prevent environment pollution.

### Maintenance

- Updated all dependencies.
- Entry-point renamed from `gpg-meister` to `gpgmeister` for shell ergonomics.

## [1.0.2] - 2026-05-14

### Security
- Fixed multiple vulnerabilities identified in the 2026-05-15 and 2026-05-14 audits.
- Enforced root ownership for whitelisted GPG binaries.
- Improved mlock detection and swap encryption checks.
- Added timeouts to all GPG operations.
- Restricted SecureBytes leakage in AEAD and KDF paths.
- Implemented atomic deletion for secret and public keys.
- Added device/inode tracking for GPG binary trust verification.
- Scoped trust settings and reduced passphrase lifetime.

### Added
- Key favorites: star toggle, delete guard, and grouped sorting.
- GPG trust-pinning dialog for non-whitelisted binaries.
- Share Key tab for exporting public keys.
- GnuPG module and home directory access to Flatpak packaging.

### Changed
- Moved blocking GPG and SQLite calls off the UI thread for better responsiveness.
- Simplified key deletion by removing redundant passphrase prompts.
- Increased maximum vault armor length to 8 MB.
- Switched project license to MIT.

### Fixed
- Duplicate backup banner and improved WarningBanner actions.
- Theme settings persistence.
- Stuck "New Key" action.
- Signal delivery in GUI workers.

### Documentation
- Added Security Policy and Code of Conduct.
- Added contribution guidelines.
- Updated README with screenshots and project status.

## [1.0.1] - 2026-05-12

### Added
- Initial release with core PGP management features.
- Support for encryption, decryption, signing, and verification.
- Vault management with export and import wizards.
- Audit logging for security-sensitive operations.
- Multi-language support (English and German).
- Automated GPG binary detection and hardening.

### Technical Foundation
- Phase 1: Foundation, crypto primitives, and core models.
- Phase 2: GPG integration and binary-path hardening.
- Phase 3: Storage primitives and service completion.
- Phase 4: UI shell and navigation.
- Phase 5: Key management views.
- Phase 6: Message operations (Encrypt/Decrypt/Sign/Verify).
- Phase 7: Vault views and backup reminders.
- Phase 8: Help system, settings, and end-to-end security tests.
- Phase 9: Packaging and release tooling.
