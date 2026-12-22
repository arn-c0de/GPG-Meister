---
title: Startup
---

# Startup

`src/gpg_meister/app.py` is the entry point and composition root: it creates
every runtime dependency and passes it to the layer that needs it. The checks it
runs live in `src/gpg_meister/startup`.

## Launch sequence

1. Create the Qt application.
2. Resolve filesystem paths ([storage](storage.md)).
3. Configure diagnostic logging.
4. Load `AppConfig` from disk ([models](models.md)).
5. Install the UI translation.
6. Open the audit log.
7. Resolve a trusted GPG binary.
8. Run environment checks.
9. Create the metadata store and the [services](services.md).
10. Build the main window and its tabs ([UI](ui.md)).
11. Show the first-launch wizard if needed.
12. Show backup reminders and stale-backup warnings.
13. Enter the Qt event loop.

Startup opens the config file, the audit log, and the metadata database. It does
not load private keys: key material stays in the app's dedicated GPG home.

A hard failure in steps 7 or 8 shows a blocking error dialog and exits without
opening the main window.

## GPG binary trust (`gpg_detector.py`)

The app does not run whichever `gpg` comes first on `PATH`. `_resolve_gpg()` in
`app.py` calls `gpg_detector.detect()`, which accepts a binary only if:

- its canonical, symlink-resolved path is on the platform whitelist, or
- the user configured it explicitly and its SHA-256 hash matches the pinned one.

A binary outside the whitelist, or one whose hash changed since it was pinned,
is not run until the user accepts it in the trust dialog. Writable binaries and
whitelisted paths that resolve somewhere else are rejected.

## Environment checks (`environment_check.py`)

Run on every launch. Each check passes, stops startup, or returns a warning that
the main window shows as a banner. Core dumps are disabled where the platform
allows it.

| Check | Outcome |
| --- | --- |
| GnuPG version | Below 2.2 stops startup; below 2.4 warns |
| libgcrypt 1.12.0, which can reject valid imported Curve25519 keys | Warning |
| Trusted GPG path | Missing stops startup |
| Directory and config file permissions (`0700` / `0600`) | Warning |
| Required Python packages | Warning |
| `mlock` availability | Warning |
| Swap encryption (Linux, macOS) | Warning |

---
[Docs home](index.md) · Next: [Services](services.md) · Related: [Storage](storage.md)
