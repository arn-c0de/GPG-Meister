---
title: GPG Meister — Documentation
---

# GPG Meister Documentation

GPG Meister is a local-first GPG desktop app built with Qt 6. All cryptography
runs on your machine through GnuPG; nothing is sent to a server. Code,
installers, and the changelog are in the
[project repository](https://github.com/arn-c0de/GPG-Meister).

## Using the app

- [Getting started](getting-started.md) — first key, first message, first backup, and troubleshooting
- [Threat model](threat-model.md) — what the app protects against, and what it does not
- [Smartcards and YubiKeys](smartcard.md) — keys held on an OpenPGP card, PIN handling, card management, token-unlockable vaults
- [Security keys (FIDO2)](security-key.md) — unlock a local key by touching a FIDO-only token

## Architecture

A request flows top to bottom; each layer only calls the ones below it.

```
ui (views → viewmodels → workers)
  → services
      → GnuPG subprocess
      → security (KDF, AEAD, vault frame)
      → storage (config, SQLite metadata, audit log)
models are shared by every layer
```

| Package in `src/gpg_meister` | Role | Page |
| --- | --- | --- |
| `app.py`, `startup/` | Composition root, environment checks, GPG binary trust | [Startup](startup.md) |
| `ui/` | Qt views, viewmodels, widgets, background workers | [UI](ui.md) |
| `services/` | Application logic and GnuPG orchestration | [Services](services.md) |
| `security/` | Key derivation, authenticated encryption, secure memory, vault frame | [Security](security.md) |
| `storage/` | Paths, metadata database, audit log, safe file handling | [Storage](storage.md) |
| `models/` | Validated domain objects | [Models](models.md) |

**Security boundary:** private keys and passphrases are never stored in the
metadata database or the config file. They only pass through the GPG service,
the vault flow, and short-lived in-memory buffers.

## Project history

These are records of past decisions, not a description of the current code.

- [Plan vs. code](plan-vs-code.md) — where the implementation departed from the [original design plan](dev/planv2.md)
- [Security audit, 2026-05-29](dev/audit-2026-05-29.md)
- [Codebase quality audit, 2026-05-14](dev/codebase-quality-audit-2026-05-14.md)
- [1.0.2 security fixes](dev/1.0.2-sec-fixes.md)
