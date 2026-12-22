---
title: Plan vs. code
---

# Plan vs. code

[`planv2.md`](dev/planv2.md) is the original design plan. It is still
useful for direction and rationale, and source files cite its sections. Where it
disagrees with the code, the code and [these docs](index.md) are the reference.

## What matches

- PySide6 UI, with the code split into models, services, storage, startup, security, and UI.
- `python-gnupg` as the GPG integration layer.
- Vault encryption with ChaCha20-Poly1305 or AES-256-GCM, keyed by Argon2id.
- A binary vault frame with a JSON header and an encrypted payload.
- XDG-style paths on POSIX, a separate audit log, and atomic writes for important files.

## What differs

| Topic | Plan | Code |
| --- | --- | --- |
| Models | Pydantic v2 dataclasses | Immutable Pydantic `BaseModel` classes ([models](models.md)) |
| MVVM | Strict MVVM | Qt widgets, signal-based viewmodels, service calls on background workers ([UI](ui.md)) |
| Import analysis | Safe import dry run | `KeyService.plan_import()` uses `python-gnupg` scan support and the current keyring instead of a custom subprocess parser ([services](services.md)) |

## What the code added

Security details the plan did not spell out:

- `GPGService` verifies required GPG options such as loopback pinentry, and checks that passphrases never reach subprocess `argv`.
- Vault parsing has explicit maximum sizes.
- Audit events use a whitelist, and forbidden payload keys are blocked at runtime.
- `SecureBytes` refuses pickling and zeroizes on close.
- GPG binary detection pins a hash for binaries outside the whitelist.

Features beyond the plan:

- A key usage context: `label`, `purpose`, `platform`, and `notes`, stored in SQLite, merged into `KeyInfo` by `KeyService`, and editable in the key detail dialog.
- [Smartcard support](smartcard.md), [FIDO2 security keys](security-key.md), version 3 vaults with key slots, and folder encryption.

---
[Docs home](index.md)
