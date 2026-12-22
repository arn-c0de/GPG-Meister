# Security Policy

GPG Meister handles GPG keys, encrypted vaults, and decrypted content, so
security reports are treated as high priority.

## Supported versions

Fixes go to the newest published release and the active development branch.

## Reporting a vulnerability

Do not open a public GitHub issue for a suspected vulnerability. Report it
privately instead:

- Email: `arn-c0de@protonmail.com`
- GitHub profile: `https://github.com/arn-c0de`

If you are unsure whether something is security-relevant, report it privately.

Please include what you can of:

- a short summary and the expected impact
- the affected version or branch, and the platform (Linux, macOS, Windows)
- reproduction steps, and a proof of concept if you have one
- whether it can expose private key material, passphrases, decrypted content, metadata, or filesystem paths

## Disclosure process

1. Report the issue privately.
2. Allow time to reproduce and assess it.
3. Allow time for a fix and a release.
4. Public disclosure is coordinated once a fix is available or the risk is clearly understood.

## Scope

In scope:

- exposure of passphrases, private keys, or decrypted plaintext
- unsafe temporary file handling
- secrets written to the audit or diagnostic log
- vault format weaknesses
- bypasses of the GPG binary trust check
- signature verification that reports success incorrectly
- file-permission or local privilege mistakes that expose sensitive data

Usually lower priority unless there is a security impact: cosmetic UI issues,
documentation mistakes, and crashes without data exposure.

## Hardening

The [threat model](docs/threat-model.md) lists what the app protects against and
what it does not. The defensive measures are documented with the code they
belong to:

- [Security modules](docs/security.md): authenticated vault encryption, Argon2id, short-lived secret buffers
- [Startup](docs/startup.md): GPG binary whitelist and hash pinning, environment checks
- [Storage](docs/storage.md): dedicated GPG home, atomic writes, audit log separate from the diagnostic log
- [Services](docs/services.md): passphrases kept out of process arguments

These controls reduce risk. They do not replace careful review and responsible
disclosure.
