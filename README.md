# GPG Meister

<p align="center">
  <img src="logo.png" alt="GPG Meister Logo" width="140">
</p>

[![Release](https://img.shields.io/github/v/release/arn-c0de/GPG-Meister?color=1f6feb)](https://github.com/arn-c0de/GPG-Meister/releases)
[![Architecture](https://img.shields.io/badge/architecture-MVVM-1f6feb)](docs/index.md)
[![UI](https://img.shields.io/badge/UI-Qt%206-0A7EA4)](docs/ui.md)
[![Runtime](https://img.shields.io/badge/runtime-local--first-2ea043)](#security)
[![Crypto](https://img.shields.io/badge/crypto-GnuPG-F0B400)](docs/services.md)
[![Ask DeepWiki](https://deepwiki.com/badge.svg)](https://deepwiki.com/arn-c0de/GPG-Meister)

A local-first desktop app for GPG keys, encrypted and signed messages, and
encrypted key backups. All cryptography runs on your machine through GnuPG;
nothing is sent to a server.

> [!WARNING]
> GPG Meister is in active development. It is functional, but internal
> structures and the vault format may still change between releases. Keep
> independent backups of your GPG keys before updating.

**[Download](https://github.com/arn-c0de/GPG-Meister/releases)** (Linux, Windows, macOS) ·
**[Getting started](docs/getting-started.md)** ·
**[Documentation](docs/index.md)** ·
**[Changelog](CHANGELOG.md)**

## Features

| | |
| --- | --- |
| **Keys** | Create, import, inspect, and label GPG keys. |
| **Messages** | Encrypt, decrypt, sign, and verify text. |
| **Folders** | Encrypt or decrypt a whole folder to a recipient key or with a passphrase (Messages → Folders). |
| **Vault backups** | Export and import encrypted key vaults for backup or transfer. |
| **Smartcards** | Decrypt and sign with keys held on a YubiKey, Nitrokey, or other OpenPGP card, manage the card, and use it to unlock a vault. See [Smartcards and YubiKeys](docs/smartcard.md). |
| **Security keys** | Unlock a local key by touching a FIDO2 token instead of typing a passphrase. See [Security keys (FIDO2)](docs/security-key.md). |
| **Help** | Built-in help pages and a glossary of GPG concepts. |
| **Languages** | English and German; Spanish, French, and Turkish are partially translated. |

<img src="images/GPG-MEISTER-keys-page.png" alt="Key management" width="600">

<details>
<summary>More screenshots</summary>

<img src="images/GPG-MEISTER-encrypt-page.png" alt="Encryption" width="600">
<img src="images/GPG-MEISTER-decrypt-page.png" alt="Decryption" width="600">
<img src="images/GPG-MEISTER-vault.png" alt="Vault management" width="600">
<img src="images/GPG-MEISTER-help-page.png" alt="Help page" width="600">

</details>

## Security

- No cloud dependency: keys, messages, and metadata stay on your machine.
- Private keys and passphrases are never written to the config file or the metadata database.
- Vault backups use authenticated encryption (ChaCha20-Poly1305 or AES-256-GCM) with an Argon2id-derived key.
- The GnuPG binary is only run from a whitelisted path or after you pin its hash.
- Security-relevant events go to a separate append-only audit log.

Details: [Threat model](docs/threat-model.md) · [Security modules](docs/security.md) · [Startup checks and GPG trust](docs/startup.md) · [Storage](docs/storage.md).
Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md).

## Run from source

Requires GnuPG 2.2+ (2.4+ recommended), Python 3.11+, and [`uv`](https://docs.astral.sh/uv/).

```bash
git clone https://github.com/arn-c0de/GPG-Meister.git
cd GPG-Meister
uv sync --extra dev
uv run gpgmeister
```

On Debian/Ubuntu, `./install.sh` does the same and also installs the system
packages, links `gpgmeister` into `~/.local/bin`, and adds a desktop entry.
If the command is not found afterwards, add `~/.local/bin` to your `PATH`.

Smartcard support additionally needs `scdaemon` and `pcscd`; see
[Smartcards and YubiKeys](docs/smartcard.md).

## Development

```bash
uv run pytest          # tests
uv run ruff check .    # lint
uv run mypy            # types
uv run python scripts/check_doc_links.py   # links in README and docs
```

Packaging:

```bash
python scripts/build_translations.py   # compile .ts → .qm
./scripts/build_appimage.sh            # Linux AppImage
./scripts/generate_sbom.sh dist        # SBOM for the build
```

Built with Python, PySide6 (Qt 6), GnuPG via `python-gnupg`, and Pydantic v2.
The [documentation](docs/index.md) maps each source package to its page.

## Contributing

Translators are especially welcome; languages are tracked in
[issue #1](https://github.com/arn-c0de/GPG-Meister/issues/1). See
[CONTRIBUTING.md](CONTRIBUTING.md) for guidelines and the
[Code of Conduct](CODE_OF_CONDUCT.md).

## Contact

- Bugs and rough edges: [GitHub Issues](https://github.com/arn-c0de/GPG-Meister/issues)
- Maintainer: [arn-c0de](https://github.com/arn-c0de) · [arn-c0de@protonmail.com](mailto:arn-c0de@protonmail.com)

## License

MIT. See [LICENSE](LICENSE).
