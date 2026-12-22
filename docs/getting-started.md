---
title: Getting started
---

# Getting started

This page walks through the first things to do in GPG Meister. The same steps
are available in the app under **Help → First Steps**.

Install a release from the
[releases page](https://github.com/arn-c0de/GPG-Meister/releases), or run from
source as described in the
[README](https://github.com/arn-c0de/GPG-Meister#run-from-source). GnuPG 2.2 or
newer must be installed.

GPG Meister keeps its own keyring, separate from `~/.gnupg`. Keys you already
have there do not appear until you import them.

## Two passphrases

| Passphrase | Protects | Asked for when |
| --- | --- | --- |
| Key passphrase | One private key in the keyring | Decrypting, signing, exporting that key |
| Vault master passphrase | A vault backup file | Creating or opening a vault |

Use different ones. Neither is stored anywhere, so neither can be recovered.

## 1. Create a key

1. Open the **Keys** tab and click **New Key…**
2. Enter your name and email address.
3. Choose an algorithm. **Ed25519 + Curve25519** is recommended for new keys.
4. Set an expiry date. Two years is a good default.
5. Choose a passphrase. The strength meter tells you whether it is good enough.
6. Click **Create Key**.

Then back the key up right away ([step 5](#5-back-up-your-keys)).

If you have a hardware token, you can use it instead of a passphrase: see
[Smartcards and YubiKeys](smartcard.md) for tokens with the OpenPGP applet and
[Security keys (FIDO2)](security-key.md) for FIDO-only tokens.

## 2. Add someone's public key

To encrypt to another person you need their public key. Click
**Import Public Key…** on the **Keys** tab.

GPG Meister never fetches keys from key servers. Compare the fingerprint with
the owner over a channel you trust before relying on the key.

To give others your own public key, use **Messages → Share Key**.

## 3. Encrypt and decrypt

**Encrypt**

1. Open **Messages → Encrypt** and type or paste the message.
2. Click **Add** to choose one or more recipient keys.
3. Check each fingerprint in the recipient confirmation panel.
4. Tick **I have verified the recipients** and click **Encrypt**.
5. Copy the armored output and send it.

**Decrypt**

1. Open **Messages → Decrypt** and paste the armored PGP message.
2. Click **Decrypt** and enter your key passphrase when asked. For a key
   enrolled with a security key, click **Decrypt with security key…** instead.

Copied plaintext is cleared from the clipboard automatically, after 60 seconds
by default. The timeout is in Settings.

To encrypt a whole directory, use **Messages → Folders**. It produces a single
`*.tar.gpg` file, encrypted to a recipient key or with a passphrase.

## 4. Sign and verify

- **Messages → Sign** signs text with one of your private keys. For a key
  enrolled with a security key, click **Sign with security key…**.
- **Messages → Verify** checks a signed message and shows who signed it.

## 5. Back up your keys

A vault is one encrypted `.gpgm` file holding the keys you select.

1. Open **Vault → Export** and select the keys to back up.
2. Choose where to save the file, for example an encrypted USB drive.
3. Set a strong vault master passphrase.
4. Enter each key's passphrase to unlock it for export.
5. Click **Create Vault** and store the file somewhere safe.

The app reminds you when your last backup is more than 30 days old. The interval
is in Settings.

**Restore:** open **Vault → Import**, click **Open Import Wizard…**, choose the
file, and unlock it. The wizard shows the keys inside before anything is
imported, and you pick which ones to add.

A key held on a smartcard is backed up as a public key only; the private part
cannot leave the token.

## Troubleshooting

| Problem | What to do |
| --- | --- |
| Vault will not open, "wrong passphrase" | The vault master passphrase is not your key passphrase. Try the one you set when creating the vault. |
| Encryption fails with "no public key" | Import the recipient's public key first ([step 2](#2-add-someones-public-key)). |
| Signing fails with "bad passphrase" | The passphrase does not match the selected signing key. Check Caps Lock. |
| "Bad passphrase" for a key you just restored, although it is right | Check `gpg --version`. libgcrypt 1.12.0 (Ubuntu 26.04) can wrongly reject Curve25519 keys; update it to 1.12.1 or newer. The key and the vault are not damaged. |
| GnuPG not found at startup | Install it: `sudo apt install gnupg`, `sudo dnf install gnupg2`, `brew install gnupg`, or Gpg4win on Windows. |
| Asked to trust a GPG binary | Your `gpg` is outside the standard locations, or changed since you accepted it. See [Startup](startup.md#gpg-binary-trust-gpg_detectorpy). |
| Warning that the config file is world-readable | `chmod 600 ~/.config/gpg-meister/config.toml` |
| Smartcard or security key not detected | See the requirements in [Smartcards](smartcard.md#which-tokens-work-and-what-has-to-be-installed) or [Security keys](security-key.md#requirements). |

---
[Docs home](index.md) · Next: [Threat model](threat-model.md) · Related: [Smartcards and YubiKeys](smartcard.md) · [Security keys (FIDO2)](security-key.md)
