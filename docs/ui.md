---
title: UI
---

# UI

`src/gpg_meister/ui` is built with PySide6 in a lightweight MVVM style. There is
no binding framework: views and viewmodels talk through Qt signals.

| Part | Does |
| --- | --- |
| View | Builds widgets and collects input |
| Viewmodel | Holds state, calls a [service](services.md), exposes results as signals |
| Worker | Runs the blocking call on a background thread |

Every feature follows the same path: the view collects input, the viewmodel
starts a service call on a worker, and the result is rendered back into the
widgets. The UI never performs cryptographic work itself.

## Structure

| Location | Contents |
| --- | --- |
| `main_window.py` | App shell: tabs, startup warning banners, status bar |
| `keys/` | Key list, creation, detail dialog, public key import, first-launch wizard, smartcard and card admin views |
| `messages/` | Encrypt, decrypt, sign, verify, folders, share key |
| `vault/` | Vault export and import wizard |
| `settings/`, `help/` | Settings tab; help pages and glossary |
| `widgets/` | Passphrase field, fingerprint label, clipboard button, warning banner, token unlock dialog |
| `errors/` | Maps service errors to user-facing messages |
| `worker.py`, `operation_viewmodel.py`, `card_probe.py` | Shared background-task plumbing |
| `theme.py`, `appearance.py` | Label colours; application palette and stylesheet |
| `backup_reminder.py` | Startup reminder about missing or old vault backups |
| `clipboard.py` | Sensitive copies with automatic clearing |
| `gpg_trust_dialog.py` | Accepting a GPG binary outside the whitelist ([startup](startup.md)) |

## Details worth knowing

- **`MainWindow`** starts with placeholder tabs; `app.py` installs the real
  views once the services are wired.
- **`Worker`** wraps a callable in a `QRunnable` and emits `result`, `error`,
  and `finished`. It keeps a Python reference to live workers so PySide does not
  garbage-collect them before the thread pool runs them.
- **`operation_viewmodel.py`** is the shared base for the message viewmodels,
  which all run the same background-operation lifecycle.
- **The key detail dialog** edits `label`, `platform`, `purpose`, and `notes`.
  The data is saved through `KeyService`, not written by the UI.
- **The token unlock dialog** replaces the passphrase field for keys enrolled
  with a [security key](security-key.md) and hands back the same kind of buffer,
  so callers are unchanged.

---
[Docs home](index.md) · Related: [Services](services.md) · [Models](models.md) · [Smartcards](smartcard.md)
