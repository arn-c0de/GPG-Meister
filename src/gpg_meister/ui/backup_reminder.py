"""Startup reminder for private keys without a recent vault backup (§14.3)."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING

from gpg_meister.ui.worker import start_worker

if TYPE_CHECKING:
    from gpg_meister.services.gpg_service import GPGService
    from gpg_meister.storage.metadata_store import MetadataStore
    from gpg_meister.ui.main_window import MainWindow


def is_backup_overdue(latest_vault_ts: str, reminder_days: int, now: datetime) -> bool:
    """Whether the newest vault is older than the reminder interval in Settings."""
    created = datetime.fromisoformat(latest_vault_ts)
    if created.tzinfo is None:
        created = created.replace(tzinfo=UTC)
    return now - created > timedelta(days=reminder_days)


def check_backup_staleness(
    gpg_svc: GPGService,
    metadata: MetadataStore,
    window: MainWindow,
    reminder_days: int,
) -> None:
    """Status-bar warning when private keys lack a recent vault backup (§14.3)."""
    def _do() -> list[object]:
        return [k for k in gpg_svc.list_keys() if k.has_private_key]

    def _on_result(private_keys: object) -> None:
        if not isinstance(private_keys, list) or not private_keys:
            return
        latest_vault_ts = metadata.latest_vault_timestamp()
        if latest_vault_ts is None:
            count = len(private_keys)
            window.show_status(
                f"No vault backup exists — {count} private key(s) are not backed up. "
                "Go to the Vault tab to create a backup.",
                timeout_ms=10_000,
            )
            return
        key_records = {r["fingerprint"]: r["import_timestamp"] for r in metadata.list_keys()}
        vault_ts: str = latest_vault_ts
        newer = [
            k for k in private_keys
            if (key_records.get(k.fingerprint) or "0") > vault_ts
        ]
        if newer:
            window.show_status(
                f"{len(newer)} private key(s) added since last vault backup. "
                "Go to the Vault tab to update your backup.",
                timeout_ms=10_000,
            )
        elif is_backup_overdue(vault_ts, reminder_days, datetime.now(UTC)):
            window.show_status(
                f"Your last vault backup is more than {reminder_days} day(s) old. "
                "Go to the Vault tab to create a new one.",
                timeout_ms=10_000,
            )

    start_worker(_do, on_result=_on_result)
