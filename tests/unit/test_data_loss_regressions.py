"""Regressions where a logic error lost data or burned a credential."""

from __future__ import annotations

import os
import stat
import tarfile
from pathlib import Path
from types import SimpleNamespace

import pytest

from gpg_meister.models.vault import VaultSlotType
from gpg_meister.security.secure_bytes import SecureBytes
from gpg_meister.services.errors import GPGCardError, GPGCardPinError, GPGProcessError
from gpg_meister.services.folder_service import FolderService, _pack
from gpg_meister.services.gpg_parsing import evaluate_signature, parse_status
from gpg_meister.services.gpg_process import clean_env
from gpg_meister.services.key_service import remove_smuggled_key
from gpg_meister.services.vault_service import VaultService, _read_vault_bytes
from gpg_meister.storage import audit_log as audit_log_module
from gpg_meister.storage.audit_log import AuditLog
from gpg_meister.storage.file_lock import FileLock, FileLockTimeoutError


class _Audit:
    def __init__(self) -> None:
        self.events: list[tuple[str, dict[str, object]]] = []

    def emit(self, event: str, **payload: object) -> None:
        self.events.append((event, payload))


@pytest.mark.parametrize("separator", ["\u2028", "\u2029", "\u0085"])
def test_a_user_id_cannot_forge_a_status_record(separator: str) -> None:
    status = (
        f"[GNUPG:] IMPORTED AAAA Mallory{separator}[GNUPG:] IMPORT_OK 1 {'B' * 40}\n"
        f"[GNUPG:] IMPORT_OK 1 {'A' * 40}\n"
    ).encode()

    records = parse_status(status)

    assert [r[2] for r in records if r[0] == "IMPORT_OK"] == ["A" * 40]


def test_a_signing_subkey_is_reported_as_its_primary_key() -> None:
    subkey, primary = "A" * 40, "B" * 40
    records = [
        ["GOODSIG", "DEADBEEF", "signer"],
        f"VALIDSIG {subkey} 2020-01-01 1577836800 0 4 0 22 10 00 {primary}".split(),
    ]

    assert evaluate_signature(records)[1] == primary


def test_gpg_messages_are_not_translated(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("LC_ALL", "de_DE.UTF-8")

    env = clean_env()

    assert "LC_ALL" not in env
    assert env["LC_MESSAGES"] == "C"
    assert env["LC_CTYPE"] == "de_DE.UTF-8"


def test_a_key_that_was_already_there_is_never_removed_as_smuggled() -> None:
    audit = _Audit()
    fingerprint = "A" * 40

    # A fake without delete_key: calling it would raise.
    remove_smuggled_key(
        SimpleNamespace(),  # type: ignore[arg-type]
        audit,  # type: ignore[arg-type]
        fingerprint,
        including_secret=True,
        existing={fingerprint},
    )

    assert audit.events[0][1]["reason"] == "unrequested_key_already_present"


@pytest.mark.parametrize(
    ("error", "attempts"), [(GPGCardPinError("bad pin"), 1), (GPGCardError("other card"), 3)]
)
def test_a_rejected_card_pin_is_not_tried_on_the_next_slot(
    error: GPGCardError, attempts: int
) -> None:
    calls: list[bytes] = []

    def _decrypt(wrapped: bytes, *, passphrase: SecureBytes) -> None:
        calls.append(wrapped)
        raise error

    slots = tuple(SimpleNamespace(wrapped_key=bytes([n])) for n in range(3))
    header = SimpleNamespace(slots_of=lambda kind: slots if kind is VaultSlotType.OPENPGP else ())
    service = VaultService(gpg=SimpleNamespace(decrypt=_decrypt), audit=_Audit())  # type: ignore[arg-type]

    with SecureBytes.from_bytes(b"000000") as pin, pytest.raises(type(error)):
        service._unwrap_openpgp_slot(header, pin, Path("v.gpgm"))  # type: ignore[arg-type]

    assert len(calls) == attempts


def test_hard_linked_files_are_packed_with_their_content(tmp_path: Path) -> None:
    folder = tmp_path / "folder"
    folder.mkdir()
    (folder / "a").write_text("content")
    os.link(folder / "a", folder / "b")

    assert _pack(folder, tmp_path / "x.tar") == 2

    with tarfile.open(tmp_path / "x.tar") as tar:
        for name in ("folder/a", "folder/b"):
            member = tar.extractfile(name)
            assert member is not None
            assert member.read() == b"content"
            assert tar.getmember(name).isfile()


def test_a_failed_folder_encryption_keeps_the_older_file(tmp_path: Path) -> None:
    folder = tmp_path / "folder"
    folder.mkdir()
    target = tmp_path / "folder.tar.gpg"
    target.write_bytes(b"older backup")

    def _encrypt_file(_source: Path, output: Path, **_kw: object) -> None:
        output.write_bytes(b"half")
        raise GPGProcessError("disk full")

    service = FolderService(
        gpg=SimpleNamespace(encrypt_file=_encrypt_file),  # type: ignore[arg-type]
        audit=_Audit(),  # type: ignore[arg-type]
    )
    with SecureBytes.from_bytes(b"pw") as pw, pytest.raises(GPGProcessError):
        service.encrypt_folder(folder, target, passphrase=pw)

    assert target.read_bytes() == b"older backup"
    assert sorted(p.name for p in tmp_path.iterdir()) == ["folder", "folder.tar.gpg"]


def test_locking_leaves_the_permissions_of_an_existing_folder_alone(tmp_path: Path) -> None:
    shared = tmp_path / "shared"
    shared.mkdir()
    shared.chmod(0o755)

    with FileLock(shared / "v.gpgm"):
        pass

    assert stat.S_IMODE(shared.stat().st_mode) == 0o755


def test_a_vault_on_read_only_media_can_be_read(tmp_path: Path) -> None:
    media = tmp_path / "media"
    media.mkdir()
    (media / "v.gpgm").write_bytes(b"vault")
    media.chmod(0o555)
    try:
        assert _read_vault_bytes(media / "v.gpgm") == b"vault"
        assert stat.S_IMODE(media.stat().st_mode) == 0o555
    finally:
        media.chmod(0o755)


def test_a_locked_audit_log_does_not_fail_the_operation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    with AuditLog(tmp_path / "audit.log", hash_chain=True) as log:

        class _Busy:
            def __init__(self, *_a: object, **_kw: object) -> None: ...

            def __enter__(self) -> None:
                raise FileLockTimeoutError("busy")

            def __exit__(self, *_exc: object) -> None: ...

        monkeypatch.setattr(audit_log_module, "FileLock", _Busy)
        log.emit("key_generated")

        assert log.dropped_records == 1
