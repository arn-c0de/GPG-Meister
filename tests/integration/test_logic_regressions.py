"""Regressions that only show up against a real GnuPG."""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest

from gpg_meister.models.kdf_params import KDFProfile, params_for_profile
from gpg_meister.models.key_info import KeyAlgorithm
from gpg_meister.models.message import SignatureStatus
from gpg_meister.models.vault import CipherAlgorithm
from gpg_meister.security.kdf import default_params
from gpg_meister.security.key_unlock import generate_key_secret, wrap_with_passphrase
from gpg_meister.security.secure_bytes import SecureBytes, secure_from_text
from gpg_meister.services.errors import (
    GPGPassphraseError,
    GPGProcessError,
    VaultChecksumMismatchError,
)
from gpg_meister.services.gpg_service import GPGService, GPGServiceConfig
from gpg_meister.services.key_unlock_service import KeyUnlockService
from gpg_meister.services.message_service import MessageService
from gpg_meister.services.vault_service import VaultService
from gpg_meister.storage.audit_log import AuditLog
from gpg_meister.storage.metadata_store import MetadataStore

PASSPHRASE = "pw pw pw pw"
EMERGENCY = "my emergency words here"
MASTER = "master words go here"


def _generate(gpg: GPGService, name: str, passphrase: SecureBytes) -> str:
    return gpg.generate_key(
        name=name,
        email=f"{name}@example.org",
        algorithm=KeyAlgorithm.EDDSA,
        length=255,
        expiry="1y",
        passphrase=passphrase,
    )


@pytest.fixture
def audit(tmp_path: Path) -> Iterator[AuditLog]:
    log = AuditLog(tmp_path / "audit.log")
    yield log
    log.close()


def _second_home(tmp_path: Path, gpg_binary: Path) -> GPGService:
    home = tmp_path / "gnupg-b"
    home.mkdir(mode=0o700)
    return GPGService(GPGServiceConfig(binary_path=gpg_binary, home_dir=home))


def test_message_from_an_unknown_signer_still_decrypts(
    isolated_gpg: GPGService, gpg_binary: Path, tmp_path: Path, audit: AuditLog
) -> None:
    sender = _second_home(tmp_path, gpg_binary)
    recipient_fp = _generate(isolated_gpg, "annaa", secure_from_text(PASSPHRASE))
    sender_fp = _generate(sender, "bobby", secure_from_text(PASSPHRASE))
    sender.import_key(isolated_gpg.export_public_key(recipient_fp))
    ciphertext = sender.encrypt(
        b"hello",
        recipient_fingerprints=[recipient_fp],
        sign_with=sender_fp,
        passphrase=secure_from_text(PASSPHRASE),
        always_trust=True,
    )

    result = MessageService(gpg=isolated_gpg, audit=audit).decrypt(
        ciphertext.encode(), passphrase=secure_from_text(PASSPHRASE)
    )

    assert result.plaintext == b"hello"
    assert result.signature_status is SignatureStatus.ERROR
    assert not result.signature_valid


def test_emergency_passphrase_can_be_typed_directly(
    isolated_gpg: GPGService, tmp_path: Path, audit: AuditLog
) -> None:
    store = MetadataStore(tmp_path / "metadata.sqlite3")
    try:
        secret = generate_key_secret()
        slot = wrap_with_passphrase(secret, secure_from_text(EMERGENCY), params=default_params())
        fingerprint = _generate(isolated_gpg, "tokky", secret)
        store.add_unlock_slot(fingerprint, slot)
        unlock = KeyUnlockService(
            gpg=isolated_gpg,
            fido=None,  # type: ignore[arg-type]
            store=store,
        )
        messages = MessageService(gpg=isolated_gpg, audit=audit, unlock=unlock)
        ciphertext = isolated_gpg.encrypt(
            b"hello", recipient_fingerprints=[fingerprint], always_trust=True
        )

        result = messages.decrypt(
            ciphertext.encode(), passphrase=secure_from_text(EMERGENCY)
        )
        assert result.plaintext == b"hello"

        vault = VaultService(gpg=isolated_gpg, audit=audit, unlock=unlock)
        descriptor = vault.create(
            target_path=tmp_path / "emergency.gpgm",
            master_passphrase=secure_from_text(MASTER),
            gpg_passphrases={fingerprint: secure_from_text(EMERGENCY)},
            fingerprints=[fingerprint],
        )
        assert descriptor.key_count == 1
    finally:
        store.close()


def test_balanced_vault_round_trips_and_skipped_checksum_reaches_the_import(
    isolated_gpg: GPGService, gpg_binary: Path, tmp_path: Path, audit: AuditLog
) -> None:
    fingerprint = _generate(isolated_gpg, "annaa", secure_from_text(PASSPHRASE))
    path = tmp_path / "v.gpgm"
    VaultService(gpg=isolated_gpg, audit=audit).create(
        target_path=path,
        master_passphrase=secure_from_text(MASTER),
        gpg_passphrases={fingerprint: secure_from_text(PASSPHRASE)},
        fingerprints=[fingerprint],
        cipher=CipherAlgorithm.AES_256_GCM,
        kdf_params=params_for_profile(KDFProfile.BALANCED),
    )
    path.with_name(path.name + ".sha256").write_text(f"{'0' * 64}  {path.name}\n")
    target = VaultService(gpg=_second_home(tmp_path, gpg_binary), audit=audit)

    with pytest.raises(VaultChecksumMismatchError):
        target.import_keys(
            source_path=path,
            master_passphrase=secure_from_text(MASTER),
            fingerprints=[fingerprint],
        )
    assert target.import_keys(
        source_path=path,
        master_passphrase=secure_from_text(MASTER),
        fingerprints=[fingerprint],
        skip_checksum=True,
    ) == [fingerprint]


def test_vault_import_keeps_a_key_the_user_already_had(
    isolated_gpg: GPGService,
    gpg_binary: Path,
    tmp_path: Path,
    audit: AuditLog,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A vault entry that bundles the user's own key must not get it deleted."""
    author = _second_home(tmp_path, gpg_binary)
    own = _generate(isolated_gpg, "owner", secure_from_text(PASSPHRASE))
    offered = _generate(author, "offer", secure_from_text(PASSPHRASE))
    bundled = isolated_gpg.export_private_key(own, secure_from_text(PASSPHRASE))
    export = author.export_private_key
    monkeypatch.setattr(author, "export_private_key", lambda fp, pw: export(fp, pw) + bundled)
    shared = tmp_path / "shared"
    shared.mkdir()
    shared.chmod(0o755)
    vault = shared / "v.gpgm"
    VaultService(gpg=author, audit=audit).create(
        target_path=vault,
        master_passphrase=secure_from_text(MASTER),
        gpg_passphrases={offered: secure_from_text(PASSPHRASE)},
        fingerprints=[offered],
        kdf_params=params_for_profile(KDFProfile.BALANCED),
    )
    assert shared.stat().st_mode & 0o777 == 0o755

    imported = VaultService(gpg=isolated_gpg, audit=audit).import_keys(
        source_path=vault, master_passphrase=secure_from_text(MASTER)
    )

    assert imported == [offered]
    assert {k.fingerprint for k in isolated_gpg.list_keys(secret=True)} == {own, offered}


def test_passphrase_check_is_not_fooled_by_the_agent_cache(isolated_gpg: GPGService) -> None:
    fp = _generate(isolated_gpg, "cache", secure_from_text(PASSPHRASE))
    isolated_gpg.sign(b"x", fingerprint=fp, passphrase=secure_from_text(PASSPHRASE))

    isolated_gpg.check_passphrase(fp, secure_from_text(PASSPHRASE))
    with pytest.raises(GPGPassphraseError):
        isolated_gpg.check_passphrase(fp, secure_from_text("not the passphrase"))


def test_a_partial_private_key_export_is_an_error(isolated_gpg: GPGService) -> None:
    """GnuPG skips a subkey it cannot unlock and still writes the rest."""
    fp = _generate(isolated_gpg, "parts", secure_from_text(PASSPHRASE))
    listing = isolated_gpg._run_gpg(["--with-colons", "--with-keygrip", "--list-secret-keys"])
    grips = [ln.split(b":")[9].decode() for ln in listing.stdout.split(b"\n") if ln[:4] == b"grp:"]
    subkey_file = isolated_gpg.config.home_dir / "private-keys-v1.d" / f"{grips[1]}.key"
    subkey_file.write_bytes(b"damaged")

    with pytest.raises(GPGPassphraseError):
        isolated_gpg.export_private_key(fp, secure_from_text(PASSPHRASE))


def test_signature_by_a_subkey_finds_the_signer(isolated_gpg: GPGService) -> None:
    fp = _generate(isolated_gpg, "subby", secure_from_text(PASSPHRASE))
    isolated_gpg._run_gpg(
        ["--quick-add-key", fp, "ed25519", "sign", "1y"], passphrase=secure_from_text(PASSPHRASE)
    )
    signed = isolated_gpg.sign(
        b"text", fingerprint=fp, passphrase=secure_from_text(PASSPHRASE), detached=False
    )

    status, signer, _ = isolated_gpg.verify(signed.encode())

    assert status is SignatureStatus.VALID
    assert signer == fp


def test_a_token_key_restored_from_a_vault_can_be_opened(
    isolated_gpg: GPGService, gpg_binary: Path, tmp_path: Path, audit: AuditLog
) -> None:
    """Its passphrase exists only in the unlock slots, so the vault must carry them."""
    vault = tmp_path / "v.gpgm"
    with (
        MetadataStore(tmp_path / "old.sqlite3") as old_store,
        MetadataStore(tmp_path / "new.sqlite3") as new_store,
    ):
        secret = generate_key_secret()
        slot = wrap_with_passphrase(secret, secure_from_text(EMERGENCY), params=default_params())
        fp = _generate(isolated_gpg, "tokky", secret)
        old_store.add_unlock_slot(fp, slot)
        old_unlock = KeyUnlockService(gpg=isolated_gpg, fido=None, store=old_store)  # type: ignore[arg-type]
        VaultService(gpg=isolated_gpg, audit=audit, unlock=old_unlock).create(
            target_path=vault,
            master_passphrase=secure_from_text(MASTER),
            gpg_passphrases={fp: secret},
            fingerprints=[fp],
            kdf_params=params_for_profile(KDFProfile.BALANCED),
        )

        other = _second_home(tmp_path, gpg_binary)
        new_unlock = KeyUnlockService(gpg=other, fido=None, store=new_store)  # type: ignore[arg-type]
        restored = VaultService(gpg=other, audit=audit, unlock=new_unlock)
        for _ in range(2):  # importing again must not duplicate the slot
            assert restored.import_keys(
                source_path=vault, master_passphrase=secure_from_text(MASTER)
            ) == [fp]
        assert len(new_store.unlock_slots(fp)) == 1

        ciphertext = other.encrypt(b"hello", recipient_fingerprints=[fp], always_trust=True)
        result = MessageService(gpg=other, audit=audit, unlock=new_unlock).decrypt(
            ciphertext.encode(), passphrase=secure_from_text(EMERGENCY)
        )
        assert result.plaintext == b"hello"


def test_a_vault_keeps_the_subkeys_of_an_offline_primary_key(
    isolated_gpg: GPGService, gpg_binary: Path, tmp_path: Path, audit: AuditLog
) -> None:
    fp = _generate(isolated_gpg, "offln", secure_from_text(PASSPHRASE))
    subkeys = isolated_gpg._run_gpg(
        ["--armor", "--export-secret-subkeys", fp], passphrase=secure_from_text(PASSPHRASE)
    ).stdout
    laptop = _second_home(tmp_path, gpg_binary)
    laptop.import_key(subkeys)
    key = laptop.find_key(fp)
    assert key.is_stub
    assert not key.has_nothing_to_export

    vault = tmp_path / "v.gpgm"
    service = VaultService(gpg=laptop, audit=audit)
    service.create(
        target_path=vault,
        master_passphrase=secure_from_text(MASTER),
        gpg_passphrases={fp: secure_from_text(PASSPHRASE)},
        fingerprints=[fp],
        kdf_params=params_for_profile(KDFProfile.BALANCED),
    )
    laptop.delete_key(fp, including_secret=True)
    service.import_keys(source_path=vault, master_passphrase=secure_from_text(MASTER))

    ciphertext = laptop.encrypt(b"hello", recipient_fingerprints=[fp], always_trust=True)
    plaintext, *_ = laptop.decrypt(ciphertext.encode(), passphrase=secure_from_text(PASSPHRASE))
    assert plaintext == b"hello"


def test_a_private_key_that_did_not_arrive_is_an_error(
    isolated_gpg: GPGService, gpg_binary: Path, tmp_path: Path
) -> None:
    """GnuPG reports IMPORT_OK for the public half before it stores the private one."""
    fp = _generate(isolated_gpg, "halfs", secure_from_text(PASSPHRASE))
    armored = isolated_gpg.export_private_key(fp, secure_from_text(PASSPHRASE))
    other = _second_home(tmp_path, gpg_binary)
    (other.config.home_dir / "private-keys-v1.d").write_text("not a directory")

    with pytest.raises(GPGProcessError, match="private key was not imported"):
        other.import_key(armored)
