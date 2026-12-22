"""Thin adapter over the GnuPG command-line interface.

Hardened against the most common subprocess pitfalls (planv2.md §4.5, §5.6):

- `shell=False` is enforced by explicit `subprocess.Popen` argv lists; we
  additionally assert that none of the constructed argv elements contain the
  passphrase bytes.
- `--batch --pinentry-mode loopback` is mandatory so GPG never tries to spawn an
  external Pinentry, which would block our subprocess waiting for terminal input.
  Smartcard PINs travel the same path: with loopback pinentry, gpg-agent asks us
  for the card PIN and it is answered from `--passphrase-fd`, so a YubiKey PIN
  never touches an external process either.
  The one exception is `run_prompt_script`, which drives GnuPG's interactive
  editors (`--card-edit`, `--edit-key`) — GnuPG refuses those under `--batch`.
  It keeps loopback pinentry (so still no external Pinentry) and answers every
  prompt from an app-owned `--command-fd` pipe; see that method for the rules
  that keep an unscripted prompt from being answered by accident.
- `--homedir` is always set explicitly so we never touch the user's `~/.gnupg/`
  keyring.
- Passphrases are written as bytes to an app-owned pipe created with `os.pipe()`
  and passed to GPG via `--passphrase-fd`.
- Output translates GPG's status/stdout streams into our domain models; no
  third-party type leaks past this module.

Tests live in two places:
- `tests/unit/test_gpg_service_validation.py` covers validation, argv invariants
  and configuration without invoking GPG.
- `tests/integration/test_gpg_service.py` (marked `integration`) actually runs GPG
  in a temporary keyring.
"""

from __future__ import annotations

import contextlib
import hashlib
import os
import subprocess
import tempfile
import threading
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, cast

from gpg_meister.models.key_info import KeyAlgorithm, KeyInfo
from gpg_meister.models.message import SignatureStatus
from gpg_meister.security.secure_bytes import SecureBytes, zero_mutable_buffer
from gpg_meister.services.card_scripts import PromptScript
from gpg_meister.services.errors import (
    GPGCardError,
    GPGKeyNotFoundError,
    GPGPassphraseError,
    GPGProcessError,
    GPGServiceError,
    GPGValidationError,
)
from gpg_meister.services.gpg_parsing import (
    GPGRun,
    decode_output,
    decryption_fingerprint,
    evaluate_signature,
    parse_colons_keys,
    parse_status,
    raise_for_card_failure,
    require_decrypt_ok,
    require_ok,
    secret_import_failed,
    to_key_info,
)
from gpg_meister.services.gpg_process import (
    CardStatusOutput,
    GPGPipes,
    PromptRun,
    answer_prompts,
    clean_env,
    spawn_gpg,
    start_passphrase_writer,
    start_status_reader,
    validated_passphrase_bytes,
)
from gpg_meister.services.validation import (
    reject_passphrase_in_argv,
    validate_email,
    validate_expiry,
    validate_fingerprint,
    validate_key_algorithm_and_length,
    validate_user_name,
)
from gpg_meister.storage.permissions import ensure_dir

# File operations work on whole folders, which can take far longer than the
# default per-call timeout meant for short text messages.
_FILE_TIMEOUT_SECONDS = 3600

_REQUIRED_GPG_ARGS: tuple[str, ...] = (
    "--batch",
    "--pinentry-mode",
    "loopback",
)


@dataclass(frozen=True)
class GPGServiceConfig:
    binary_path: Path
    home_dir: Path
    timeout_seconds: int = 60
    trusted_sha256: str | None = None
    trusted_device: int | None = None
    trusted_inode: int | None = None


def _hash_binary(path: Path) -> str | None:
    """SHA-256 of a file, or None if it cannot be read. Used for the cheap
    pre-invocation re-hash that detects an in-place binary rewrite."""
    h = hashlib.sha256()
    try:
        with path.open("rb") as f:
            for chunk in iter(lambda: f.read(1024 * 1024), b""):
                h.update(chunk)
    except OSError:
        return None
    return h.hexdigest()


class GPGService:
    """Encapsulates a configured GnuPG home and binary.

    Construct once per resolved GPG home; share the instance across the application.
    """

    def __init__(self, config: GPGServiceConfig) -> None:
        if not config.binary_path.exists():
            raise GPGServiceError(f"GPG binary does not exist: {config.binary_path}")
        # The hash observed this session is pinned regardless of whitelist status,
        # so an in-place rewrite of the same inode (which the device/inode check
        # cannot see) is caught before invocation. This is a *session* pin, not a
        # persisted one, so legitimate cross-run binary upgrades are unaffected.
        self._binary_sha256: str = self._revalidate_binary(config)
        # Capture device/inode immediately after hash-based validation so that
        # _assert_binary_not_swapped() can perform a cheap pre-invocation check.
        try:
            _st = config.binary_path.stat()
            self._binary_dev: int | None = _st.st_dev
            self._binary_ino: int | None = _st.st_ino
        except OSError:
            self._binary_dev = None
            self._binary_ino = None
        # Only chmod the home directory when we are creating it. If it already
        # exists (e.g. the user's real ~/.gnupg) we must not mutate its permissions,
        # because that would alter existing system configuration (vuln 2.1).
        if config.home_dir.exists():
            if not config.home_dir.is_dir():
                raise GPGServiceError(f"GPG home exists but is not a directory: {config.home_dir}")
        else:
            ensure_dir(config.home_dir, mode=0o700)

        self._config = config

    def _assert_binary_not_swapped(self) -> None:
        """Pre-invocation check: verify device/inode *and* content hash match startup.

        The device/inode check is cheap but blind to an in-place rewrite of the
        same inode; re-hashing closes that gap so a binary modified mid-session
        is caught before it is executed.
        """
        if self._binary_dev is None and self._binary_ino is None:
            return
        try:
            st = self._config.binary_path.stat()
        except OSError as exc:
            raise GPGServiceError(f"GPG binary inaccessible before invocation: {exc}") from exc
        if self._binary_dev is not None and st.st_dev != self._binary_dev:
            raise GPGServiceError("GPG binary device changed since startup — possible substitution")
        if self._binary_ino is not None and st.st_ino != self._binary_ino:
            raise GPGServiceError("GPG binary inode changed since startup — possible substitution")
        if self._binary_sha256:
            current = _hash_binary(self._config.binary_path)
            if current is not None and current.lower() != self._binary_sha256.lower():
                raise GPGServiceError(
                    "GPG binary contents changed since startup — possible substitution"
                )

    def _revalidate_binary(self, config: GPGServiceConfig) -> str:
        from gpg_meister.startup.gpg_detector import detect

        detected = detect(
            user_override_path=str(config.binary_path),
            trusted_hash=config.trusted_sha256,
            trusted_path=str(config.binary_path) if config.trusted_sha256 else None,
            trusted_device=config.trusted_device,
            trusted_inode=config.trusted_inode,
        )
        if detected.path != config.binary_path.resolve():
            raise GPGServiceError("GPG binary path changed before service startup")
        if config.trusted_sha256 and detected.sha256.lower() != config.trusted_sha256.lower():
            raise GPGServiceError("GPG binary hash changed before service startup")
        if config.trusted_device is not None and detected.device != config.trusted_device:
            raise GPGServiceError("GPG binary device changed before service startup")
        if config.trusted_inode is not None and detected.inode != config.trusted_inode:
            raise GPGServiceError("GPG binary inode changed before service startup")
        return detected.sha256

    @property
    def config(self) -> GPGServiceConfig:
        return self._config

    def _base_cmd(self) -> list[str]:
        return [
            str(self._config.binary_path),
            "--homedir",
            str(self._config.home_dir),
            *_REQUIRED_GPG_ARGS,
        ]

    def _run_gpg(
        self,
        args: Sequence[str],
        *,
        input_data: bytes | bytearray | memoryview | None = None,
        passphrase: SecureBytes | bytes | None = None,
        status_fd: bool = False,
        timeout_seconds: int | None = None,
    ) -> GPGRun:
        """Run GPG with optional byte-only passphrase pipe handling.

        When `status_fd=True`, GPG's `[GNUPG:]` status lines are routed to a
        dedicated, app-owned pipe rather than multiplexed onto stderr. This
        prevents an attacker-controlled diagnostic line on stderr from being
        mistaken for a real status record by `parse_status`.
        """
        self._assert_binary_not_swapped()
        pass_bytes = validated_passphrase_bytes(passphrase)
        pipes = GPGPipes(status=status_fd, passphrase=passphrase is not None)

        cmd = self._base_cmd()
        if pipes.status_write is not None:
            cmd.extend(["--status-fd", str(pipes.status_write)])
        if pipes.pass_read is not None:
            reject_passphrase_in_argv(cmd, pass_bytes)
            cmd.extend(["--passphrase-fd", str(pipes.pass_read)])
        cmd.extend(args)
        reject_passphrase_in_argv(cmd, pass_bytes)

        status_buf = bytearray()
        pass_writer: threading.Thread | None = None
        status_reader: threading.Thread | None = None
        try:
            proc = spawn_gpg(
                cmd, pass_fds=pipes.child_fds(), pipe_stdin=input_data is not None
            )
            pipes.close_child_ends()
            # take_*() hands fd ownership to each thread, so the finally block
            # does not also try to close those fds. The writer thread zeroes
            # pass_bytes after the write; the finally block re-zeroes as a
            # backstop (idempotent).
            status_reader = start_status_reader(pipes.take_status_read(), status_buf)
            pass_writer = start_passphrase_writer(pipes.take_pass_write(), pass_bytes)
            stdout, stderr = self._communicate(proc, input_data, timeout_seconds)
            if status_reader is not None:
                status_reader.join(timeout=1.0)
            return GPGRun(
                args=tuple(cmd),
                returncode=proc.returncode,
                stdout=stdout or b"",
                stderr=stderr or b"",
                status=bytes(status_buf),
            )
        finally:
            pipes.close_owned()
            if pass_writer is not None:
                pass_writer.join(timeout=1.0)
            if status_reader is not None and status_reader.is_alive():
                status_reader.join(timeout=1.0)
            if pass_bytes:
                zero_mutable_buffer(pass_bytes)

    def _communicate(
        self,
        proc: subprocess.Popen[bytes],
        input_data: bytes | bytearray | memoryview | None,
        timeout_seconds: int | None = None,
    ) -> tuple[bytes, bytes]:
        timeout_seconds = timeout_seconds or self._config.timeout_seconds
        try:
            return proc.communicate(
                input=cast(bytes | None, input_data),
                timeout=timeout_seconds,
            )
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.communicate()
            raise GPGProcessError(f"GPG operation timed out after {timeout_seconds}s") from None

    # ------------------------------------------------------------------ inventory

    def _secret_storage(self) -> dict[str, KeyInfo]:
        """Map every secret-key fingerprint to the parsed secret-listing entry.

        The public listing carries no token information at all, so where a key's
        private half lives (local disk vs. hardware token) can only be learned
        from the secret listing — hence this single cross-reference.
        """
        proc = self._run_gpg(["--with-colons", "--fingerprint", "--list-secret-keys"])
        require_ok(proc, "failed to list secret keys")
        rows: Iterable[dict[str, Any]] = parse_colons_keys(proc.stdout)
        infos = (to_key_info(row) for row in rows if row.get("fingerprint"))
        return {info.fingerprint: info for info in infos}

    def list_keys(self, *, secret: bool = False) -> list[KeyInfo]:
        args = ["--with-colons", "--fingerprint", "--list-secret-keys" if secret else "--list-keys"]
        proc = self._run_gpg(args)
        require_ok(proc, f"failed to list {'secret ' if secret else ''}keys")
        rows = parse_colons_keys(proc.stdout)
        # A secret listing implies every row has a private key; for a public
        # listing we cross-reference the secret keys once, carrying over where
        # the private half lives so smartcard-backed keys stay recognisable
        # there too.
        secret_keys: dict[str, KeyInfo] = {} if secret else self._secret_storage()
        infos: list[KeyInfo] = []
        for row in rows:
            info = to_key_info(row)
            if secret:
                info = info.model_copy(update={"has_private_key": True})
            elif info.fingerprint in secret_keys:
                secret_info = secret_keys[info.fingerprint]
                info = info.model_copy(
                    update={
                        "has_private_key": True,
                        "is_stub": secret_info.is_stub,
                        "has_local_subkeys": secret_info.has_local_subkeys,
                        "card_serial": secret_info.card_serial,
                    }
                )
            infos.append(info)
        return infos

    # ----------------------------------------------------------------- smartcard

    def run_prompt_script(self, args: Sequence[str], script: PromptScript) -> PromptRun:
        """Drive an interactive GnuPG editor (`--card-edit`, `--edit-key`).

        GnuPG announces each prompt on the status pipe and reads the answer from
        a second, app-owned pipe passed as ``--command-fd``; the answers come
        from ``script``, keyed by prompt. Secrets therefore never appear in
        ``argv`` — same guarantee as the passphrase pipe — and a prompt the
        script does not cover aborts the run instead of being guessed at.

        ``--batch`` is deliberately dropped here: GnuPG refuses its editors in
        batch mode. Loopback pinentry is kept, so no external Pinentry is
        spawned; the PIN prompts arrive on the command pipe like every other
        answer.
        """
        self._assert_binary_not_swapped()

        status_read, status_write = os.pipe()
        command_read, command_write = os.pipe()
        os.set_inheritable(status_write, True)
        os.set_inheritable(command_read, True)

        cmd = [
            str(self._config.binary_path),
            "--homedir",
            str(self._config.home_dir),
            "--pinentry-mode",
            "loopback",
            "--status-fd",
            str(status_write),
            "--command-fd",
            str(command_read),
            *args,
        ]

        transcript = bytearray()
        outcome: dict[str, str] = {}
        responder: threading.Thread | None = None
        try:
            proc = spawn_gpg(cmd, pass_fds=(status_write, command_read))
            os.close(status_write)
            os.close(command_read)
            status_write = command_read = -1
            responder = threading.Thread(
                target=answer_prompts,
                args=(status_read, command_write, script, transcript, outcome),
                daemon=True,
            )
            responder.start()
            status_read = command_write = -1
            stdout, stderr = self._communicate(proc, None)
            responder.join(timeout=2.0)
            return PromptRun(
                returncode=proc.returncode,
                stdout=stdout or b"",
                stderr=stderr or b"",
                status=bytes(transcript),
                unanswered_prompt=outcome.get("unanswered"),
            )
        finally:
            for fd in (status_read, status_write, command_read, command_write):
                if fd >= 0:
                    with contextlib.suppress(OSError):
                        os.close(fd)
            if responder is not None and responder.is_alive():
                responder.join(timeout=1.0)

    def card_status(self) -> CardStatusOutput:
        """Return ``gpg --card-status --with-colons`` output plus its diagnostics.

        Running this also makes GnuPG "learn" the inserted card: it creates the
        secret-key stubs in our own homedir for every card key whose public key
        is already in the keyring, which is what makes decrypt/sign work here.

        GnuPG reports "there is no usable card" in two different ways — a
        non-zero exit, or exit 0 with an empty card record and the real reason on
        stderr — so the diagnostics are returned rather than dropped. They are
        what lets the UI say *why* nothing was found instead of only *that*.
        """
        proc = self._run_gpg(["--card-status", "--with-colons"], status_fd=True)
        diagnostics = decode_output(proc.stderr)
        if proc.returncode != 0:
            combined = decode_output(proc.status) + "\n" + diagnostics
            raise_for_card_failure(parse_status(proc.status), combined, operation="card status")
            raise GPGCardError(
            f"could not read the smartcard: {diagnostics[:200]}", diagnostics=combined
        )
        return CardStatusOutput(colons=decode_output(proc.stdout), diagnostics=diagnostics)

    def find_key(self, fingerprint: str) -> KeyInfo:
        return self.find_keys([fingerprint])[0]

    def find_keys(self, fingerprints: Iterable[str]) -> list[KeyInfo]:
        """Look up several keys, in order, with a single listing of the keyring."""
        wanted = [validate_fingerprint(fp) for fp in fingerprints]
        known = {key.fingerprint: key for key in self.list_keys(secret=False)}
        for fp in wanted:
            if fp not in known:
                raise GPGKeyNotFoundError(f"key {fp} not found in keyring")
        return [known[fp] for fp in wanted]

    # ----------------------------------------------------------------- generation

    def generate_key(
        self,
        *,
        name: str,
        email: str,
        algorithm: KeyAlgorithm,
        length: int,
        expiry: str,
        passphrase: SecureBytes,
    ) -> str:
        """Create a new key pair. Returns the fingerprint."""
        name = validate_user_name(name)
        email = validate_email(email)
        validate_key_algorithm_and_length(algorithm, length)
        validate_expiry(expiry)

        pass_view = passphrase.view()
        if 0x0A in pass_view or 0x0D in pass_view:
            raise GPGValidationError("passphrase must not contain newline characters")

        if algorithm is KeyAlgorithm.EDDSA:
            quick_args = ["--quick-generate-key", f"{name} <{email}>", "future-default", "default", expiry]
        elif algorithm is KeyAlgorithm.RSA:
            quick_args = ["--quick-generate-key", f"{name} <{email}>", f"rsa{length}", "default", expiry]
        else:
            raise GPGValidationError(f"key generation not supported for {algorithm}")

        proc = self._run_gpg(
            ["--yes", *quick_args],
            passphrase=passphrase,
            status_fd=True,
        )
        require_ok(proc, "GPG key generation failed")
        fp = ""
        for record in parse_status(proc.status):
            if record and record[0] == "KEY_CREATED" and len(record) >= 3:
                fp = record[2]
        if not fp:
            matches = [
                k.fingerprint
                for k in self.list_keys(secret=True)
                if f"{name} <{email}>" in k.user_ids
            ]
            fp = matches[-1] if matches else ""
        if not fp:
            raise GPGProcessError("GPG did not return a fingerprint")
        return validate_fingerprint(fp)

    # --------------------------------------------------------------------- export

    def export_public_key(self, fingerprint: str) -> str:
        fp = validate_fingerprint(fingerprint)
        proc = self._run_gpg(["--armor", "--export", fp])
        armored = decode_output(proc.stdout)
        if not armored:
            msg = f"no public key for {fp}"
            if proc.stderr:
                msg += f": {decode_output(proc.stderr)[:200]}"
            raise GPGKeyNotFoundError(msg)
        return armored

    def export_private_key(self, fingerprint: str, passphrase: SecureBytes) -> str:
        fp = validate_fingerprint(fingerprint)
        proc = self._run_gpg(
            ["--armor", "--export-secret-keys", fp],
            passphrase=passphrase,
            status_fd=True,
        )
        armored = decode_output(proc.stdout)
        # GnuPG skips a subkey it cannot unlock and still writes the rest, so
        # output alone does not mean the export is complete.
        if proc.returncode != 0 or not armored:
            err = decode_output(proc.stderr)
            if "bad passphrase" in err.lower() or "bad_passphrase" in err.lower():
                raise GPGPassphraseError("private key export failed: incorrect passphrase")

            msg = f"private key export failed for {fp}"
            if err:
                msg += f": {err[:200]}"
            else:
                msg += " — key missing or passphrase incorrect"
            raise GPGPassphraseError(msg)
        return armored

    def check_passphrase(self, fingerprint: str, passphrase: SecureBytes) -> None:
        """Raise ``GPGPassphraseError`` unless ``passphrase`` opens the secret key.

        A trial signature proves nothing: gpg-agent caches the passphrase of a
        recent operation and then accepts any other. The dry run of a passphrase
        change always checks the one it is given, and changes nothing.
        """
        fp = validate_fingerprint(fingerprint)
        proc = self._run_gpg(
            ["--dry-run", "--passwd", fp], passphrase=passphrase, status_fd=True
        )
        # Judged by the status record: an offline primary key makes gpg exit
        # non-zero although every secret part that is here was opened.
        if ["SUCCESS", "keyedit.passwd"] not in parse_status(proc.status):
            raise GPGPassphraseError(
                f"passphrase check failed: {decode_output(proc.stderr)[:200]}"
            )

    # --------------------------------------------------------------------- import

    def import_key(self, armored: str | bytes | bytearray | memoryview) -> list[str]:
        """Import key data and return the fingerprints GnuPG accepted.

        Raises when a private key was in the data but did not reach the keyring.
        """
        input_data = armored.encode("utf-8") if isinstance(armored, str) else armored
        proc = self._run_gpg(["--import"], input_data=input_data, status_fd=True)
        records = parse_status(proc.status)
        if secret_import_failed(records):
            raise GPGProcessError(
                f"private key was not imported: {decode_output(proc.stderr)[-200:]}"
            )
        fingerprints = [
            record[2]
            for record in records
            if record and record[0] == "IMPORT_OK" and len(record) > 2
        ]
        if not fingerprints:
            raise GPGProcessError(
                f"key import returned no fingerprints: {decode_output(proc.stderr)[:200]}"
            )
        return [validate_fingerprint(fp) for fp in fingerprints]

    def scan_keys(self, armored: str) -> list[dict[str, Any]]:
        proc = self._run_gpg(
            ["--with-colons", "--fingerprint", "--show-keys"],
            input_data=armored.encode("utf-8"),
        )
        require_ok(proc, "key scan failed")
        return parse_colons_keys(proc.stdout)

    # -------------------------------------------------------------------- delete

    def delete_key(
        self,
        fingerprint: str,
        *,
        including_secret: bool = False,
        passphrase: SecureBytes | None = None,
    ) -> None:
        fp = validate_fingerprint(fingerprint)
        if including_secret:
            # Use --delete-secret-and-public-key to delete both in a single GPG
            # invocation. This avoids the race where a crash between two separate
            # calls would leave an orphan public key with no private counterpart.
            proc = self._run_gpg(
                ["--yes", "--delete-secret-and-public-key", fp],
                passphrase=passphrase,
            )
            require_ok(proc, f"failed to delete key {fp}", ok=(0, 2))
        else:
            proc = self._run_gpg(["--yes", "--delete-key", fp])
            require_ok(proc, f"failed to delete public key {fp}", ok=(0, 2))
        try:
            self.find_key(fp)
        except GPGKeyNotFoundError:
            return
        raise GPGProcessError(f"failed to delete key {fp}: key is still present")

    # ------------------------------------------------------------------ messages

    def encrypt(
        self,
        plaintext: bytes,
        *,
        recipient_fingerprints: Sequence[str],
        sign_with: str | None = None,
        passphrase: SecureBytes | None = None,
        always_trust: bool = False,
    ) -> str:
        recipients = [validate_fingerprint(fp) for fp in recipient_fingerprints]
        signer = validate_fingerprint(sign_with) if sign_with else None
        args = ["--armor"]
        if always_trust:
            args.extend(["--trust-model", "always"])
        args.append("--encrypt")
        for recipient in recipients:
            args.extend(["--recipient", recipient])
        if signer:
            if passphrase is None:
                raise GPGValidationError("signing requires a passphrase")
            args.extend(["--sign", "--local-user", signer])
        proc = self._run_gpg(
            args,
            input_data=plaintext,
            passphrase=passphrase if signer else None,
            status_fd=True,
        )
        require_ok(proc, "encryption failed")
        return decode_output(proc.stdout)

    def decrypt(
        self,
        ciphertext: bytes,
        *,
        passphrase: SecureBytes | None = None,
    ) -> tuple[bytes, str | None, SignatureStatus, str | None]:
        """Return plaintext plus signature and decryption-key metadata.

        ``signature_status`` is derived from the gpg status records, so a
        signature from a revoked or expired key is reported as such instead of
        being treated as valid (gpg exits 0 in those cases).
        """
        proc = self._run_gpg(
            ["--decrypt"],
            input_data=ciphertext,
            passphrase=passphrase,
            status_fd=True,
        )
        require_decrypt_ok(proc)
        records = parse_status(proc.status)
        status, signer, _ = evaluate_signature(records)
        decrypted_with = decryption_fingerprint(records)
        return bytes(proc.stdout or b""), signer, status, decrypted_with

    # --------------------------------------------------------------------- files

    def encrypt_file(
        self,
        source: Path,
        target: Path,
        *,
        recipient_fingerprints: Sequence[str] = (),
        passphrase: SecureBytes | None = None,
        always_trust: bool = False,
    ) -> None:
        """Encrypt ``source`` into the binary OpenPGP file ``target``.

        With recipients the file is encrypted to their public keys; without, it
        is encrypted symmetrically (AES-256) with ``passphrase``. Exactly one of
        the two must be given.
        """
        recipients = [validate_fingerprint(fp) for fp in recipient_fingerprints]
        if bool(recipients) == (passphrase is not None):
            raise GPGValidationError("give either recipients or a passphrase")
        # Absolute paths can never be mistaken for a gpg option.
        args = ["--yes", "--output", str(target.resolve())]
        if recipients:
            if always_trust:
                args.extend(["--trust-model", "always"])
            args.append("--encrypt")
            for recipient in recipients:
                args.extend(["--recipient", recipient])
        else:
            # --no-symkey-cache keeps gpg-agent from remembering the passphrase.
            args.extend(["--no-symkey-cache", "--symmetric", "--cipher-algo", "AES256"])
        args.append(str(source.resolve()))
        proc = self._run_gpg(
            args,
            passphrase=passphrase,
            status_fd=True,
            timeout_seconds=_FILE_TIMEOUT_SECONDS,
        )
        require_ok(proc, "file encryption failed")

    def decrypt_file(
        self,
        source: Path,
        target: Path,
        *,
        passphrase: SecureBytes | None = None,
    ) -> str | None:
        """Decrypt ``source`` into ``target``; return the decryption-key fingerprint.

        Works for both key- and passphrase-encrypted files. The fingerprint is
        None for a passphrase-encrypted file.
        """
        proc = self._run_gpg(
            [
                "--yes",
                "--no-symkey-cache",
                "--output",
                str(target.resolve()),
                "--decrypt",
                str(source.resolve()),
            ],
            passphrase=passphrase,
            status_fd=True,
            timeout_seconds=_FILE_TIMEOUT_SECONDS,
        )
        require_decrypt_ok(proc)
        return decryption_fingerprint(parse_status(proc.status))

    def sign(
        self,
        data: bytes,
        *,
        fingerprint: str,
        passphrase: SecureBytes,
        detached: bool = True,
    ) -> str:
        fp = validate_fingerprint(fingerprint)
        args = ["--armor", "--local-user", fp]
        args.append("--detach-sign" if detached else "--clearsign")
        proc = self._run_gpg(
            args,
            input_data=data,
            passphrase=passphrase,
            status_fd=True,
        )
        if proc.returncode != 0 or not proc.stdout:
            stderr_text = decode_output(proc.stderr)
            raise_for_card_failure(
                parse_status(proc.status),
                decode_output(proc.status) + "\n" + stderr_text,
                operation="signing",
            )
            raise GPGProcessError(f"signing failed: {stderr_text[:200]}")
        return decode_output(proc.stdout)

    def verify(
        self,
        data: bytes,
        *,
        detached_signature: bytes | None = None,
    ) -> tuple[SignatureStatus, str | None, datetime | None]:
        """Return (signature_status, signer_fingerprint, signed_at).

        Validity is derived from the gpg status records, not the exit code, so
        signatures from revoked or expired keys (which gpg still exits 0 for)
        are reported as such rather than as valid.
        """
        if detached_signature is not None:
            # We use a named temporary file in the GPG home directory (which is
            # 0700) to avoid leaving detached data in global /tmp.
            with tempfile.NamedTemporaryFile(
                suffix=".asc",
                dir=self._config.home_dir,
                delete=False,
            ) as tmp:
                tmp.write(detached_signature)
                sig_path = tmp.name
            with tempfile.NamedTemporaryFile(
                suffix=".data",
                dir=self._config.home_dir,
                delete=False,
            ) as tmp_data:
                tmp_data.write(data)
                data_path = tmp_data.name
            try:
                proc = self._run_gpg(["--verify", sig_path, data_path], status_fd=True)
            finally:
                with contextlib.suppress(OSError):
                    os.unlink(sig_path)
                with contextlib.suppress(OSError):
                    os.unlink(data_path)
        else:
            proc = self._run_gpg(["--verify"], input_data=data, status_fd=True)

        status, fp, signed_at = evaluate_signature(parse_status(proc.status))
        # A non-zero exit that produced no status records means the GPG process
        # itself failed (e.g. OOM kill, missing home dir) rather than a bad sig.
        # Surface that as ERROR so callers don't mistake a process crash for
        # "unsigned data".  Exit 1 is gpg's own "signature bad" code and is
        # covered by the status records already parsed above.
        if status is SignatureStatus.NONE and proc.returncode not in (0, 1):
            return SignatureStatus.ERROR, None, None
        return status, fp, signed_at

    # ---------------------------------------------------------------------- meta

    def version(self) -> tuple[int, ...]:
        """Return the GPG binary's version as a tuple, e.g. (2, 4, 4)."""
        self._assert_binary_not_swapped()
        proc = subprocess.run(  # noqa: S603
            [str(self._config.binary_path), "--version"],
            check=False,
            capture_output=True,
            text=True,
            timeout=self._config.timeout_seconds,
            env=clean_env(),
        )
        first_line = (proc.stdout or "").splitlines()[0] if proc.stdout else ""
        parts = first_line.strip().split(" ")
        for token in parts:
            if token and token[0].isdigit() and "." in token:
                try:
                    return tuple(int(x) for x in token.split("."))
                except ValueError:
                    continue
        raise GPGProcessError(f"could not parse GPG version from: {first_line!r}")
