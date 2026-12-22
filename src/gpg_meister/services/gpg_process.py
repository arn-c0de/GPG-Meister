"""Process plumbing for GnuPG: environment, pipes, and the threads serving them.

Policy (which arguments, which timeouts, which binary) stays in ``gpg_service``.
"""

from __future__ import annotations

import contextlib
import os
import subprocess
import threading
from collections.abc import Sequence
from dataclasses import dataclass

from gpg_meister.security.secure_bytes import SecureBytes, zero_mutable_buffer
from gpg_meister.services.card_scripts import PromptScript
from gpg_meister.services.errors import (
    GPGValidationError,
)
from gpg_meister.services.gpg_parsing import parse_status

# Minimal environment allow-list for spawned GPG subprocesses. Anything not
# listed here (notably LD_PRELOAD / LD_LIBRARY_PATH / DYLD_INSERT_LIBRARIES /
# GNUPGHOME / GPG_AGENT_INFO / PINENTRY_USER_DATA) is dropped so that an
# attacker who can influence the parent environment cannot inject a dynamic
# library or alter GPG's behaviour out-of-band. `--homedir` is set explicitly
# elsewhere; GPG falls back to compiled defaults for anything else.
_GPG_ENV_ALLOWLIST: frozenset[str] = frozenset(
    {
        "PATH",
        "HOME",
        "USER",
        "LOGNAME",
        "LANG",
        "LANGUAGE",
        "LC_ALL",
        "LC_CTYPE",
        "LC_MESSAGES",
        "LC_NUMERIC",
        "TZ",
        "TMPDIR",
        "TEMP",
        "TMP",
        # Display vars are kept off-list: with --batch --pinentry-mode loopback
        # GPG never spawns pinentry, so DISPLAY/WAYLAND_DISPLAY/XAUTHORITY are
        # not needed. Keeping them out also prevents a hijacked DISPLAY from
        # influencing any GPG helper that might consult it.
    }
)


def clean_env() -> dict[str, str]:
    """Return a minimal environment for GPG subprocesses.

    Drops dynamic-linker variables (`LD_PRELOAD`, `LD_LIBRARY_PATH`,
    `DYLD_INSERT_LIBRARIES`) and GPG-specific overrides that could subvert
    `--homedir` or the loopback pinentry policy.
    """
    env = {k: v for k, v in os.environ.items() if k in _GPG_ENV_ALLOWLIST}
    # Failures are classified by GnuPG's English texts, so its messages must not
    # be translated. The character set stays the user's: only the language is
    # pinned, which means LC_ALL (it would override both) has to be split up.
    charset = env.pop("LC_ALL", "") or env.get("LC_CTYPE", "") or env.get("LANG", "")
    if charset:
        env["LC_CTYPE"] = charset
    env["LC_MESSAGES"] = "C"
    return env


def spawn_gpg(
    cmd: Sequence[str], *, pass_fds: tuple[int, ...], pipe_stdin: bool = False
) -> subprocess.Popen[bytes]:
    """Start GnuPG without a shell, in the clean environment, sharing only ``pass_fds``."""
    return subprocess.Popen(  # noqa: S603
        cmd,
        stdin=subprocess.PIPE if pipe_stdin else subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        pass_fds=pass_fds,
        env=clean_env(),
        close_fds=True,
    )


def write_all(fd: int, data: bytes | bytearray | memoryview) -> None:
    view = memoryview(data)
    try:
        offset = 0
        while offset < len(view):
            written = os.write(fd, view[offset:])
            if written <= 0:
                raise OSError("short write to passphrase pipe")
            offset += written
    finally:
        view.release()


# Upper bound on buffered status output so a runaway GPG cannot OOM us.
_STATUS_BUF_LIMIT = 1 * 1024 * 1024


def _drain_pipe(fd: int, buffer: bytearray, *, limit: int) -> None:
    """Read ``fd`` into ``buffer`` until EOF (or ``limit``), then close ``fd``.

    Runs on a worker thread draining GPG's dedicated status pipe. Owns ``fd``:
    it is always closed here on exit.
    """
    try:
        while True:
            chunk = os.read(fd, 4096)
            if not chunk:
                return
            if len(buffer) + len(chunk) > limit:
                return
            buffer.extend(chunk)
    except OSError:
        return
    finally:
        with contextlib.suppress(OSError):
            os.close(fd)


def _write_passphrase_pipe(fd: int, secret: bytearray) -> None:
    """Write ``secret`` + newline to ``fd``, then close ``fd`` and zero ``secret``.

    Runs on a worker thread feeding GPG's ``--passphrase-fd``. Owns ``fd`` (always
    closed here) and wipes the passphrase bytes as soon as they are written so a
    plaintext copy does not linger.
    """
    try:
        write_all(fd, memoryview(secret))
        write_all(fd, b"\n")
    except OSError:
        pass
    finally:
        with contextlib.suppress(OSError):
            os.close(fd)
        if secret:
            zero_mutable_buffer(secret)


def validated_passphrase_bytes(passphrase: SecureBytes | bytes | None) -> bytearray:
    """Copy the passphrase into a mutable buffer, rejecting framing bytes.

    NUL terminates many C string paths inside pinentry helpers; CR/LF would
    prematurely close the ``--passphrase-fd`` line. The buffer is zeroed before
    raising so no unwiped copy is left behind.
    """
    if passphrase is None:
        return bytearray()
    buf = (
        bytearray(passphrase.view())
        if isinstance(passphrase, SecureBytes)
        else bytearray(passphrase)
    )
    for framing_byte in (0x00, 0x0A, 0x0D):
        if framing_byte in buf:
            zero_mutable_buffer(buf)
            raise GPGValidationError("passphrase must not contain NUL or newline characters")
    return buf


class GPGPipes:
    """fd lifecycle for the optional status and passphrase pipes of one GPG run.

    Child ends (``pass_read``, ``status_write``) are inherited by the subprocess
    and closed in the parent right after spawn. Parent ends (``pass_write``,
    ``status_read``) are handed off to the writer/drain threads via ``take_*()``,
    which then own and close them. ``close_owned()`` closes whatever was not
    handed off (the error paths) and is safe to call repeatedly.
    """

    def __init__(self, *, status: bool, passphrase: bool) -> None:
        self.pass_read: int | None = None
        self.pass_write: int | None = None
        self.status_read: int | None = None
        self.status_write: int | None = None
        if status:
            self.status_read, self.status_write = os.pipe()
            os.set_inheritable(self.status_write, True)
        if passphrase:
            self.pass_read, self.pass_write = os.pipe()
            os.set_inheritable(self.pass_read, True)

    def child_fds(self) -> tuple[int, ...]:
        return tuple(fd for fd in (self.pass_read, self.status_write) if fd is not None)

    def close_child_ends(self) -> None:
        if self.pass_read is not None:
            os.close(self.pass_read)
            self.pass_read = None
        if self.status_write is not None:
            os.close(self.status_write)
            self.status_write = None

    def take_status_read(self) -> int | None:
        fd = self.status_read
        self.status_read = None
        return fd

    def take_pass_write(self) -> int | None:
        fd = self.pass_write
        self.pass_write = None
        return fd

    def close_owned(self) -> None:
        for fd in (self.pass_read, self.pass_write, self.status_read, self.status_write):
            if fd is not None:
                with contextlib.suppress(OSError):
                    os.close(fd)
        self.pass_read = self.pass_write = self.status_read = self.status_write = None


@dataclass(frozen=True)
class CardStatusOutput:
    """What ``gpg --card-status`` said, and what it complained about."""

    colons: str
    diagnostics: str


@dataclass
class PromptRun:
    """Result of an interactive editor run driven by a :class:`PromptScript`."""

    returncode: int
    stdout: bytes
    stderr: bytes
    status: bytes
    # The first prompt the script had no answer for, if any. Its presence means
    # the run was aborted rather than completed.
    unanswered_prompt: str | None = None

    def status_records(self) -> list[list[str]]:
        """The `[GNUPG:]` records GnuPG emitted, split into fields."""
        return parse_status(self.status)


# GnuPG announces a prompt as `[GNUPG:] GET_LINE <keyword>` (also GET_BOOL for
# yes/no questions and GET_HIDDEN for secrets).
_PROMPT_PREFIXES = ("GET_LINE", "GET_BOOL", "GET_HIDDEN")


def answer_prompts(
    status_fd: int,
    command_fd: int,
    script: PromptScript,
    transcript: bytearray,
    outcome: dict[str, str],
) -> None:
    """Answer GnuPG's prompts from ``script`` until the status stream ends.

    Runs on a worker thread and owns both fds. A prompt the script cannot answer
    stops the conversation: the command pipe is closed, which makes GnuPG abort
    the operation rather than proceed on a guess. The offending keyword is
    reported through ``outcome`` so the user can be told what was asked.
    """
    buffer = bytearray()
    answering = True
    try:
        while True:
            chunk = os.read(status_fd, 4096)
            if not chunk:
                return
            if len(transcript) + len(chunk) <= _STATUS_BUF_LIMIT:
                transcript.extend(chunk)
            buffer.extend(chunk)
            while b"\n" in buffer:
                line, _, rest = bytes(buffer).partition(b"\n")
                buffer = bytearray(rest)
                if not answering:
                    continue
                keyword = prompt_keyword(line)
                if keyword is None:
                    continue
                answer = script.take(keyword)
                if answer is None:
                    outcome.setdefault("unanswered", keyword)
                    answering = False
                    with contextlib.suppress(OSError):
                        os.close(command_fd)
                    continue
                try:
                    write_all(command_fd, answer + b"\n")
                finally:
                    if isinstance(answer, bytes):
                        del answer
    except OSError:
        return
    finally:
        with contextlib.suppress(OSError):
            os.close(status_fd)
        if answering:
            with contextlib.suppress(OSError):
                os.close(command_fd)


def prompt_keyword(line: bytes) -> str | None:
    """Extract the prompt keyword from one `[GNUPG:]` status line."""
    text = line.decode("utf-8", errors="replace").strip()
    if not text.startswith("[GNUPG:] "):
        return None
    parts = text.removeprefix("[GNUPG:] ").split()
    if len(parts) < 2 or parts[0] not in _PROMPT_PREFIXES:
        return None
    return parts[1]


def start_status_reader(fd: int | None, buffer: bytearray) -> threading.Thread | None:
    """Start the drain thread for GPG's status pipe; the thread owns ``fd``."""
    if fd is None:
        return None
    thread = threading.Thread(
        target=_drain_pipe,
        args=(fd, buffer),
        kwargs={"limit": _STATUS_BUF_LIMIT},
        daemon=True,
    )
    thread.start()
    return thread


def start_passphrase_writer(fd: int | None, secret: bytearray) -> threading.Thread | None:
    """Start the writer thread for ``--passphrase-fd``; the thread owns ``fd``."""
    if fd is None:
        return None
    thread = threading.Thread(target=_write_passphrase_pipe, args=(fd, secret), daemon=True)
    thread.start()
    return thread
