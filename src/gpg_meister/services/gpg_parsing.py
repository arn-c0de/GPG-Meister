"""Turns raw GnuPG output into models and errors. Never starts a process."""

from __future__ import annotations

import contextlib
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from gpg_meister.models.key_info import KeyAlgorithm, KeyInfo, TrustLevel
from gpg_meister.models.message import SignatureStatus
from gpg_meister.services.errors import (
    GPGCardError,
    GPGCardPinError,
    GPGPassphraseError,
    GPGProcessError,
)


@dataclass(frozen=True)
class GPGRun:
    """Result of a single GPG subprocess invocation.

    `status` carries only `[GNUPG:]` lines read from a dedicated status pipe;
    `stderr` carries only diagnostic text. They are never multiplexed.
    """

    args: tuple[str, ...]
    returncode: int
    stdout: bytes
    stderr: bytes
    status: bytes


# GnuPG colon-format trust letters → our TrustLevel (doc/DETAILS).
_TRUST_MAP: dict[str, TrustLevel] = {
    "u": TrustLevel.ULTIMATE,
    "f": TrustLevel.FULL,
    "m": TrustLevel.MARGINAL,
    "n": TrustLevel.NEVER,
    "-": TrustLevel.UNKNOWN,
    "q": TrustLevel.UNKNOWN,
    "e": TrustLevel.UNKNOWN,
    "r": TrustLevel.NEVER,
}


# GnuPG numeric algorithm IDs → our enum (doc/DETAILS):
# 1=RSA, 17=DSA, 18=ECDH, 19=ECDSA, 22=EdDSA.
_ALGORITHM_MAP: dict[str, KeyAlgorithm] = {
    "1": KeyAlgorithm.RSA,
    "17": KeyAlgorithm.DSA,
    "18": KeyAlgorithm.ECDH,
    "19": KeyAlgorithm.ECDSA,
    "22": KeyAlgorithm.EDDSA,
}


def _trust_from_gpg(letter: str) -> TrustLevel:
    return _TRUST_MAP.get(letter, TrustLevel.UNKNOWN)


def _algorithm_from_gpg(numeric: str) -> KeyAlgorithm:
    """Map GnuPG's numeric algorithm id (`pub:1`, etc.) to our enum."""
    return _ALGORITHM_MAP.get(numeric, KeyAlgorithm.UNKNOWN)


# Field 15 of a `sec`/`ssb` record (doc/DETAILS) is overloaded: "+" means the
# secret key is stored on this computer, "#" means it is not available here
# (offline primary or an unlearned stub), and anything else is the serial number
# of the token holding it.
_SECRET_AVAILABLE = "+"  # noqa: S105 - a GnuPG status marker, not a credential


_SECRET_UNAVAILABLE = "#"  # noqa: S105 - a GnuPG status marker, not a credential


def token_state(raw: str) -> tuple[str, bool]:
    """Split field 15 into ``(card_serial, is_stub)``."""
    value = raw.strip()
    if not value or value == _SECRET_AVAILABLE:
        return "", False
    if value == _SECRET_UNAVAILABLE:
        return "", True
    return value, True


def to_key_info(entry: dict[str, Any]) -> KeyInfo:
    fingerprint = entry.get("fingerprint", "")
    uids_raw = entry.get("uids", [])
    user_ids = tuple(uid for uid in uids_raw if isinstance(uid, str))
    created = int(entry.get("date") or 0)
    expires_raw = entry.get("expires") or ""
    expires = int(expires_raw) if expires_raw and expires_raw.isdigit() else 0

    primary_serial, is_stub = token_state(str(entry.get("token_sn") or ""))
    card_serial = primary_serial or str(entry.get("card_sn") or "")
    subkeys = tuple(
        str(fpr).upper() for fpr in entry.get("subkeys", []) if isinstance(fpr, str) and fpr
    )

    return KeyInfo(
        fingerprint=fingerprint,
        user_ids=user_ids,
        algorithm=_algorithm_from_gpg(str(entry.get("algo", "1"))),
        raw_algorithm_id=str(entry.get("algo", "")),
        length=int(entry.get("length") or 0) or 2048,
        created_at=datetime.fromtimestamp(created, tz=UTC) if created else datetime.now(UTC),
        expires_at=datetime.fromtimestamp(expires, tz=UTC) if expires else None,
        is_revoked=str(entry.get("trust", "")) == "r",
        has_private_key="sec" in entry.get("type", "") if isinstance(entry.get("type"), str) else False,
        is_stub=is_stub,
        has_local_subkeys=bool(entry.get("local_subkeys")),
        card_serial=card_serial,
        subkey_fingerprints=subkeys,
        trust=_trust_from_gpg(str(entry.get("trust", "-"))[:1] or "-"),
    )


def decode_output(data: bytes) -> str:
    return data.decode("utf-8", errors="replace")


def _output_lines(data: bytes) -> list[str]:
    """Split GnuPG's machine-readable output into lines, at ``\\n`` only.

    ``str.splitlines`` also breaks at U+0085, U+2028 and U+2029. GnuPG passes
    those through unescaped, so a user ID containing one could smuggle a forged
    ``[GNUPG:]`` record (say, an ``IMPORT_OK`` for someone else's key) past us.
    """
    return [decode_output(line.rstrip(b"\r")) for line in data.split(b"\n")]


def require_ok(proc: GPGRun, message: str, *, ok: tuple[int, ...] = (0,)) -> None:
    """Raise ``GPGProcessError`` unless the run's return code is acceptable.

    Centralises the ``message: <truncated stderr>`` pattern so the truncation
    width and decoding stay identical across every call site. ``ok`` lists the
    return codes that count as success (delete operations also accept 2).
    """
    if proc.returncode not in ok:
        raise GPGProcessError(f"{message}: {decode_output(proc.stderr)[:200]}")


def parse_colons_keys(data: bytes) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None
    # `fpr` records describe whichever key record preceded them, so the parser
    # has to remember whether that was the primary key or one of its subkeys.
    in_subkey = False
    for raw_line in _output_lines(data):
        fields = raw_line.split(":")
        if not fields:
            continue
        rec_type = fields[0]
        if rec_type in {"pub", "sec"}:
            in_subkey = False
            current = {
                "type": rec_type,
                "trust": fields[1] if len(fields) > 1 else "",
                "length": fields[2] if len(fields) > 2 else "",
                "algo": fields[3] if len(fields) > 3 else "",
                "date": fields[5] if len(fields) > 5 else "",
                "expires": fields[6] if len(fields) > 6 else "",
                "uids": [],
                "subkeys": [],
                "token_sn": fields[14] if len(fields) > 14 else "",
                "card_sn": token_state(fields[14] if len(fields) > 14 else "")[0],
            }
            rows.append(current)
        elif rec_type in {"ssb", "sub"} and current is not None:
            in_subkey = True
            # A card-backed key usually keeps its primary offline and only the
            # subkeys on the token, so the token S/N shows up on the `ssb` line.
            # It identifies the device for the whole key, but it says nothing
            # about the primary key's own availability — `token_sn` (the primary
            # record's field 15) stays the authority on that, so a key whose
            # primary is still on disk remains exportable.
            token_sn = fields[14] if len(fields) > 14 else ""
            if token_sn == _SECRET_AVAILABLE:
                current["local_subkeys"] = True
            if not current.get("card_sn"):
                current["card_sn"] = token_state(token_sn)[0]
        elif rec_type == "fpr" and current is not None and len(fields) > 9:
            if in_subkey:
                # A smartcard reports the fingerprint of the *subkey* in each of
                # its slots, so those have to be recorded to recognise a card's
                # keys in the keyring at all.
                current.setdefault("subkeys", []).append(fields[9])
            else:
                current.setdefault("fingerprint", fields[9])
        elif rec_type == "uid" and current is not None and len(fields) > 9:
            uid = fields[9]
            if uid:
                current.setdefault("uids", []).append(uid)
    return [row for row in rows if row.get("fingerprint")]


def parse_status(stderr: bytes) -> list[list[str]]:
    records: list[list[str]] = []
    for line in _output_lines(stderr):
        if not line.startswith("[GNUPG:] "):
            continue
        records.append(line.removeprefix("[GNUPG:] ").split())
    return records


# IMPORT_OK's flag for "contains a private key", and the position of the number
# of private keys read in IMPORT_RES (doc/DETAILS).
_IMPORT_OK_SECRET = 16
_IMPORT_RES_SEC_READ = 10


def secret_import_failed(records: Iterable[Sequence[str]]) -> bool:
    """True when GnuPG read a private key but did not store it completely.

    The public half is imported, and reported with ``IMPORT_OK``, before the
    private half is handed to gpg-agent. That first record alone therefore says
    nothing about whether the private key arrived.
    """
    read = stored = 0
    for record in records:
        if len(record) > 1 and record[0] == "IMPORT_OK" and record[1].isdigit():
            stored += bool(int(record[1]) & _IMPORT_OK_SECRET)
        elif len(record) > _IMPORT_RES_SEC_READ and record[0] == "IMPORT_RES":
            count = record[_IMPORT_RES_SEC_READ]
            read = int(count) if count.isdigit() else 0
    return stored < read


# GnuPG emits exactly one of these per signature; the ones other than GOODSIG
# all mean "do not trust this signature as-is" even though gpg still exits 0 and
# (for the EXP*/REV* variants) still emits a companion VALIDSIG line.
_SIG_DOWNGRADE = {
    "REVKEYSIG": SignatureStatus.REVOKED_KEY,
    "EXPKEYSIG": SignatureStatus.EXPIRED_KEY,
    "EXPSIG": SignatureStatus.EXPIRED_SIG,
    "BADSIG": SignatureStatus.INVALID,
    "ERRSIG": SignatureStatus.ERROR,
}


# Position of the primary key's fingerprint in a VALIDSIG record (doc/DETAILS).
_VALIDSIG_PRIMARY = 10


def evaluate_signature(
    records: Iterable[Sequence[str]],
) -> tuple[SignatureStatus, str | None, datetime | None]:
    """Derive ``(status, signer_fingerprint, signed_at)`` from gpg status records.

    Validity is taken from the status records, never the exit code. A signature
    is :data:`SignatureStatus.VALID` only when gpg reports ``GOODSIG`` *and*
    ``VALIDSIG`` and none of the revocation/expiry/error variants are present.
    Revoked- or expired-key signatures still produce a ``VALIDSIG`` line (so the
    fingerprint is recovered) but are downgraded so callers never treat them as
    trustworthy. The signer fingerprint is bound to the full-length ``VALIDSIG``
    fingerprint rather than the short key id from ``GOODSIG``/``BADSIG``. It is
    the *primary* key's: a signature made by a signing subkey names that subkey
    first, and the keyring (and with it the signer's trust) knows only primaries.
    """
    has_goodsig = False
    has_validsig = False
    downgrade: SignatureStatus | None = None
    signer_fp: str | None = None
    signed_at: datetime | None = None

    for record in records:
        if not record:
            continue
        tag = record[0]
        if tag == "GOODSIG":
            has_goodsig = True
        elif tag == "VALIDSIG" and len(record) > 1:
            has_validsig = True
            signer_fp = record[_VALIDSIG_PRIMARY] if len(record) > _VALIDSIG_PRIMARY else record[1]
            if len(record) > 3:
                with contextlib.suppress(ValueError, OSError, OverflowError):
                    signed_at = datetime.fromtimestamp(float(record[3]), tz=UTC)
        elif tag in _SIG_DOWNGRADE:
            # Worst observed problem wins (a later BADSIG must not be masked).
            downgrade = _SIG_DOWNGRADE[tag]

    if downgrade is not None:
        return downgrade, signer_fp, signed_at
    if has_goodsig and has_validsig:
        return SignatureStatus.VALID, signer_fp, signed_at
    if has_goodsig or has_validsig:
        # A lone GOODSIG/VALIDSIG without its companion is anomalous; refuse to
        # assert validity rather than fail open.
        return SignatureStatus.ERROR, signer_fp, signed_at
    return SignatureStatus.NONE, None, None


# GnuPG's CARDCTRL status codes (doc/DETAILS) that mean "we cannot talk to a
# card right now": 1 = please insert one, 5 = none available, 6 = no reader.
_CARDCTRL_MISSING = {"1", "5", "6"}


# stderr fragments GnuPG/scdaemon produce for the same situation. Matched
# case-insensitively against the combined status+stderr text.
_CARD_MISSING_MARKERS: tuple[str, ...] = (
    "no such device",
    "card not present",
    "no openpgp card",
    "openpgp card not available",
    "card removed",
    "selecting card failed",
    "no card reader",
    "card error",
)


_CARD_PIN_MARKERS: tuple[str, ...] = (
    "bad pin",
    "wrong pin",
    "invalid pin",
    "pin blocked",
    "card is permanently locked",
    "chv retry counter",
)


def card_diagnosis(
    records: Iterable[Sequence[str]],
    combined_text: str,
) -> tuple[type[GPGCardError], str] | None:
    """Classify a failed run as a card problem, or return ``None``.

    Card failures are separated from passphrase failures because the remedy is
    different — plug the token in (or stop retrying a blocked PIN) rather than
    retype a passphrase.
    """
    lowered = combined_text.lower()
    if any(marker in lowered for marker in _CARD_PIN_MARKERS):
        return GPGCardPinError, (
            "the smartcard PIN was rejected — check the remaining attempts before retrying"
        )
    for record in records:
        if len(record) > 1 and record[0] == "CARDCTRL" and record[1] in _CARDCTRL_MISSING:
            return GPGCardError, "no smartcard is available — insert your token and try again"
    if any(marker in lowered for marker in _CARD_MISSING_MARKERS):
        return GPGCardError, "no smartcard is available — insert your token and try again"
    return None


def raise_for_card_failure(
    records: Iterable[Sequence[str]],
    combined_text: str,
    *,
    operation: str,
) -> None:
    """Raise the matching card error when a failed run blames the token."""
    diagnosis = card_diagnosis(records, combined_text)
    if diagnosis is None:
        return
    error_type, reason = diagnosis
    # GnuPG's own text rides along: the normalised reason cannot tell a missing
    # scdaemon from a switched-off card interface, and those need different fixes.
    raise error_type(f"{operation} failed: {reason}", diagnostics=combined_text)


def _only_signature_unverifiable(records: Iterable[Sequence[str]]) -> bool:
    """True when decryption succeeded and only the signature check could not run.

    gpg exits non-zero for a message signed by a key we do not have, although the
    plaintext is intact. A signature that is actually *bad*, or any integrity
    failure of the encryption itself, still fails the whole operation.
    """
    tags = {record[0] for record in records if record}
    return {"DECRYPTION_OKAY", "ERRSIG"} <= tags and not tags & {
        "BADSIG",
        "BADMDC",
        "DECRYPTION_FAILED",
    }


def require_decrypt_ok(proc: GPGRun) -> None:
    """Raise the matching error for a failed decryption run."""
    if proc.returncode == 0 or _only_signature_unverifiable(parse_status(proc.status)):
        return
    status_text = decode_output(proc.status)
    stderr_text = decode_output(proc.stderr)
    combined = (status_text + "\n" + stderr_text).lower()
    detail = (stderr_text or status_text)[:200]
    # A smartcard-backed key fails with "no secret key" too when the
    # token is simply unplugged; classify that before the passphrase
    # branch so the user is told to insert it.
    raise_for_card_failure(parse_status(proc.status), combined, operation="decryption")
    if "bad_passphrase" in combined or "bad passphrase" in combined or "no secret key" in combined:
        raise GPGPassphraseError(f"decryption failed: {detail}")
    raise GPGProcessError(f"decryption failed: {detail}")


def decryption_fingerprint(records: Iterable[Sequence[str]]) -> str | None:
    """Return the secret-key fingerprint GPG used for a successful decrypt."""
    for record in records:
        if len(record) > 1 and record[0] == "DECRYPTION_KEY":
            return record[1]
    return None
