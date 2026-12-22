"""The decrypted payload of a vault: manifest segment plus key-material stream.

Knows the byte layout, including the legacy one; does no encryption and no I/O.
"""

from __future__ import annotations

import io
import struct
from dataclasses import dataclass

import msgpack

from gpg_meister.models.vault import (
    MAX_VAULT_ARMOR_LENGTH,
    VaultKeyEntry,
    VaultManifest,
)
from gpg_meister.security.errors import VaultFormatError
from gpg_meister.security.secure_bytes import (
    _zero_bytes_object,
    zero_mutable_buffer,
)

_U32 = struct.Struct(">I")


_FINGERPRINT_BYTES = 20


@dataclass(frozen=True)
class CollectedEntry:
    entry: VaultKeyEntry
    public_key: bytes
    private_key: bytes | None


@dataclass(frozen=True)
class KeySlice:
    public_start: int
    public_end: int
    private_start: int
    private_end: int


def _serialise_manifest(manifest: VaultManifest) -> bytes:
    """Serialise the manifest to msgpack bytes.

    `model_dump(mode="json")` converts datetimes to ISO-8601 strings first, so
    they round-trip without precision loss and without msgpack extension types.
    An empty ``unlock_slots`` is left out: releases that predate the field reject
    unknown ones, and an ordinary vault must stay readable for them.
    """
    obj = manifest.model_dump(mode="json")
    for entry in obj["keys"]:
        if not entry["unlock_slots"]:
            del entry["unlock_slots"]
    return msgpack.packb(obj, use_bin_type=True)  # type: ignore[no-any-return]


def _deserialise_manifest(blob: bytes | memoryview) -> VaultManifest:
    obj = msgpack.unpackb(
        blob,
        raw=False,
        max_str_len=64 * 1024,
        max_bin_len=64 * 1024,
        max_array_len=65536,
        max_map_len=65536,
    )
    if not isinstance(obj, dict):
        raise VaultFormatError("vault payload is not a manifest object")
    try:
        return VaultManifest.model_validate(obj)
    except Exception as exc:
        raise VaultFormatError(f"manifest validation failed: {exc}") from exc


def _append_key_material(
    payload: bytearray,
    *,
    fingerprint: str,
    public_key: bytes,
    private_key: bytes | None,
) -> None:
    if not public_key or len(public_key) > MAX_VAULT_ARMOR_LENGTH:
        raise VaultFormatError("public key material length is invalid")
    if private_key is not None and len(private_key) > MAX_VAULT_ARMOR_LENGTH:
        raise VaultFormatError("private key material length is invalid")
    payload.extend(bytes.fromhex(fingerprint))
    payload.extend(_U32.pack(len(public_key)))
    payload.extend(public_key)
    payload.extend(_U32.pack(len(private_key or b"")))
    if private_key:
        payload.extend(private_key)


def serialise_segmented_payload(
    collected: tuple[CollectedEntry, ...],
    manifest: VaultManifest,
) -> bytearray:
    manifest_bytes = _serialise_manifest(manifest)
    try:
        payload = bytearray(_U32.pack(len(manifest_bytes)))
        payload.extend(manifest_bytes)
    finally:
        _zero_bytes_object(manifest_bytes)
    for item in collected:
        _append_key_material(
            payload,
            fingerprint=item.entry.fingerprint,
            public_key=item.public_key,
            private_key=item.private_key,
        )
    return payload


def _read_u32(view: memoryview, offset: int) -> tuple[int, int]:
    if offset + _U32.size > len(view):
        raise VaultFormatError("vault payload is truncated")
    return _U32.unpack_from(view, offset)[0], offset + _U32.size


def _legacy_bytes_to_str(value: object) -> object:
    """Recursively decode msgpack ``bytes`` → ``str`` for legacy metadata.

    Key-material armor is popped out of the raw map as zeroable ``bytes`` *before*
    this runs, so this only ever touches the small, non-secret metadata fields —
    private key material must never reach this function and become an unzeroable
    immutable ``str``.
    """
    if isinstance(value, bytes):
        return value.decode("utf-8")
    if isinstance(value, dict):
        return {_legacy_bytes_to_str(k): _legacy_bytes_to_str(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_legacy_bytes_to_str(v) for v in value]
    return value


def _rebuild_legacy_segmented_payload(payload: bytearray) -> tuple[VaultManifest, int]:
    """Parse a legacy (pre-segmented, msgpack-map) vault and normalise it.

    Older vaults stored key armor inline in the msgpack manifest rather than in a
    length-prefixed segment stream. This rebuilds ``payload`` in place into the
    modern segmented form and returns ``(manifest, key_stream_offset)`` so the
    shared slice walk in the caller works unchanged. The plaintext has already
    been authenticated via AEAD, but we still defend against a peer-crafted vault
    an unsuspecting user imports. Key material is handled as zeroable ``bytes``
    throughout and the immutable intermediates are wiped on the way out.
    """
    collected_material: list[tuple[str, bytes, bytes | None]] = []
    try:
        stream = io.BytesIO(payload)
        # raw=True keeps every value as `bytes`. We pull the private/public
        # key armor straight out of the raw map below — *before* decoding any
        # metadata to `str` — so key material never becomes an unzeroable
        # immutable `str`. Only the small, non-secret metadata fields are
        # decoded to `str` for pydantic.
        manifest_obj = msgpack.unpack(
            stream,
            raw=True,
            max_str_len=MAX_VAULT_ARMOR_LENGTH,
            max_bin_len=MAX_VAULT_ARMOR_LENGTH,
            max_array_len=65536,
            max_map_len=65536,
            strict_map_key=False,
        )
        if not isinstance(manifest_obj, dict):
            raise VaultFormatError("legacy manifest is not a msgpack map")

        _pop_legacy_key_material(manifest_obj, collected_material)

        # Now decode the remaining (armor-free) metadata to str for pydantic.
        decoded_obj = _legacy_bytes_to_str(manifest_obj)
        if not isinstance(decoded_obj, dict):
            raise VaultFormatError("legacy manifest decoded to non-dict")

        manifest = VaultManifest.model_validate(decoded_obj)

        if collected_material:
            return manifest, _replace_with_segmented_payload(
                payload, manifest, collected_material
            )
        # Segmented-but-no-prefix (if it ever existed).
        return manifest, stream.tell()
    except VaultFormatError:
        raise
    except Exception as exc:
        raise VaultFormatError(f"legacy manifest decoding failed: {exc}") from exc
    finally:
        # Best-effort wipe of the immutable key-material intermediates; the
        # authoritative copy now lives in the (zeroable) payload bytearray.
        for _fp, _pub, _priv in collected_material:
            _zero_bytes_object(_pub)
            if _priv is not None:
                _zero_bytes_object(_priv)
        collected_material.clear()


def _pop_legacy_key_material(
    manifest_obj: dict[object, object],
    out: list[tuple[str, bytes, bytes | None]],
) -> None:
    """Pop key armor (as zeroable ``bytes``) out of the raw map before validation.

    Appends into ``out`` so the caller can wipe everything collected so far even
    when a later entry turns out to be malformed.
    """
    raw_keys = manifest_obj.get(b"keys", [])
    if not isinstance(raw_keys, list):
        raise VaultFormatError("legacy manifest 'keys' is not a list")
    for key_entry in raw_keys:
        if not isinstance(key_entry, dict):
            raise VaultFormatError("legacy manifest key entry is not a map")
        if b"public_key_armored" not in key_entry:
            continue
        pub = key_entry.pop(b"public_key_armored")
        priv = key_entry.pop(b"private_key_armored", None)
        if not isinstance(pub, bytes):
            raise VaultFormatError("legacy public key armor is not bytes")
        if priv is not None and not isinstance(priv, bytes):
            raise VaultFormatError("legacy private key armor is not bytes")
        fp_raw = key_entry.get(b"fingerprint")
        fp = fp_raw.decode("utf-8") if isinstance(fp_raw, bytes) else fp_raw
        if not isinstance(fp, str):
            raise VaultFormatError("legacy manifest key entry missing fingerprint")
        out.append((fp, pub, priv))


def _replace_with_segmented_payload(
    payload: bytearray,
    manifest: VaultManifest,
    collected_material: list[tuple[str, bytes, bytes | None]],
) -> int:
    """Rebuild ``payload`` in place into the modern segmented form.

    Returns the key-stream offset (one past the manifest segment) so the
    caller's slice walk works unchanged.
    """
    manifest_bytes = _serialise_manifest(manifest)
    manifest_len = len(manifest_bytes)
    new_payload: bytearray | None = None
    try:
        new_payload = bytearray(_U32.pack(manifest_len))
        new_payload.extend(manifest_bytes)
        for fp, pub, priv in collected_material:
            _append_key_material(new_payload, fingerprint=fp, public_key=pub, private_key=priv)
        # Update the original payload bytearray in-place.
        zero_mutable_buffer(payload)
        payload.clear()
        payload.extend(new_payload)
    finally:
        _zero_bytes_object(manifest_bytes)
        if new_payload is not None:
            zero_mutable_buffer(new_payload)
    return _U32.size + manifest_len


def deserialise_segmented_payload(
    payload: bytearray,
) -> tuple[VaultManifest, dict[str, KeySlice]]:
    # Heuristic: if the first byte is a msgpack map (0x80-0x8f), this is a legacy
    # vault without the 4-byte length prefix; rebuild it into the modern form.
    if not payload:
        raise VaultFormatError("vault payload is empty")
    if 0x80 <= payload[0] <= 0x8F:
        manifest, offset = _rebuild_legacy_segmented_payload(payload)
    else:
        view = memoryview(payload)
        manifest_len, offset = _read_u32(view, 0)
        manifest_end = offset + manifest_len
        if manifest_end > len(view):
            raise VaultFormatError("vault manifest segment is truncated")
        manifest = _deserialise_manifest(view[offset:manifest_end])
        offset = manifest_end

    view = memoryview(payload)
    key_slices: dict[str, KeySlice] = {}
    for entry in manifest.keys:
        key_slice, offset = _read_key_slice(view, offset, entry)
        key_slices[entry.fingerprint] = key_slice
    if offset != len(view):
        raise VaultFormatError("vault key stream has trailing data")
    return manifest, key_slices


def _read_key_slice(
    view: memoryview, offset: int, entry: VaultKeyEntry
) -> tuple[KeySlice, int]:
    """Walk one key's segment (fingerprint + public + private) and validate it."""
    if offset + _FINGERPRINT_BYTES > len(view):
        raise VaultFormatError("vault key stream is truncated")
    fingerprint = bytes(view[offset : offset + _FINGERPRINT_BYTES]).hex().upper()
    offset += _FINGERPRINT_BYTES

    public_len, offset = _read_u32(view, offset)
    if public_len < 1 or public_len > MAX_VAULT_ARMOR_LENGTH:
        raise VaultFormatError("public key segment length is invalid")
    public_start, public_end = offset, offset + public_len
    if public_end > len(view):
        raise VaultFormatError("public key segment is truncated")
    offset = public_end

    private_len, offset = _read_u32(view, offset)
    if private_len > MAX_VAULT_ARMOR_LENGTH:
        raise VaultFormatError("private key segment length is invalid")
    private_start, private_end = offset, offset + private_len
    if private_end > len(view):
        raise VaultFormatError("private key segment is truncated")
    offset = private_end

    if fingerprint != entry.fingerprint:
        raise VaultFormatError("key stream fingerprint order mismatch")
    if entry.has_private_key and private_len < 1:
        raise VaultFormatError("private key entry is missing private key material")
    return KeySlice(public_start, public_end, private_start, private_end), offset
