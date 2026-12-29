"""Decoder for combolite's canonical value encoding (core spec 14.6).

A row returned by :meth:`combolite_serve.store.Store.scan_rows` is the raw
canonical bytes of one ``cdb_value``. :func:`decode` turns those bytes into
ordinary Python objects so a consumer (the jev-observatory inspector) can read a
store's rows without crossing the C ABI for each field.

Wire format (every value is a 1-byte tag + payload; tags >= 0x40 carry a varint
length so an unknown variable type can still be skipped):

* ``0x00`` null, ``0x01`` false, ``0x02`` true
* ``0x03`` int    -- zigzag varint
* ``0x04`` f64    -- 8 bytes IEEE-754, file byte order
* ``0x05`` f32    -- 4 bytes IEEE-754, file byte order
* ``0x06`` timestamp -- 1 byte precision + 8 bytes u64 ticks (file byte order)
* ``0x07`` ref    -- two varints (store id, entry id)
* ``0x40`` string -- varint length + UTF-8 bytes
* ``0x41`` binary -- varint length + raw bytes
* ``0x43`` array  -- varint total, then varint count, then `count` values
* ``0x44`` object -- varint total, varint count, a width byte, a field-id/offset
                     directory, then `count` values (returned as a field-id dict)

Decimal (0x42), vector (0x45), blob ref (0x46) and collated string (0x47) are
variable-length but not interpreted here; each is returned as a :class:`Raw`
(tag + undecoded payload bytes) so a row carrying one still decodes losslessly.

The decoder is strict/fail-closed: a truncated buffer, a non-canonical varint,
or trailing bytes after the top-level value raise :class:`DecodeError`. It never
executes or renders the bytes -- they are untrusted content (see
gorovehq/combolite-core#187); a consumer that DISPLAYS a decoded string must
still sanitize dangerous Unicode (bidi / zero-width / homoglyph) itself.
"""

from __future__ import annotations

import struct
from typing import Any, NamedTuple

# Tags (core cdb_value.h, spec 14.6.1).
_TAG_NULL = 0x00
_TAG_FALSE = 0x01
_TAG_TRUE = 0x02
_TAG_INT = 0x03
_TAG_F64 = 0x04
_TAG_F32 = 0x05
_TAG_TIMESTAMP = 0x06
_TAG_REF = 0x07
_TAG_STRING = 0x40
_TAG_BINARY = 0x41
_TAG_ARRAY = 0x43
_TAG_OBJECT = 0x44
_TAG_FIRST_VARIABLE = 0x40

# width-code (2 bits) -> byte width, for the object directory.
_WIDTH = {0: 1, 1: 2, 2: 4, 3: 8}


class DecodeError(ValueError):
    """The bytes are not a well-formed canonical value (fail-closed)."""


class Ref(NamedTuple):
    """A reference value (tag 0x07): a store id + entry id."""

    store_id: int
    entry_id: int


class Timestamp(NamedTuple):
    """A timestamp value (tag 0x06): a precision code + tick count."""

    precision: int
    ticks: int


class Raw(NamedTuple):
    """An undecoded variable value (decimal / vector / blob ref / collated)."""

    tag: int
    payload: bytes


# Varint bit layout (LEB128): 7 value bits per byte, high bit continues.
_VARINT_LOW7 = 0x7F
_VARINT_CONTINUE = 0x80
_VARINT_MAX_SHIFT = 63  # a 64-bit value fits within 10 groups


def _uvarint(data: bytes, i: int) -> tuple[int, int]:
    """Decode an LEB128 varint at ``data[i:]``; return (value, next index)."""
    result = 0
    shift = 0
    start = i
    while True:
        if i >= len(data):
            raise DecodeError("truncated varint")
        if shift > _VARINT_MAX_SHIFT:
            raise DecodeError("varint exceeds 64 bits")
        byte = data[i]
        i += 1
        result |= (byte & _VARINT_LOW7) << shift
        if byte < _VARINT_CONTINUE:
            # Canonical form: no trailing all-zero continuation group.
            if byte == 0 and i - start > 1:
                raise DecodeError("non-canonical varint")
            return result, i
        shift += 7


def _zigzag(u: int) -> int:
    """Undo zigzag so small magnitudes of either sign decode correctly."""
    return (u >> 1) ^ -(u & 1)


def _load_width(data: bytes, pos: int, width: int, little: bool) -> int:
    """Read a fixed-width unsigned int (object directory id/offset)."""
    if pos + width > len(data):
        raise DecodeError("truncated object directory")
    return int.from_bytes(data[pos : pos + width], "little" if little else "big")


# --- fixed-tag handlers (0x00-0x3F), each returning (value, next index) ---
# Table dispatch instead of one long if-chain keeps the decoder flat and under
# the branch/return limits while staying a literal transcription of the tags.


def _d_null(data: bytes, i: int, little: bool) -> tuple[Any, int]:
    """Null (0x00)."""
    return None, i


def _d_false(data: bytes, i: int, little: bool) -> tuple[Any, int]:
    """False (0x01)."""
    return False, i


def _d_true(data: bytes, i: int, little: bool) -> tuple[Any, int]:
    """True (0x02)."""
    return True, i


def _d_int(data: bytes, i: int, little: bool) -> tuple[Any, int]:
    """Int (0x03): zigzag varint."""
    u, i = _uvarint(data, i)
    return _zigzag(u), i


def _d_f64(data: bytes, i: int, little: bool) -> tuple[Any, int]:
    """f64 (0x04): 8 IEEE-754 bytes in file byte order."""
    if i + 8 > len(data):
        raise DecodeError("truncated f64")
    (v,) = struct.unpack_from("<d" if little else ">d", data, i)
    return v, i + 8


def _d_f32(data: bytes, i: int, little: bool) -> tuple[Any, int]:
    """f32 (0x05): 4 IEEE-754 bytes in file byte order."""
    if i + 4 > len(data):
        raise DecodeError("truncated f32")
    (v,) = struct.unpack_from("<f" if little else ">f", data, i)
    return v, i + 4


def _d_timestamp(data: bytes, i: int, little: bool) -> tuple[Any, int]:
    """Timestamp (0x06): 1 precision byte + 8 u64 tick bytes."""
    if i + 9 > len(data):
        raise DecodeError("truncated timestamp")
    ticks = int.from_bytes(data[i + 1 : i + 9], "little" if little else "big")
    return Timestamp(data[i], ticks), i + 9


def _d_ref(data: bytes, i: int, little: bool) -> tuple[Any, int]:
    """Ref (0x07): two varints (store id, entry id)."""
    store_id, i = _uvarint(data, i)
    entry_id, i = _uvarint(data, i)
    return Ref(store_id, entry_id), i


_FIXED = {
    _TAG_NULL: _d_null,
    _TAG_FALSE: _d_false,
    _TAG_TRUE: _d_true,
    _TAG_INT: _d_int,
    _TAG_F64: _d_f64,
    _TAG_F32: _d_f32,
    _TAG_TIMESTAMP: _d_timestamp,
    _TAG_REF: _d_ref,
}


def _decode_variable(tag: int, data: bytes, i: int, little: bool) -> tuple[Any, int]:
    """Decode a variable-length value (tag >= 0x40): varint length + payload."""
    total, j = _uvarint(data, i)
    end = j + total
    if end > len(data):
        raise DecodeError("truncated variable-length value")
    if tag == _TAG_STRING:
        try:
            return data[j:end].decode("utf-8"), end
        except UnicodeDecodeError as exc:
            raise DecodeError("string is not valid UTF-8") from exc
    if tag == _TAG_BINARY:
        return bytes(data[j:end]), end
    if tag == _TAG_ARRAY:
        return _decode_array(data, j, end, little), end
    if tag == _TAG_OBJECT:
        return _decode_object(data, j, end, little), end
    # decimal / vector / blob ref / collated: kept losslessly, not decoded.
    return Raw(tag, bytes(data[j:end])), end


def _decode(data: bytes, i: int, little: bool) -> tuple[Any, int]:
    """Decode one value at ``data[i:]``; return (python value, next index)."""
    if i >= len(data):
        raise DecodeError("truncated value (no tag)")
    tag = data[i]
    i += 1
    handler = _FIXED.get(tag)
    if handler is not None:
        return handler(data, i, little)
    if tag >= _TAG_FIRST_VARIABLE:
        return _decode_variable(tag, data, i, little)
    raise DecodeError(f"unknown fixed tag 0x{tag:02x}")


def _decode_array(data: bytes, start: int, end: int, little: bool) -> list[Any]:
    """Decode an array payload ``data[start:end]`` (varint count, then values)."""
    count, i = _uvarint(data, start)
    out: list[Any] = []
    for _ in range(count):
        value, i = _decode(data, i, little)
        out.append(value)
    if i != end:
        raise DecodeError("array length mismatch")
    return out


def _decode_object(data: bytes, start: int, end: int, little: bool) -> dict[int, Any]:
    """Decode an object payload (count, width byte, directory, values) to a dict.

    Returns a ``{field_id: value}`` mapping: the directory gives the field ids in
    order, and the body holds the `count` values that follow.
    """
    count, i = _uvarint(data, start)
    if i >= end:
        raise DecodeError("truncated object header")
    width_byte = data[i]
    i += 1
    id_w = _WIDTH[width_byte & 0x03]
    off_w = _WIDTH[(width_byte >> 4) & 0x03]
    dir_start = i
    dir_bytes = count * (id_w + off_w)
    body = dir_start + dir_bytes
    if body > end:
        raise DecodeError("truncated object directory")
    field_ids: list[int] = []
    for k in range(count):
        e = dir_start + k * (id_w + off_w)
        field_ids.append(_load_width(data, e, id_w, little))
    out: dict[int, Any] = {}
    j = body
    for k in range(count):
        value, j = _decode(data, j, little)
        out[field_ids[k]] = value
    if j != end:
        raise DecodeError("object length mismatch")
    return out


def decode(data: bytes, *, little_endian: bool = True) -> Any:
    """Decode one canonical value (a scan_rows row) into a Python object.

    ``data`` must hold exactly one top-level value; trailing bytes raise
    :class:`DecodeError`. Serve stores are little-endian, so ``little_endian``
    defaults to True. Scalars map to ``None`` / ``bool`` / ``int`` / ``float`` /
    ``str`` / ``bytes``; an array to a ``list``; an object to a
    ``{field_id: value}`` dict; a timestamp/ref to :class:`Timestamp`/:class:`Ref`;
    an uninterpreted variable type to :class:`Raw`.
    """
    if not isinstance(data, (bytes, bytearray)):
        raise TypeError(f"data must be bytes, not {type(data).__name__}")
    value, i = _decode(bytes(data), 0, little_endian)
    if i != len(data):
        raise DecodeError("trailing bytes after the value")
    return value
