"""Unit tests for the canonical value decoder (``combolite_serve.value``).

Fixtures are hand-encoded against the core wire format (spec 14.6) and annotated
so they double as documentation. The object + binary path is also exercised
end-to-end by ``test_read.py`` (a real KV body is ``{1: binary(value)}``).
"""

from __future__ import annotations

import struct

import pytest

from combolite_serve import DecodeError, Raw, Ref, Timestamp, decode


def test_decode_scalars() -> None:
    """null / bool / int (zigzag varint) / f64 / f32."""
    assert decode(b"\x00") is None
    assert decode(b"\x01") is False
    assert decode(b"\x02") is True
    assert decode(b"\x03\x54") == 42  # zigzag(42) = 84 = 0x54
    assert decode(b"\x03\x01") == -1  # zigzag(-1) = 1
    assert decode(b"\x03\x00") == 0
    assert decode(b"\x04" + struct.pack("<d", 1.5)) == 1.5
    assert decode(b"\x05" + struct.pack("<f", 0.5)) == 0.5


def test_decode_string_and_binary() -> None:
    """string (0x40) and binary (0x41): tag + varint length + bytes."""
    assert decode(b"\x40\x02hi") == "hi"
    assert decode(b"\x40\x00") == ""
    assert decode(b"\x41\x03abc") == b"abc"
    assert decode(b"\x41\x00") == b""


def test_decode_array() -> None:
    """array (0x43): varint total, varint count, then the values."""
    assert decode(b"\x43\x05\x02\x03\x02\x03\x04") == [1, 2]  # [1, 2]
    assert decode(b"\x43\x01\x00") == []  # empty


def test_decode_ref_and_timestamp() -> None:
    """ref (0x07, two varints) and timestamp (0x06, precision + u64 ticks)."""
    assert decode(b"\x07\x05\x0a") == Ref(5, 10)
    assert decode(b"\x06\x02" + (123).to_bytes(8, "little")) == Timestamp(2, 123)


def test_decode_unknown_variable_is_kept_raw() -> None:
    """A variable type the decoder does not interpret (e.g. decimal 0x42)
    round-trips losslessly as Raw(tag, payload)."""
    assert decode(b"\x42\x02\xaa\xbb") == Raw(0x42, b"\xaa\xbb")


def test_decode_nested_object_in_array() -> None:
    """One object {1: 7} inside an array, proving the directory + body walk.

    object {1: int(7)}: count=1, width byte 0x00 (id/off both 1 byte),
    directory [id=01, off=00], body = int 7 -> zigzag(7)=14=0x0e -> `03 0e`.
    payload = `01 00 01 00 03 0e` (6 bytes); total varint = 0x06.
    """
    obj = b"\x44\x06\x01\x00\x01\x00\x03\x0e"
    assert decode(obj) == {1: 7}
    # wrapped in a 1-element array
    arr = b"\x43" + bytes([1 + len(obj)]) + b"\x01" + obj
    assert decode(arr) == [{1: 7}]


def test_decode_rejects_trailing_bytes() -> None:
    with pytest.raises(DecodeError):
        decode(b"\x02\x00")  # a bool, then a stray tag


def test_decode_rejects_truncation() -> None:
    with pytest.raises(DecodeError):
        decode(b"\x03")  # int tag, no varint
    with pytest.raises(DecodeError):
        decode(b"\x40\x05ab")  # string claims 5 bytes, only 2 present
    with pytest.raises(DecodeError):
        decode(b"")  # no tag


def test_decode_rejects_non_canonical_varint() -> None:
    with pytest.raises(DecodeError):
        decode(b"\x03\x80\x00")  # a trailing zero continuation group


def test_decode_rejects_unknown_fixed_tag() -> None:
    with pytest.raises(DecodeError):
        decode(b"\x3f")  # a fixed tag (< 0x40) the decoder does not know


def test_decode_type_guard() -> None:
    with pytest.raises(TypeError):
        decode("not bytes")  # type: ignore[arg-type]
