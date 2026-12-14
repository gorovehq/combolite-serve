"""QA: property-style and binary round-trip proofs for the Store adapter.

Disjoint from the dev suite (``test_store.py``). These exercise the real
Python -> cffi -> cdbs_kv_put -> core -> cdbs_kv_get -> Python path across a wide,
deterministic spread of keys/values -- the space example-based tests under-cover.
Hermetic: seeded RNG, ``tmp_path``, no network, no shared mutable state.
"""

from __future__ import annotations

import random

import pytest

from combolite_serve import Store
from combolite_serve._cdbs import lib


def test_many_distinct_keys_are_independent(store: Store) -> None:
    """200 seeded random key/value pairs each read back byte-exact, no bleed."""
    rnd = random.Random(0xC0FFEE)
    max_val = int(lib.CDBS_MAX_VAL_LEN)
    expected: dict[bytes, bytes] = {}
    for _ in range(200):
        klen = rnd.randint(1, 64)
        vlen = rnd.randint(0, min(2048, max_val))
        key = bytes(rnd.randrange(256) for _ in range(klen))
        val = bytes(rnd.randrange(256) for _ in range(vlen))
        store.put(key, val)
        expected[key] = val  # last write wins (upsert) if a key repeats
    for key, val in expected.items():
        assert store.get(key) == val


def test_full_byte_alphabet_value_roundtrips(store: Store) -> None:
    """A value containing every byte 0x00..0xff survives byte-exact (no NUL cut)."""
    blob = bytes(range(256)) * 8  # 2048 B, forces the grow-and-retry path too
    store.put(b"alphabet", blob)
    got = store.get(b"alphabet")
    assert got == blob
    assert got is not None
    assert len(got) == 2048


def test_embedded_nul_in_key_and_value(store: Store) -> None:
    """Keys and values with embedded NULs are length-delimited, not C-string cut."""
    key = b"a\x00b\x00c"
    val = b"\x00\x01\x00\x02\x00"
    store.put(key, val)
    assert store.get(key) == val
    # A key that is a strict prefix up to the first NUL must NOT collide.
    assert store.get(b"a") is None


@pytest.mark.parametrize("size", [1, 2, 255, 256, 257, 1024, 65536])
def test_value_sizes_across_grow_boundary(store: Store, size: int) -> None:
    """Values straddling the wrapper's initial get cap all return in full."""
    val = bytes((i % 251) for i in range(size))
    store.put(b"sz", val)
    got = store.get(b"sz")
    assert got == val
    assert got is not None
    assert len(got) == size


def test_upsert_shrink_then_grow(store: Store) -> None:
    """Replacing a large value with a small one, then a large one, round-trips."""
    store.put(b"k", b"X" * 5000)
    store.put(b"k", b"Y" * 3)
    assert store.get(b"k") == b"Y" * 3
    store.put(b"k", b"Z" * 5000)
    assert store.get(b"k") == b"Z" * 5000
