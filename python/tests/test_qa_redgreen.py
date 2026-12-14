"""QA: red->green proof the round-trip assertions are load-bearing.

Per the testing mandate ("verify the gate actually fails"): a guard never seen to
go red is unproven. The adapter ships a test-only chaos lever (``CDBS_PY_CHAOS``)
that corrupts the first returned byte inside ``Store.get``. With it set, a
byte-exact equality assertion *must* fail -- proving the normal green assertions
exercise the real Python -> cffi -> C -> core -> back path, not a stub that echoes
input. The pinned C ABI is never touched by the lever.

The autouse ``_no_chaos`` fixture (conftest) guarantees the lever is off outside
these tests, so this file cannot leak corruption into the rest of the suite.
"""

from __future__ import annotations

import pytest

from combolite_serve import Store


def test_chaos_corrupts_roundtrip(store: Store, monkeypatch: pytest.MonkeyPatch) -> None:
    """Under chaos, get() returns a value that is NOT byte-exact (the red state)."""
    store.put(b"k", b"value")
    assert store.get(b"k") == b"value"  # green: real path, byte-exact

    monkeypatch.setenv("CDBS_PY_CHAOS", "1")
    corrupted = store.get(b"k")
    assert corrupted is not None
    assert corrupted != b"value"  # a byte-exact assert WOULD fail here (red)
    assert corrupted[1:] == b"value"[1:]  # only the first byte flipped


def test_chaos_off_by_default_is_green(store: Store) -> None:
    """With the lever off (autouse fixture), the round-trip is byte-exact again."""
    store.put(b"k", b"value")
    assert store.get(b"k") == b"value"


def test_known_bad_assertion_would_fail(store: Store, monkeypatch: pytest.MonkeyPatch) -> None:
    """Explicit gate-fails-on-known-bad: assert the corrupted value != original.

    If the chaos lever were a no-op (e.g. a future refactor dropped it), this
    test would fail -- so the red->green mechanism itself is gated, not trusted.
    """
    store.put(b"probe", b"ABCDEF")
    monkeypatch.setenv("CDBS_PY_CHAOS", "1")
    got = store.get(b"probe")
    assert got is not None
    # The first byte 'A' (0x41) must have been flipped to 0xBE.
    assert got[0] == (0x41 ^ 0xFF)
    assert got != b"ABCDEF"
