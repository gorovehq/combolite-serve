"""QA: exact ABI-bound and buffer-growth edge behavior.

Verifies the *at-bound* lengths succeed while *over-bound* reject typed, and that
the caller-owned grow-on-``CDBS_E_BUFFER_TOO_SMALL`` retry returns the full value
regardless of the wrapper's initial buffer cap (so a lucky default can't mask a
broken retry). Hermetic. Disjoint from the dev suite.
"""

from __future__ import annotations

from pathlib import Path

import pytest

import combolite_serve.store as store_mod
from combolite_serve import Store, TooLarge
from combolite_serve._cdbs import lib

_MAX_KEY = int(lib.CDBS_MAX_KEY_LEN)
_MAX_VAL = int(lib.CDBS_MAX_VAL_LEN)


def test_key_at_exact_bound_succeeds(store: Store) -> None:
    """A key of exactly CDBS_MAX_KEY_LEN is accepted (bound is inclusive)."""
    key = b"k" * _MAX_KEY
    store.put(key, b"v")
    assert store.get(key) == b"v"


def test_value_at_exact_bound_succeeds(store: Store) -> None:
    """A value of exactly CDBS_MAX_VAL_LEN round-trips byte-exact."""
    val = b"v" * _MAX_VAL
    store.put(b"max", val)
    got = store.get(b"max")
    assert got == val
    assert got is not None
    assert len(got) == _MAX_VAL


def test_key_one_over_bound_rejected(store: Store) -> None:
    """A key one byte past the bound raises TooLarge on both put and get."""
    key = b"k" * (_MAX_KEY + 1)
    with pytest.raises(TooLarge):
        store.put(key, b"v")
    with pytest.raises(TooLarge):
        store.get(key)


def test_value_one_over_bound_rejected(store: Store) -> None:
    """A value one byte past the bound raises TooLarge and stores nothing."""
    with pytest.raises(TooLarge):
        store.put(b"k", b"v" * (_MAX_VAL + 1))
    assert store.get(b"k") is None  # fail-closed: nothing was committed


def test_empty_value_is_distinct_from_missing(store: Store) -> None:
    """An empty value reads back as b'' -- never conflated with None (not-found)."""
    store.put(b"present", b"")
    assert store.get(b"present") == b""
    assert store.get(b"absent") is None


def test_grow_retry_works_with_tiny_initial_cap(
    store: Store, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Forcing the initial get cap to 1 still returns full values (retry proof).

    Drives ``cdbs_kv_get`` into ``CDBS_E_BUFFER_TOO_SMALL`` for anything longer
    than one byte, so a multi-byte read can only succeed via the grow-and-retry
    branch -- exercising the real BUFFER_TOO_SMALL -> *out_len -> re-call path,
    not a conveniently large default buffer.
    """
    monkeypatch.setattr(store_mod, "_INITIAL_GET_CAP", 1)
    payload = bytes(range(200))
    store.put(b"grow", payload)
    assert store.get(b"grow") == payload
    # A single-byte value (cap == stored, no retry) still works under cap 1.
    store.put(b"one", b"Q")
    assert store.get(b"one") == b"Q"


def test_oversize_namespace_rejected_typed(tmp_path: Path) -> None:
    """A namespace label past CDBS_MAX_NAMESPACE_LEN is rejected as TooLarge."""
    over = "n" * (int(lib.CDBS_MAX_NAMESPACE_LEN) + 1)
    with pytest.raises(TooLarge):
        Store.open(str(tmp_path / "db"), over)
