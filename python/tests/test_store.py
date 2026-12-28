"""Behavioral tests for the combolite_serve :class:`Store` adapter.

Hermetic (tmp_path, no network). Proves the full path
Python -> cffi -> cdbs_kv_put -> core cdb_doc -> cdbs_kv_get -> Python, plus the
fail-closed typed boundary and the red->green chaos lever.
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from combolite_serve import (
    Again,
    CdbsError,
    Internal,
    InvalidArg,
    NoMem,
    OldLayout,
    Shutdown,
    Store,
    StoreClosed,
    TooLarge,
)
from combolite_serve._cdbs import lib
from combolite_serve.store import _status_to_exc, _validate_bytes


def test_put_get_roundtrip_byte_exact(store: Store) -> None:
    """A value written via Store reads back byte-exact (AC2, THE proof)."""
    store.put(b"k", b"v")
    assert store.get(b"k") == b"v"


def test_put_upsert_replaces(store: Store) -> None:
    """A second put on the same key replaces the prior value (upsert)."""
    store.put(b"k", b"first")
    store.put(b"k", b"second")
    assert store.get(b"k") == b"second"


def test_empty_value_roundtrips(store: Store) -> None:
    """A zero-length value round-trips as b'' -- distinct from missing/None."""
    store.put(b"empty", b"")
    assert store.get(b"empty") == b""


def test_get_missing_returns_none(store: Store) -> None:
    """A get on a never-put key returns None, not an exception."""
    assert store.get(b"missing") is None


def test_get_buffer_growth_returns_full_value(store: Store) -> None:
    """A value larger than the initial get buffer returns in full (grow-retry)."""
    big = b"A" * 4096  # > the wrapper's 256 B initial cap, < the 64 KiB bound
    store.put(b"big", big)
    got = store.get(b"big")
    assert got == big
    assert got is not None
    assert len(got) == 4096


def test_binary_value_roundtrips(store: Store) -> None:
    """Arbitrary non-UTF-8 bytes round-trip byte-exact."""
    blob = bytes(range(256)) * 3
    store.put(b"blob", blob)
    assert store.get(b"blob") == blob


def test_non_bytes_key_raises_typeerror(store: Store) -> None:
    """A non-bytes key is rejected before crossing the FFI (TypeError)."""
    with pytest.raises(TypeError):
        store.put("str-key", b"v")  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        store.get(123)  # type: ignore[arg-type]


def test_non_bytes_value_raises_typeerror(store: Store) -> None:
    """A non-bytes value is rejected before crossing the FFI (TypeError)."""
    with pytest.raises(TypeError):
        store.put(b"k", "str-value")  # type: ignore[arg-type]


def test_empty_key_raises_invalidarg(store: Store) -> None:
    """A zero-length key is rejected as InvalidArg on put and get."""
    with pytest.raises(InvalidArg):
        store.put(b"", b"v")
    with pytest.raises(InvalidArg):
        store.get(b"")


def test_oversize_value_raises_too_large(store: Store) -> None:
    """A value past CDBS_MAX_VAL_LEN raises the typed TooLarge (AC: oversize)."""
    with pytest.raises(TooLarge):
        store.put(b"k", b"x" * (int(lib.CDBS_MAX_VAL_LEN) + 1))


def test_oversize_key_raises_too_large(store: Store) -> None:
    """A key past CDBS_MAX_KEY_LEN raises TooLarge on put and get."""
    big_key = b"k" * (int(lib.CDBS_MAX_KEY_LEN) + 1)
    with pytest.raises(TooLarge):
        store.put(big_key, b"v")
    with pytest.raises(TooLarge):
        store.get(big_key)


def test_use_after_close_raises_typed(store: Store) -> None:
    """Put/get after close raise StoreClosed -- a clean error, never a segfault."""
    store.close()
    with pytest.raises(StoreClosed):
        store.put(b"k", b"v")
    with pytest.raises(StoreClosed):
        store.get(b"k")


def test_close_is_idempotent(tmp_path: Path) -> None:
    """A second close is a safe no-op (the handle is released exactly once)."""
    s = Store.open(str(tmp_path / "db"), "ns")
    s.close()
    s.close()  # no raise, no double-free


def test_context_manager_closes(tmp_path: Path) -> None:
    """The store usable as a context manager closes on exit."""
    with Store.open(str(tmp_path / "db"), "ns") as s:
        s.put(b"k", b"v")
        assert s.get(b"k") == b"v"
    with pytest.raises(StoreClosed):
        s.get(b"k")


def test_open_empty_namespace_raises_invalidarg(tmp_path: Path) -> None:
    """An empty namespace is rejected by the ABI as InvalidArg."""
    with pytest.raises(InvalidArg):
        Store.open(str(tmp_path / "db"), "")


def test_open_oversize_namespace_raises_too_large(tmp_path: Path) -> None:
    """An oversize namespace label is rejected as TooLarge (ABI open raise path)."""
    with pytest.raises(TooLarge):
        Store.open(str(tmp_path / "db"), "n" * (int(lib.CDBS_MAX_NAMESPACE_LEN) + 1))


def test_open_non_str_args_raise_typeerror(tmp_path: Path) -> None:
    """Non-str path/namespace are rejected before crossing (TypeError)."""
    with pytest.raises(TypeError):
        Store.open(123, "ns")  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        Store.open(str(tmp_path / "db"), 123)  # type: ignore[arg-type]


def test_status_codes_map_to_typed_outcomes() -> None:
    """Every ABI error status maps to a precise type; unknown -> CdbsError (AC9)."""
    assert isinstance(_status_to_exc(lib.CDBS_E_INVALID_ARG), InvalidArg)
    assert isinstance(_status_to_exc(lib.CDBS_E_NOMEM), NoMem)
    assert isinstance(_status_to_exc(lib.CDBS_E_SHUTDOWN), Shutdown)
    assert isinstance(_status_to_exc(lib.CDBS_E_AGAIN), Again)
    assert isinstance(_status_to_exc(lib.CDBS_E_TOO_LARGE), TooLarge)
    assert isinstance(_status_to_exc(lib.CDBS_E_OLD_LAYOUT), OldLayout)
    assert isinstance(_status_to_exc(lib.CDBS_E_INTERNAL), Internal)
    # An unrecognized / future status falls back to the base, never a bare int.
    unknown = _status_to_exc(-999)
    assert isinstance(unknown, CdbsError)
    assert type(unknown) is CdbsError
    # No payload bytes leak into the message; only the status code.
    assert "status=-999" in str(unknown)


def test_validate_bytes_passthrough() -> None:
    """_validate_bytes returns bytes unchanged and rejects other types."""
    assert _validate_bytes("x", b"abc") == b"abc"
    with pytest.raises(TypeError):
        _validate_bytes("x", memoryview(b"abc"))


def test_exceptions_carry_no_payload(store: Store) -> None:
    """A raised error's message never contains the secret value bytes."""
    secret = b"super-secret-value"
    with pytest.raises(TooLarge) as ei:
        store.put(b"k" * (int(lib.CDBS_MAX_KEY_LEN) + 1), secret)
    assert secret.decode() not in str(ei.value)


def test_suite_hermetic_tmp_path(tmp_path: Path) -> None:
    """Two stores under distinct temp roots do not share state (hermetic)."""
    a = Store.open(str(tmp_path / "a"), "ns")
    b = Store.open(str(tmp_path / "b"), "ns")
    try:
        a.put(b"k", b"in-a")
        assert b.get(b"k") is None  # isolated store, no leakage
        assert a.get(b"k") == b"in-a"
    finally:
        a.close()
        b.close()


def test_roundtrip_red_green_chaos(store: Store) -> None:
    """The byte-exact assertion is load-bearing: chaos corrupts it (red->green).

    Without the chaos lever the round-trip is byte-exact; with ``CDBS_PY_CHAOS``
    set, ``get`` corrupts the first byte -- so the normal equality assertion
    WOULD fail. That proves the test exercises the real
    Python->cffi->C->core->back path, not a stub that always returns the input.
    """
    store.put(b"k", b"value")
    assert store.get(b"k") == b"value"  # green: real path, byte-exact

    os.environ["CDBS_PY_CHAOS"] = "1"
    try:
        corrupted = store.get(b"k")
    finally:
        os.environ.pop("CDBS_PY_CHAOS", None)
    assert corrupted is not None
    assert corrupted != b"value"  # red lever fires -> equality would have failed
    assert corrupted[1:] == b"value"[1:]  # only the first byte was flipped


def test_keys_empty_store(store: Store) -> None:
    """A fresh store enumerates to no keys."""
    assert store.keys() == []


def test_keys_enumerates_all_distinct_keys(store: Store) -> None:
    """keys() returns exactly the stored keys (order is internal, so compare the set)."""
    store.put(b"alpha", b"1")
    store.put(b"beta", b"2")
    store.put(b"g", b"3")
    assert sorted(store.keys()) == [b"alpha", b"beta", b"g"]


def test_keys_upsert_does_not_duplicate(store: Store) -> None:
    """A re-put of an existing key is an upsert, not a new enumeration slot."""
    store.put(b"k", b"1")
    store.put(b"k", b"2")  # upsert
    assert store.keys() == [b"k"]


def test_keys_round_trips_a_max_length_key(store: Store) -> None:
    """A key at the ABI bound enumerates byte-exact (exercises the full key buffer)."""
    big = b"x" * int(lib.CDBS_MAX_KEY_LEN)
    store.put(big, b"v")
    assert store.keys() == [big]


def test_two_open_stores_keep_one_copy_of_a_new_key(tmp_path: Path) -> None:
    """serve#25: two stores add the same new key; the later put wins, nothing is doubled."""
    path = str(tmp_path / "shared")
    with Store.open(path, "ns") as a, Store.open(path, "ns") as b:
        a.put(b"k", b"A")
        b.put(b"k", b"B")
    with Store.open(path, "ns") as s:
        assert s.keys() == [b"k"]
        assert s.get(b"k") == b"B"


def test_refresh_shows_another_stores_writes(tmp_path: Path) -> None:
    """After refresh(), a store that only reads sees the other store's put and delete."""
    path = str(tmp_path / "shared")
    with Store.open(path, "ns") as reader, Store.open(path, "ns") as writer:
        writer.put(b"k", b"1")
        reader.refresh()
        assert reader.get(b"k") == b"1"
        assert reader.keys() == [b"k"]
        writer.delete(b"k")
        reader.refresh()
        assert reader.get(b"k") is None


def test_refresh_on_closed_store_raises(store: Store) -> None:
    """refresh() on a closed handle fails closed (StoreClosed)."""
    store.close()
    with pytest.raises(StoreClosed):
        store.refresh()


@pytest.mark.parametrize("key", [b"\xff\xfe\x80", b"\x00", b"\x00" * 512, b"\xc3\x28"])
def test_key_may_hold_any_bytes(store: Store, key: bytes) -> None:
    """serve#24: a key that isn't UTF-8 is stored, read, listed and deleted exactly."""
    store.put(key, b"v")
    assert store.get(key) == b"v"
    assert store.keys() == [key]
    assert store.delete(key) is True


def test_keys_on_closed_store_raises(store: Store) -> None:
    """keys() on a closed handle fails closed (StoreClosed), like every other op."""
    store.close()
    with pytest.raises(StoreClosed):
        store.keys()


def test_delete_existing_returns_true_and_removes(store: Store) -> None:
    """delete() of a present key returns True, and the key is then gone from get + keys."""
    store.put(b"k", b"v")
    assert store.delete(b"k") is True
    assert store.get(b"k") is None
    assert store.keys() == []


def test_delete_absent_is_idempotent_false(store: Store) -> None:
    """delete() of an absent key returns False (NOT_FOUND mapped to a safe no-op)."""
    assert store.delete(b"never") is False
    store.put(b"k", b"v")
    assert store.delete(b"k") is True
    assert store.delete(b"k") is False  # second delete: already absent


def test_delete_keeps_other_keys(store: Store) -> None:
    """Deleting one key leaves the others readable (only its own row goes)."""
    store.put(b"a", b"1")
    store.put(b"b", b"2")
    store.put(b"c", b"3")
    assert store.delete(b"b") is True
    assert sorted(store.keys()) == [b"a", b"c"]
    assert store.get(b"a") == b"1"
    assert store.get(b"c") == b"3"


def test_delete_on_closed_store_raises(store: Store) -> None:
    """delete() on a closed handle fails closed (StoreClosed)."""
    store.close()
    with pytest.raises(StoreClosed):
        store.delete(b"k")


def test_cas_matching_swaps(store: Store) -> None:
    """cas() with the current value as expected swaps and returns True."""
    store.put(b"k", b"v1")
    assert store.cas(b"k", b"v1", b"v2") is True
    assert store.get(b"k") == b"v2"


def test_cas_stale_expected_fails_and_preserves(store: Store) -> None:
    """cas() with a stale expected returns False and leaves the value unchanged (lost race)."""
    store.put(b"k", b"v1")
    assert store.cas(b"k", b"v1", b"v2") is True
    assert store.cas(b"k", b"v1", b"v3") is False  # current is now v2, not v1
    assert store.get(b"k") == b"v2"


def test_cas_absent_key_returns_false(store: Store) -> None:
    """cas() on an absent key returns False (precondition not met)."""
    assert store.cas(b"missing", b"v1", b"v2") is False


def test_cas_matches_empty_value(store: Store) -> None:
    """A zero-length expected matches a stored empty value and swaps."""
    store.put(b"k", b"")
    assert store.cas(b"k", b"", b"filled") is True
    assert store.get(b"k") == b"filled"


def test_cas_no_lost_update(store: Store) -> None:
    """Two readers race; only the first cas wins, the second must re-read (no lost update)."""
    store.put(b"counter", b"0")
    seen = store.get(b"counter")
    assert seen == b"0"
    assert store.cas(b"counter", seen, b"1") is True  # writer A wins
    assert store.cas(b"counter", seen, b"99") is False  # writer B used the stale read
    assert store.get(b"counter") == b"1"


def test_cas_on_closed_store_raises(store: Store) -> None:
    """cas() on a closed handle fails closed (StoreClosed)."""
    store.close()
    with pytest.raises(StoreClosed):
        store.cas(b"k", b"a", b"b")


def test_cas_rejects_bad_arguments(store: Store) -> None:
    """cas() validates key/expected/new_value at the boundary, before the FFI."""
    maxk = int(lib.CDBS_MAX_KEY_LEN)
    maxv = int(lib.CDBS_MAX_VAL_LEN)
    with pytest.raises(InvalidArg):
        store.cas(b"", b"a", b"b")  # empty key
    with pytest.raises(TooLarge):
        store.cas(b"x" * (maxk + 1), b"a", b"b")  # oversize key
    with pytest.raises(TooLarge):
        store.cas(b"k", b"e" * (maxv + 1), b"b")  # oversize expected
    with pytest.raises(TooLarge):
        store.cas(b"k", b"a", b"n" * (maxv + 1))  # oversize new_value


def test_delete_rejects_bad_arguments(store: Store) -> None:
    """delete() validates the key at the boundary, before the FFI."""
    with pytest.raises(InvalidArg):
        store.delete(b"")  # empty key
    with pytest.raises(TooLarge):
        store.delete(b"x" * (int(lib.CDBS_MAX_KEY_LEN) + 1))  # oversize key
