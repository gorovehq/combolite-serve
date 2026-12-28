"""QA: abuse / negative / fail-closed paths across the FFI trust boundary.

The adapter is a trust boundary (untrusted Python -> C ABI). These tests assert
that every misuse yields a clean, typed Python outcome -- never a segfault, a
bare status int, a payload leak, or state corruption. Disjoint from the dev
suite; hermetic.
"""

from __future__ import annotations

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
from combolite_serve._cdbs import ffi, lib
from combolite_serve.store import _status_to_exc, _validate_bytes


@pytest.mark.parametrize("bad", ["str", 123, bytearray(b"ba"), memoryview(b"m"), None, 1.5])
def test_non_bytes_key_rejected_before_ffi(store: Store, bad: object) -> None:
    """Any non-bytes key is rejected Python-side as TypeError (never crosses)."""
    with pytest.raises(TypeError):
        store.put(bad, b"v")  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        store.get(bad)  # type: ignore[arg-type]


@pytest.mark.parametrize("bad", ["str", 123, bytearray(b"ba"), memoryview(b"m"), None])
def test_non_bytes_value_rejected_before_ffi(store: Store, bad: object) -> None:
    """Any non-bytes value is rejected Python-side as TypeError."""
    with pytest.raises(TypeError):
        store.put(b"k", bad)  # type: ignore[arg-type]


def test_empty_key_rejected_invalidarg(store: Store) -> None:
    """A zero-length key is InvalidArg on both put and get (ABI: klen == 0)."""
    with pytest.raises(InvalidArg):
        store.put(b"", b"v")
    with pytest.raises(InvalidArg):
        store.get(b"")


def test_use_after_close_never_segfaults(tmp_path: Path) -> None:
    """A barrage of ops after close all raise StoreClosed; the process survives.

    If the wrapper dereferenced the freed opaque handle this would crash the
    interpreter instead of raising -- the test reaching its final assert is the
    no-segfault proof.
    """
    s = Store.open(str(tmp_path / "db"), "ns")
    s.put(b"k", b"v")
    s.close()
    for _ in range(50):
        with pytest.raises(StoreClosed):
            s.put(b"k", b"v")
        with pytest.raises(StoreClosed):
            s.get(b"k")
    assert True  # survived every use-after-close without a native crash


def test_double_and_triple_close_idempotent(tmp_path: Path) -> None:
    """Closing more than once is a safe no-op (handle released exactly once)."""
    s = Store.open(str(tmp_path / "db"), "ns")
    s.close()
    s.close()
    s.close()


def test_context_manager_closes_and_guards(tmp_path: Path) -> None:
    """Context exit closes the store; later use is a typed StoreClosed."""
    with Store.open(str(tmp_path / "db"), "ns") as s:
        s.put(b"k", b"v")
        assert s.get(b"k") == b"v"
    with pytest.raises(StoreClosed):
        s.get(b"k")


def test_context_manager_closes_on_exception(tmp_path: Path) -> None:
    """An exception inside the with-block still closes the store (no leak)."""
    s_ref: Store | None = None
    with pytest.raises(ValueError):
        with Store.open(str(tmp_path / "db"), "ns") as s:
            s_ref = s
            raise ValueError("boom")
    assert s_ref is not None
    with pytest.raises(StoreClosed):
        s_ref.get(b"k")


def test_open_missing_parent_dir_is_typed(tmp_path: Path) -> None:
    """Opening under a non-existent parent dir fails typed (Internal), not a crash."""
    with pytest.raises(Internal):
        Store.open(str(tmp_path / "does-not-exist" / "db"), "ns")


def test_open_empty_namespace_invalidarg(tmp_path: Path) -> None:
    """An empty namespace is rejected by the ABI as InvalidArg."""
    with pytest.raises(InvalidArg):
        Store.open(str(tmp_path / "db"), "")


@pytest.mark.parametrize("bad", [123, None, b"bytes-not-str"])
def test_open_non_str_args_rejected(tmp_path: Path, bad: object) -> None:
    """Non-str path or namespace are rejected Python-side as TypeError."""
    with pytest.raises(TypeError):
        Store.open(bad, "ns")  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        Store.open(str(tmp_path / "db"), bad)  # type: ignore[arg-type]


def test_every_error_status_maps_to_a_precise_type() -> None:
    """Strict typed boundary: each known status -> its class; unknown -> base."""
    assert isinstance(_status_to_exc(lib.CDBS_E_INVALID_ARG), InvalidArg)
    assert isinstance(_status_to_exc(lib.CDBS_E_NOMEM), NoMem)
    assert isinstance(_status_to_exc(lib.CDBS_E_SHUTDOWN), Shutdown)
    assert isinstance(_status_to_exc(lib.CDBS_E_AGAIN), Again)
    assert isinstance(_status_to_exc(lib.CDBS_E_TOO_LARGE), TooLarge)
    assert isinstance(_status_to_exc(lib.CDBS_E_OLD_LAYOUT), OldLayout)
    assert isinstance(_status_to_exc(lib.CDBS_E_INTERNAL), Internal)
    # Subclasses, so a broad `except CdbsError` still catches each.
    for code in (
        lib.CDBS_E_INVALID_ARG,
        lib.CDBS_E_NOMEM,
        lib.CDBS_E_SHUTDOWN,
        lib.CDBS_E_AGAIN,
        lib.CDBS_E_TOO_LARGE,
        lib.CDBS_E_OLD_LAYOUT,
        lib.CDBS_E_INTERNAL,
    ):
        assert isinstance(_status_to_exc(code), CdbsError)
    # An unmapped / future code never escapes as a bare int -> base class.
    unknown = _status_to_exc(-424242)
    assert type(unknown) is CdbsError
    assert "status=-424242" in str(unknown)


def test_validate_bytes_rejects_bytes_lookalikes() -> None:
    """Only `bytes` passes; bytearray/memoryview/str are refused (strict type)."""
    assert _validate_bytes("x", b"ok") == b"ok"
    for bad in (bytearray(b"x"), memoryview(b"x"), "x"):
        with pytest.raises(TypeError):
            _validate_bytes("x", bad)


def test_exception_messages_carry_no_payload(store: Store) -> None:
    """A rejected oversize put must not echo key/value bytes into its message."""
    secret_key = b"SECRET-KEY-" + b"k" * (int(lib.CDBS_MAX_KEY_LEN) + 1)
    secret_val = b"SECRET-VALUE-PAYLOAD"
    with pytest.raises(TooLarge) as ei:
        store.put(secret_key, secret_val)
    msg = str(ei.value)
    assert "SECRET-VALUE-PAYLOAD" not in msg
    assert "SECRET-KEY" not in msg


def test_opaque_handle_is_a_pointer_never_dereferenced(store: Store) -> None:
    """The stored handle is an opaque cffi pointer -- an opaque-boundary invariant.

    We only inspect its *type* (a `cdbs_store *`); the adapter never reads through
    it in Python. This documents and guards the opaque-handle contract.
    """
    handle = store._s
    assert ffi.typeof(handle).kind == "pointer"
    assert "cdbs_store" in ffi.typeof(handle).cname


def test_oversize_value_leaves_store_unchanged(store: Store) -> None:
    """A rejected oversize put does not clobber an existing key (no partial write)."""
    store.put(b"k", b"keep")
    with pytest.raises(TooLarge):
        store.put(b"k", b"x" * (int(lib.CDBS_MAX_VAL_LEN) + 1))
    assert store.get(b"k") == b"keep"
