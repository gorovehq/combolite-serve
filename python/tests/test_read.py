"""Integration tests for the 0.5 read-only inspection surface (#19).

Hermetic (``tmp_path``, no network). Exercises ``Store.collections`` and
``Store.scan_rows`` against real stores, and the decoder end-to-end: a KV pair
is stored as the document body ``{1: binary(value), 2: binary(key)}``, so scanning + decoding a
document store recovers the stored values. Relational / columnar / enclave paths
are proven by the C ``test_read.c`` (the Python adapter cannot create a table).
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from combolite_serve import DecodeError, Model, NotFound, Store, StoreClosed, decode


def _open(tmp_path: Path, namespace: str) -> Store:
    """Open a store rooted at one shared file under ``tmp_path``."""
    return Store.open(str(tmp_path / "db"), namespace)


def test_collections_enumerates_document_pools(tmp_path: Path) -> None:
    """Two namespaces on one file enumerate as two DOCUMENT collections."""
    a = _open(tmp_path, "alpha")
    a.put(b"k", b"v")
    a.close()
    b = _open(tmp_path, "beta")
    b.put(b"k", b"v")
    b.close()

    s = _open(tmp_path, "alpha")
    try:
        cols = s.collections()
        assert {c.name for c in cols} == {"alpha", "beta"}
        assert all(c.model == Model.DOCUMENT for c in cols)
        assert all(c.full_text is False for c in cols)
        ids = [c.store_id for c in cols]
        assert ids == sorted(ids)  # ascending store-id order
        assert len(set(ids)) == 2  # distinct
    finally:
        s.close()


def test_collections_empty_file_has_the_open_namespace(tmp_path: Path) -> None:
    """Opening a fresh store creates its own document pool: one collection."""
    with _open(tmp_path, "solo") as s:
        cols = s.collections()
        assert [c.name for c in cols] == ["solo"]
        assert cols[0].model is Model.DOCUMENT


def test_scan_rows_roundtrips_stored_values(tmp_path: Path) -> None:
    """Scanning a document store yields its rows; decoding recovers the content.

    A KV body is ``{1: binary(value), 2: binary(key)}`` (the key rides the body
    as field 2, issue #24), so each decoded row is that two-field dict --
    byte-exact, in entry order.
    """
    with _open(tmp_path, "alpha") as s:
        s.put(b"k1", b"\x10\x11\x12")
        s.put(b"k2", b"value-two")
        store_id = next(c.store_id for c in s.collections() if c.name == "alpha")

        rows = list(s.scan_rows(store_id))
        assert len(rows) == 2

        entries = [e for e, _ in rows]
        assert entries == sorted(entries)  # entry-id order

        decoded = [decode(raw) for _, raw in rows]
        assert all(set(d.keys()) == {1, 2} for d in decoded)  # 1=value, 2=key
        assert {d[1] for d in decoded} == {b"\x10\x11\x12", b"value-two"}
        assert {d[2] for d in decoded} == {b"k1", b"k2"}


def test_scan_rows_unknown_store_raises_notfound(store: Store) -> None:
    """A scan of a store id that does not exist is NotFound (not empty)."""
    with pytest.raises(NotFound):
        list(store.scan_rows(0xDEADBEEF))


def test_scan_rows_store_id_type_guard(store: Store) -> None:
    with pytest.raises(TypeError):
        list(store.scan_rows("1"))  # type: ignore[arg-type]


def test_scan_rows_on_closed_store_raises(tmp_path: Path) -> None:
    """The generator checks the handle on first iteration (fail-closed)."""
    s = _open(tmp_path, "alpha")
    s.put(b"k", b"v")
    store_id = next(c.store_id for c in s.collections() if c.name == "alpha")
    s.close()
    with pytest.raises(StoreClosed):
        list(s.scan_rows(store_id))


def test_collections_on_closed_store_raises(tmp_path: Path) -> None:
    s = _open(tmp_path, "alpha")
    s.close()
    with pytest.raises(StoreClosed):
        s.collections()


def test_scan_rows_byte_exactness_is_load_bearing(tmp_path: Path) -> None:
    """Red->green: with the chaos lever on, the first row byte is flipped, so the
    decode no longer matches the stored value -- proving the scan is byte-exact."""
    with _open(tmp_path, "alpha") as s:
        s.put(b"k", b"\x01\x02\x03")
        store_id = next(c.store_id for c in s.collections() if c.name == "alpha")

        os.environ["CDBS_PY_CHAOS"] = "1"
        try:
            ((_, raw),) = list(s.scan_rows(store_id))
        finally:
            os.environ.pop("CDBS_PY_CHAOS", None)
        # The flipped first byte corrupts the leading tag: a strict decode either
        # rejects it (DecodeError) or yields the wrong shape -- never the clean
        # body {1: value, 2: key}. Either way the byte-exact round-trip is proven
        # load-bearing (compared against the real clean body, so a shape change
        # can't turn this into a false pass).
        clean = {1: b"\x01\x02\x03", 2: b"k"}
        try:
            result = decode(raw)
        except DecodeError:
            result = None
        assert result != clean, "chaos did not corrupt the row"
