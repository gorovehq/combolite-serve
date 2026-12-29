# ADR-0016: Python read adapter + canonical value decoder (ABI 0.5)

- Status: accepted
- Issue: gorovehq/combolite-serve#19 (slice 1b)
- Builds on: ADR-0012 (cffi API-mode adapter over the C ABI), ADR-0015 (the 0.5 C read surface)

## Context

ADR-0015 added the C read-only inspection surface (`cdbs_catalog_next` /
`cdbs_row_scan_next`, ABI 0.5). Slice 1b is the **Python side**: extend the thin
cffi adapter (`python/combolite_serve/`) so a Python consumer (the jev-observatory
inspector) can enumerate a database's stores and read their rows, and turn a row's
raw bytes into Python objects without crossing the FFI per field.

## Decisions

1. **Thin adapter, bound to the merged header (ADR-0012 unchanged).** Two new ABI
   calls, the `cdbs_collection` struct, the two new status codes
   (`CDBS_E_UNSUPPORTED = -8`, `CDBS_E_SECURITY = -9`) and two new bounds
   (`CDBS_MAX_ROW_LEN`, `CDBS_MAX_COLLECTION_NAME_LEN`) are transcribed into the
   cffi `cdef`; the extension is type-checked against the real header, so ABI
   drift fails the build.

2. **Typed, Pythonic surface.** `Store.collections()` returns a list of frozen
   `Collection` dataclasses (name, `Model` enum, store id, full-text flag).
   `Store.scan_rows(store_id)` is a generator yielding `(entry_id, row_bytes)` in
   entry order, with the same caller-owned grow-and-retry on
   `CDBS_E_BUFFER_TOO_SMALL` as `get`. Every new status maps to a precise typed
   outcome (the strict-boundary mandate): `CDBS_E_NOT_FOUND` in a scan context →
   `NotFound` (an unknown store, distinct from "no more rows", which ends the
   iteration), `CDBS_E_UNSUPPORTED` → `Unsupported`, `CDBS_E_SECURITY` →
   `Security`.

3. **A pure-Python canonical value decoder (`combolite_serve.value.decode`).** A
   row is the raw bytes of one `cdb_value`; `decode` implements the core wire
   format (spec 14.6): a 1-byte tag then payload, variable types (tag ≥ 0x40)
   length-prefixed. It decodes null/bool/int (zigzag varint)/f64/f32/timestamp/
   ref/string/binary/array/object (to a `{field_id: value}` dict, reading the
   object directory). Decimal/vector/blob-ref/collated are kept **losslessly** as
   `Raw(tag, payload)` rather than half-decoded. The decoder is strict/fail-closed
   — a truncated buffer, a non-canonical varint, an unknown fixed tag, or trailing
   bytes raise `DecodeError` — and it never executes or renders the bytes.

4. **Bytes are untrusted on display.** Row and name bytes are byte-exact; a
   consumer that *displays* a decoded string sanitizes dangerous Unicode (bidi /
   zero-width / homoglyph) itself. Documented on the API and tracked in the
   layered policy at gorovehq/combolite-core#187.

## Consequences

- The inspector can list a database's collections and read + decode a document or
  row-layout relational store's rows entirely from Python.
- Tests (ruff + mypy-strict clean, 90% coverage gate met): a decoder unit suite
  over hand-encoded fixtures for every tag (plus fail-closed cases — truncation,
  trailing bytes, non-canonical varint, unknown tag), and an integration suite
  that enumerates two document namespaces and round-trips stored values through
  `scan_rows` + `decode` (a KV body is `{1: binary(value), 2: binary(key)}` —
  the key rides the body as field 2, issue #24), including a
  `CDBS_PY_CHAOS` red→green lever proving the row read is byte-exact. The
  relational / columnar / enclave branches are proven by the C `test_read.c`
  (the Python adapter cannot create a table).

## Follow-ups

- The async bridge (slice B4) over this sync surface.
- Columnar / vector / time-series / graph decoding once those C read shapes exist
  (ADR-0015 follow-ups); the decoder already keeps their values as `Raw`.
