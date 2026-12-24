# 10. ABI 0.2 — key enumeration (scan) for the DocStorePort query path

Date: 2026-12-23

## Status

Accepted (implemented — first slice of gorovehq/combolite-serve#10).

## Context

The B0 C ABI + its cffi binding (ADR-0009, combolite-serve#5) shipped a key/value
surface: `cdbs_kv_put` / `cdbs_kv_get` / open / close. The JEV **DataStorePort**
consumer that this binding exists for — the jev-storage combolite adapter
(jev-storage#9/#10) — must satisfy a `DocStorePort` whose conformance suite asserts a
bounded **query**, idempotent **delete**, and **no-lost-update** under concurrency. On a
put/get-only surface none of those are expressible: `query` cannot even enumerate a
collection (no way to list keys), so a conformant adapter is blocked. combolite-serve#10
tracks the three missing primitives (scan, delete, atomic CAS).

## Decision

Add **scan** as an additive ABI minor bump (0.1 → 0.2), implemented over the existing
in-handle key index (the `cdbs_key_slot[]` that already maps key-bytes → core entry), so
the **pinned combolite-core is untouched** (ADR-0006/0012) — scan reads an index serve
already owns; no core change is needed (unlike delete, which will use
`cdb_doc_delete`, and CAS, the later #10 slices).

Two calls, mirroring `cdbs_kv_get`'s buffer/status protocol:

- `cdbs_kv_count(const cdbs_store *s, size_t *out_count)` — the enumerable key count.
- `cdbs_kv_key_at(const cdbs_store *s, size_t i, uint8_t *buf, size_t cap, size_t *out_klen)`
  — the key at enumeration index `i` (`CDBS_E_NOT_FOUND` past the end; `CDBS_E_BUFFER_TOO_SMALL`
  reports the needed length and writes nothing; a 0-cap NULL-buf size probe is allowed).

A position accessor (not a stateful cursor or a callback) is the simplest surface over
cffi — the Python `Store.keys()` loops `count` + `key_at` over one reused buffer (keys are
bounded by `CDBS_MAX_KEY_LEN`, so no grow-and-retry). Enumeration order is the store's
internal (append) order and is **unspecified**; callers filter/sort. The count and each
`key_at` are a **snapshot** — consistent only while the handle is not mutated concurrently
(the DocStorePort query path serializes the handle), matching serve's existing
external-serialization contract for a single store handle.

## Consequences

- jev-storage's `DocStorePort.query` can now enumerate a collection (prefix-encoded in the
  key) and apply its filter/order/bound in Python — the query half of combolite-serve#10.
- Full `DocStorePort` conformance still waits on the remaining #10 slices: **delete**
  (`cdbs_kv_del` over `cdb_doc_delete` + slot removal) and **atomic CAS** (`cdbs_kv_cas`
  for no-lost-update). Until those land the jev-storage adapter keeps `query`/`delete`
  fail-closed and stays out of the conformance param (jev-storage#10).
- ABI is backward compatible (additive); `CDBS_ABI_VERSION` consumers see 0.2.
- Scan is O(n) over the in-handle index; acceptable at the ADR/run-metadata scale this
  serves. A prefix-scan primitive (push the filter into C) is a possible later optimization.
