# 11. ABI 0.3 — key delete for the DocStorePort delete path

Date: 2026-12-23

## Status

Accepted (implemented — second slice of gorovehq/combolite-serve#10, after ADR-0010 scan).

## Context

ADR-0010 added scan (ABI 0.2), unblocking `DocStorePort.query`. The jev-storage
`DocStorePort` conformance suite also asserts an **idempotent delete**; the put/get/scan
surface had no way to remove a key, so a conformant adapter was still blocked on delete.

## Decision

Add **delete** as an additive ABI minor bump (0.2 → 0.3): `cdbs_kv_del(cdbs_store *s,
const uint8_t *key, size_t klen)`. Unlike scan, delete uses the **core** API —
`cdb_doc_delete` — because the value lives in combolite-core (the in-handle index only maps
key → core entry). The core delete + commit run inside a transaction (mirroring the put
path's `commit_doc`); **only on a successful commit** is the in-handle key slot removed (its
key copy freed, the index tail shifted down to preserve append order). This is fail-closed:
a core or commit failure leaves the key both enumerable and readable.

`NOT_FOUND` is reported faithfully at the ABI (delete of an absent key). The **idempotent**
delete the DocStorePort wants is composed one layer up — Python `Store.delete()` maps
`CDBS_E_NOT_FOUND` to `False`, so a repeated delete is a safe no-op returning `False` rather
than raising.

## Consequences

- jev-storage's `DocStorePort.delete` can now remove a document idempotently — the delete
  half of combolite-serve#10.
- Remaining #10 slice: **atomic CAS** (`cdbs_kv_cas`, for no-lost-update under concurrency).
  Until it lands the jev-storage adapter keeps `query` wired on scan and `delete` on this
  primitive, but stays out of the concurrency-sensitive conformance param (jev-storage#10).
- ABI stays backward compatible (additive); `CDBS_ABI_VERSION` consumers see 0.3.
- The red→green chaos lever (`CDBS_ABI_CHAOS`) turns delete into a no-op, proving the
  "gone after delete" assertions are load-bearing (verified: chaos build fails those checks).
