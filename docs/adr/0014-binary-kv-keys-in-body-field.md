# 0014 — Binary KV keys stored as a body field, not the document summary (issue #24)

- Status: Proposed (human review)
- Date: 2026-12-27
- Scope: `src/cdbs_abi.c` (the B0a KV ABI), `include/combolite_serve/cdbs_abi.h`, `README.md`
- Builds on: ADR-0010 (B0a C ABI KV port over core `cdb_doc`), the issue-#14 reopen-rehydrate design

## Context

The B0a KV ABI takes a key as `const uint8_t *` + length and documents it as 1–512 bytes with no
character-set restriction; the Python `Store` passes `bytes` keys. Since the issue-#14 reopen fix,
`commit_doc` stored each KV key as the document's **summary** so `store_rehydrate_index` could rebuild
the in-handle key index from disk on open. But the core requires a document summary to be **valid
UTF-8** (`cdb_value_write_string` rejects anything else, `src/cdb_value.c`), returning
`CDB_E_INVALID_ARG`. Two defects followed (issue #24):

1. **Binary keys don't work.** A key such as `0xFF 0xFE`, a NUL, or an embedded NUL made
   `cdb_doc_insert` reject the summary, so the put failed although the documented contract allows any
   bytes. Nothing was stored, so existing data was unaffected.
2. **The error was mislabelled.** `map_core_status` mapped every status it did not list — including
   `CDB_E_INVALID_ARG` — to `CDBS_E_NOMEM`, which reads as a memory/write failure, not a rejected key.
   The property test `python/tests/test_qa_roundtrip_property.py::test_many_distinct_keys_are_independent`
   failed on every run for this reason.

The contract (binary keys) is the one to keep; three options were weighed (issue #24): **A** store the
key as a binary field in the document body; **B** keep the summary but text-encode keys (hex/base64)
with a disambiguating marker; **C** narrow the contract to require UTF-8 keys and reject the rest.

## Decision

Adopt **option A**: the KV key rides the document **body** as binary field 2, next to the value in
field 1. Chosen over B (any bytes, but 33–100 % larger keys plus a never-ambiguous marker scheme) and C
(no format change, but narrows the documented contract and changes the property test). A keeps the
documented contract with no encoding scheme, and the value already lives in that document, so the key
sits beside it.

- **Body encoding (`encode_body`).** The body is `{1: binary(value), 2: binary(key)}`, field ids
  written in strictly increasing order as the canonical object encoding requires. `doc_max` grows by
  `CDBS_MAX_KEY_LEN` so the key always fits with the value.
- **No summary.** Both `cdb_doc_insert` (new key) and `cdb_doc_replace` (upsert/CAS) pass **no
  summary** (`NULL, 0`), so the UTF-8 gate is never crossed and a key of any bytes is stored verbatim.
  `cdbs_kv_put` and `cdbs_kv_cas` both encode the key into the rewritten body, so a replace keeps the
  key without relying on summary-preservation semantics.
- **Reopen with a backward-compatible fallback (`store_rehydrate_index`).** On open the rebuild reads
  the body and takes the key from binary field 2. A document written **before #24** has no field 2 and
  carries its key as the summary, so the rebuild **falls back to the summary** when field 2 is absent.
  A store written by the pre-#24 version therefore still opens with all its keys, and old and new
  documents coexist in one store. A field-2 payload past `CDBS_MAX_KEY_LEN` is a corrupt/foreign store
  and fails closed (never an over-long index entry).
- **Honest status.** `map_core_status` now maps `CDB_E_INVALID_ARG` to `CDBS_E_INVALID_ARG` (a rejected
  argument, not an internal failure), so a genuine core argument rejection is no longer reported as
  `NOMEM`.

This is a **pre-1.0 stored-format change**: a document written by this version carries its key in the
body, which a serve build older than #24 (which only looks in the summary) cannot read the key of. The
fallback makes the change one-directional-safe (new serve reads old stores; old serve does not read new
ones), which is acceptable pre-1.0 for a single-consumer layer.

## Consequences

- Keys of any bytes — including `0x00`, embedded NUL, and invalid UTF-8 — survive put, get, enumerate,
  close/reopen, CAS and delete, byte-exact. The header, README, and the former "binary-safe summary"
  comment now match the behaviour.
- The body is slightly larger (one binary field per document); `doc_max` and the derived buffers absorb
  it. No new dependency, no threading change, no public ABI signature change (the body layout is an
  internal detail behind the opaque handle).
- `map_core_status` now surfaces `CDBS_E_INVALID_ARG` on the composed paths generally, not only for
  keys — a strictly more honest mapping.

## Verification

- **Red→green regression (merge-blocking).** `tests/test_abi.c::test_binary_keys_roundtrip` puts the
  exact repro key `0xFF 0xFE`, a lone NUL, and an embedded-NUL key, then exercises get, enumerate,
  close+reopen (byte-exact), CAS and delete (persisted across another reopen). Against the pre-fix code
  the first put returns `CDBS_E_NOMEM` and the test is RED; against the fix it is GREEN. Run under
  ASan+UBSan in the `test_abi` gate.
- **Back-compat (covered by construction).** The field-2-absent summary fallback is the sole path a
  pre-#24 document takes on reopen; it is bounded (`CDBS_MAX_KEY_LEN`, fail-closed) and reviewed. A
  dedicated legacy-store test would require either duplicating the ABI's private store geometry or
  reaching through the opaque handle the ABI deliberately hides, so it is deferred; the existing
  UTF-8-key reopen test (`test_reopen_persists_index`) continues to prove the reopen path end to end.
- The Python property test `test_many_distinct_keys_are_independent` passes with binary keys under A
  (it previously failed).

## Rejected

- **B (text-encoded summary).** Any bytes work, but keys cost 33–100 % more space and the plain/encoded
  marker must never be ambiguous — more mechanism than A for a worse result.
- **C (require UTF-8 keys).** Smallest change, but it narrows the documented contract (binary keys never
  allowed) and forces the property test to change to assert rejection; the value already shows the body
  can hold the key, so A keeps the contract at no real cost.
