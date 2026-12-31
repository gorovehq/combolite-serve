# ADR-0022: ABI 0.10 — vector element types beyond f32 (f16 / bf16 / i8)

- Status: proposed (human review)
- Issue: gorovehq/combolite-serve#48 (extends ADR-0018 0.7 vector)
- Supersedes / amends: none (additive over ADR-0018)

## Context

ABI 0.7 (ADR-0018) gave the vector lane read+write but fixed the element type to **f32** — the ABI
took `const float *`. The core supports f32/f16/bf16/i8 (and bit-packed binary). Quantized embeddings
(int8) and half-precision (f16/bf16) are common and cut storage 2–4×; the port should reach them.

## Decision

Add, at **ABI 0.10** (additive MINOR bump 9→10):

- **`cdbs_vec_create_typed`** — exactly `cdbs_vec_create` plus an explicit element type `elem`
  (`CDBS_VEC_ELEM_F32/F16/BF16/I8`, mirroring the core `cdb_vector_elem`). `cdbs_vec_create` becomes
  the **f32 convenience form** that forwards to it (no signature change — existing callers unaffected).
- **`cdbs_vec_insert_raw` / `cdbs_vec_search_raw`** — take the vector/query as `dims` **host-order
  elements of the collection's element type** (`const void *`): float for f32, `uint16` bit patterns
  for f16/bf16, `int8` for i8. The wrapper reads the collection's element type with `cdb_vec_describe`
  and encodes with it (`cdb_value_write_vector(elem, dims, elems)`); `dims` must match the collection.
  For an f32 collection these are equivalent to `cdbs_vec_insert` / `cdbs_vec_search`.

**Why describe-then-encode (not an elem argument on insert/search):** the element type is a property of
the collection, fixed at create. Reading it back guarantees the encode matches what the collection
stores, and keeps the raw calls to one buffer argument. Binary/bit-packed vectors are deferred (a
different element representation).

**Locking / threads:** every call holds the db lock; writes wrap `cdb_tx_begin`/`commit`/`abort`; no
new thread. The element bytes are encoded into a bounded stack buffer sized for the worst case
(`CDBS_MAX_VEC_DIMS` × 4, f32 being the widest element). TSan-clean.

**Security (fail-closed):** `endpoint_public()` refuses an enclave vector store before any op; `dims`
and `k` bounded (CWE-190); unknown `elem`, NULL, zero, or a shape mismatch (`dims` ≠ the collection's)
→ `CDBS_E_INVALID_ARG`; unknown collection → `CDBS_E_NOT_FOUND`.

## No engine logic in the wrapper

The ABI maps the element enum, discovers the collection's type, encodes the element array, and projects
hits; all vector semantics stay in core. Consistent with ADR-0012 and the Efficiency tenet.

## Tests

`tests/test_vec_elems.c` drives only the public port: an **i8** collection with a full insert/search
round-trip (nearest-neighbour ordering holds under cosine), an **f16** collection (create + insert +
search find, using `0x3C00` = 1.0 bit patterns), a **bf16** collection (create + insert, `0x3F80` =
1.0); then the full fail-closed battery — bad `elem`, NULL/zero/over-bound `dims`, a shape mismatch
(3 ≠ 4), unknown collection, NULL outs. **red→green** chaos lever `CDBS_VECELEM_CHAOS` (a separate
`test_vec_elems_chaos` target, `WILL_FAIL`) skips the i8 inserts, so "i8 search finds three" must fail
— proving the read observes the writes.

Gates green: ASan+UBSan 17/17 and TSan 18/18 (both incl. `test_vec_elems` + the `WILL_FAIL` chaos
target); no leaks.

## Scope / next

f16/bf16/i8 added; binary/bit-packed vectors deferred. This completes the vector model's element-type
coverage for the common numeric cases. The remaining S5 model is the **enclave lane** (needs master-key
provisioning on the serve ABI, which does not exist yet; enclave stores are refused everywhere today).
