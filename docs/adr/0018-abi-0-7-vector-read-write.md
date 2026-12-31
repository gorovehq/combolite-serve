# ADR-0018: ABI 0.7 — vector read + write (second writable non-document model)

- Status: proposed (human review)
- Issue: gorovehq/combolite-serve#40 (extends #32 vector read, #19 multi-model read; follows #38 graph)
- Supersedes / amends: none (extends ADR-0012 the no-facade core coupling; additive over ADR-0017 0.6 graph)

## Context

The S5 "serve ABI per model" line gives each data model a read+write lane over the port. Graph was
first (ADR-0017, 0.6); vector is the second slice and the second **writable** non-document model.
ABI 0.5/0.6 neither write nor read vectors (`CDBS_E_UNSUPPORTED`). The core already has the full
vector model (`cdb_vec_*`, `src/cdb_vec.h`): f32/f16/bf16/i8/binary collections, HNSW-style approx +
exact search, source provenance, a live-entry scan. serve includes core `src/` directly (ADR-0012),
so the ABI is a thin, lock-held, encode/status-mapping wrapper.

## Decision

Add, at **ABI 0.7** (additive MINOR bump 6→7):

- **Write:** `cdbs_vec_create` (f32 collection: dims + base measure + the **required** embedding
  `model`/`model_version` — a vector is only meaningful paired with the model that produced it,
  spec 7.3; returns the store id; self-committing like a catalog change), `cdbs_vec_insert`
  (transactional; takes a host-order `float[]` and encodes it to the core canonical vector value
  here — little-endian, matching the store), `cdbs_vec_delete` (transactional).
- **Read:** `cdbs_vec_search` (k nearest committed vectors under the collection's base measure,
  nearest first; results as `cdbs_vec_hit` with distance + source store/entry/state),
  `cdbs_vec_scan_next` (whole-store live scan, one entry id at a time with an `after` cursor).
- **Types:** a `cdbs_vec_hit` struct; mirror constants `CDBS_VEC_MEASURE_*` (base measure, cosine/
  dot), `CDBS_VEC_SOURCE_*`; bounds `CDBS_MAX_VEC_DIMS` (4096), `CDBS_MAX_VEC_K` (256),
  `CDBS_MAX_VEC_MODEL_LEN` (64). Element type is fixed to **f32** this slice (the common case;
  f16/bf16/i8/binary are a later slice).

**Element type scope:** f32 only. The ABI takes plain host-order floats and encodes them; the other
element types need their own cross-ABI representation and are deferred (noted in the fn docs).

**Store-handle buffers:** the handle's core config now provisions `vec_buffers` (three page buffers)
and `vec_work` (search/graph scratch, sized for the worst case the ABI permits — f32 at
`CDBS_MAX_VEC_DIMS`), freed at close. Without them `cdb_vec_*` returns `CDB_E_UNSUPPORTED`.

**Locking / threads:** every call holds the core db lock (`cdb_db_lock`, re-entrant) for its whole
body; writes wrap `cdb_tx_begin`/`commit`/`abort`. No new thread. TSan-clean.

**Security (fail-closed):** `endpoint_public()` refuses a vector store on an enclave (CR5d) with
`CDBS_E_SECURITY` before any op — a vector lane must not be a confidentiality side channel. Every
shape parameter is bounded before work (`CDBS_E_TOO_LARGE`, CWE-190); NULL/zero/shape-mismatch →
`CDBS_E_INVALID_ARG`; unknown collection → `CDBS_E_NOT_FOUND`.

## No engine logic in the wrapper

The ABI translates arguments/status, encodes `float[]` → canonical vector value, and projects
`cdb_vec_hit` → `cdbs_vec_hit`. All vector semantics (indexing, distance, live-filtering, provenance)
stay in core. Consistent with ADR-0012 and the Efficiency tenet (stdlib only, no new dependency).

## Tests

`tests/test_vector.c` (links the ABI lib, inherits the serve build's sanitizers) drives only the
public port: create an f32 cosine collection (with model/version), insert three vectors, scan
(count 3), search (nearest to v0 is v0; hits ordered by distance), delete one, scan (count 2), search
(two hits), re-delete → `NOT_FOUND`; then the full fail-closed battery — NULL/empty/over-long
name+model, NULL version, zero/over-bound dims+k, bad measure, shape mismatch, unknown collection,
NULL outs. **red→green** chaos lever `CDBS_VEC_CHAOS` (a separate `test_vector_chaos` target,
`WILL_FAIL`) skips the delete, so the "two vectors remain after delete" assertion must fail — proving
it observes the removal.

Gates green: ASan+UBSan 9/9 and TSan 10/10 (both incl. `test_vector` + the `WILL_FAIL` chaos target);
no leaks reported for the new `vec_buffers`/`vec_work`.

## Scope / next

Vector f32 only. Remaining S5 models — time-series read+write, enclave, columnar-relational read, and
the vector element types beyond f32 — follow as further 0.x slices with the same read+write pattern.
Enclave *stores* are refused here (no key provisioning on the serve ABI yet).
