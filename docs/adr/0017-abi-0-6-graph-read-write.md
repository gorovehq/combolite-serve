# ADR-0017: ABI 0.6 — graph / link read + write (first writable non-document model)

- Status: proposed (human review)
- Issue: gorovehq/combolite-serve#38 (extends #34 graph read, #19 multi-model read)
- Supersedes / amends: none (extends ADR-0012 the no-facade core coupling; additive over ADR-0015 0.5 read-only inspection)

## Context

ABI 0.5 (ADR-0015) made the port **read** multiple models (catalog enumeration + row read of
documents / row-layout relational), but the only **write** surface is the KV/document lane (ADR-0010).
Vector, time-series and graph reads return `CDBS_E_UNSUPPORTED`; nothing writes a non-document model.
The selfdoc "serve ABI per model" line (S5) needs each model reachable over the port; graph is the
first slice and the first **writable** non-document model — chosen read **and** write together, so the
new write trust boundary is designed and tested now rather than bolted on.

The core already has the full link model (`cdb_link_*`, `src/cdb_link.h`): typed, directed, weighted
edges between entry references, tombstone-aware, cardinality-enforced, with per-entry listing and a
whole-store scan. serve includes the core `src/` directly (ADR-0012), so the ABI is a thin,
lock-held, status-mapping wrapper over those calls — no new engine logic.

## Decision

Add, at **ABI 0.6** (additive MINOR bump 5→6):

- **Write:** `cdbs_link_define_type` (self-committing catalog change; returns the assigned type id —
  the same id-capture pattern as the core facade's `cdb_conn_create_link_type`, #194), `cdbs_link_find_type`
  (by-name id recovery so a later connection can read/write), `cdbs_link_add` and `cdbs_link_remove`
  (each inside a core transaction — atomic, nothing committed on failure).
- **Read:** `cdbs_link_list_next` (per-entry `OUT`/`IN` traversal, one edge at a time with an `after`
  cursor), `cdbs_link_scan_next` (whole-store scan). Both enumerate LIVE links only (core's
  `state_of()==LIVE` filter), so a returned edge is live; a tombstoned / dead-end edge is skipped.
- **Types:** a `cdbs_link` struct (type + two `(store, entry)` endpoints + weight + state flags),
  and stable mirror constants `CDBS_LINK_OUT/IN`, `CDBS_LINK_CARD_*`, `CDBS_LINK_ON_DELETE_*` (values
  mirror the core `CDB_*`). New status `CDBS_E_EXISTS` (-10) for a duplicate live edge.

**Locking / threads:** every call holds the core db lock (`cdb_db_lock`, re-entrant) for its whole
body, so a worker-pool task never overlaps another's link mutation; writes wrap
`cdb_tx_begin`/`commit`/`abort`. No new thread is introduced. TSan-clean.

**Security (fail-closed):** `endpoint_public()` rejects an endpoint on an enclave store with
`CDBS_E_SECURITY` before any link op, mirroring the 0.5 read surface — a link must never become a side
channel into an enclave store. `map_core_status` now also maps `CDB_E_SECURITY`/`CDB_E_EXISTS`/
`CDB_E_STATE`. All inputs bounded (name length → `CDBS_E_TOO_LARGE`; NULL/args/direction →
`CDBS_E_INVALID_ARG`); unknown type/entry/store → `CDBS_E_NOT_FOUND` from the engine.

## No engine logic in the wrapper

The ABI translates arguments/status and projects `cdb_link` ↔ `cdbs_link`; all graph semantics
(cardinality enforcement, tombstone revival, live-filtering, key ordering) stay in core
(`cdb_link_*`). Consistent with ADR-0012 (consume core `src/` directly) and the Efficiency tenet
(no new dependency, stdlib only).

## Tests

`tests/test_graph.c` (links the ABI lib, inherits the serve build's sanitizers): drives only the
public port — seeds document entries via `cdbs_kv_put`, recovers the store id via `cdbs_catalog_next`
and entry ids via `cdbs_row_scan_next`, then defines a type (idempotent id capture), adds two edges,
rejects a duplicate (`CDBS_E_EXISTS`), traverses (`list_next OUT`) and scans (`scan_next`), removes one
edge (`NOT_FOUND` on re-remove), and runs the full fail-closed battery (over-long/empty/NULL type
names, unknown type/entry/store, bad direction, NULL out/done). **red→green** chaos lever
`CDBS_GRAPH_CHAOS` (a separate `test_graph_chaos` target, `WILL_FAIL`) skips the `link_remove`, so the
"exactly one edge remains after remove" assertion must fail — proving it observes the removal.

Gates green: ASan+UBSan (`CDBS_SANITIZE=address`) 7/7 and TSan (`CDBS_SANITIZE=thread`) 8/8, both incl.
`test_graph` + the `WILL_FAIL` chaos target.

## Scope / next

Graph only. The remaining S5 models (vector, time-series read+write; enclave; columnar-relational read)
follow as further 0.x slices with the same read+write pattern. Enclave *endpoints* are refused here; an
enclave *store* link lane is out of scope (no key provisioning on the serve ABI yet).
