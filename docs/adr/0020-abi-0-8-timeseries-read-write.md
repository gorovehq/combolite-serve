# ADR-0020: ABI 0.8 — time-series read + write (metric lane, single f64 field)

- Status: proposed (human review)
- Issue: gorovehq/combolite-serve#44 (follows #38 graph 0.6, #40 vector 0.7; part of #19 multi-model)
- Supersedes / amends: none (extends ADR-0012 the no-facade core coupling; additive over ADR-0018 0.7)

## Context

The S5 "serve ABI per model" line gives each data model a read+write lane. Graph (ADR-0017) and
vector (ADR-0018) are done; time-series is the third slice. ABI 0.5–0.7 neither write nor read
time-series. The core time-series model (`cdb_ts_*`, `src/cdb_ts.h`) is rich: a store holds many
series, each a schema of up to `CDB_TS_MAX_FIELDS` typed fields, with windows, late-point modes,
retention, downsampling, tags, and a point as an encoded object of field→value. serve includes core
`src/` directly (ADR-0012), so the ABI is a thin, lock-held, encode/decode/status-mapping wrapper.

## Decision

Expose the **metric lane** — the overwhelmingly common time-series shape: one f64 value per
timestamp — at **ABI 0.8** (additive MINOR bump 7→8):

- **Write:** `cdbs_ts_create` (a store; late points accepted; self-committing like a catalog change),
  `cdbs_ts_series` (create-or-find a series with no tags and a single f64 field (id 1) at a given
  `precision`; a `create` flag — non-zero creates-when-missing inside a transaction and reports
  `*created`, zero is a read-only lookup), `cdbs_ts_append` (parallel `int64 ts[]` + `double vals[]`;
  each point encoded here to the canonical object `{1: f64}`; inside one transaction so the batch is
  atomic).
- **Read:** `cdbs_ts_range` (committed points with `from <= ts < to`, oldest first, into the caller's
  `out_ts[]`/`out_val[]`; decodes field 1 f64 back; `*next` is the continuation timestamp), and the
  read side of `cdbs_ts_series` (`create = 0`).
- **Types:** precision mirrors `CDBS_TS_SECONDS..NANOS`; batch bound `CDBS_MAX_TS_BATCH` (1024).

**Representation choice:** points cross the ABI as **parallel scalar arrays** (`int64 ts[]`,
`double vals[]`), not a struct, so a caller needs no knowledge of the core point-object encoding. The
wrapper encodes/decodes `{1: f64}`. A point whose field 1 is absent or non-f64 reads as `0.0` (int is
read tolerantly).

**Memory:** append encodes one point at a time into a 64-byte reused buffer (O(1) scratch, all in one
transaction); range fills the caller's arrays in bounded internal chunks (128 rows) so stack stays
small regardless of `max`. The store handle's core config now provisions `ts_buffers` (3 pages) and
`ts_work` (`cdb_ts_work_size()`) — added to the single arena (ADR-0019), so this slice is one
`arena_reserve` + one alias per buffer, as that refactor intended.

**Locking / threads:** every call holds the core db lock (`cdb_db_lock`, re-entrant); writes wrap
`cdb_tx_begin`/`commit`/`abort`. No new thread. TSan-clean.

**Security (fail-closed):** `endpoint_public()` refuses a time-series store on an enclave
(`CDBS_E_SECURITY`) before any op. Names bounded (`CDBS_E_TOO_LARGE`), batch counts bounded
(CWE-190), bad precision / NULL / zero → `CDBS_E_INVALID_ARG`; unknown store/series → `CDBS_E_NOT_FOUND`;
a too-late point surfaces the engine's `CDB_E_STATE`.

## No engine logic in the wrapper

The ABI translates arguments/status and encodes/decodes the `{1:f64}` point object; all time-series
semantics (windows, late modes, blocks, ordering) stay in core. Consistent with ADR-0012 and the
Efficiency tenet (stdlib only, no new dependency).

## Tests

`tests/test_timeseries.c` (links the ABI lib, inherits the serve build's sanitizers) drives only the
public port: create a store, create a single-f64 series (idempotent — re-create returns the same id,
`created == 0`), find it with `create = 0` (and a missing one → `NOT_FOUND`), append three points,
range the full window (timestamps + values round-trip) and a half-open `[2000, 3000)` window (only ts
2000); then the full fail-closed battery — NULL/empty/over-long names, bad precision, zero/over-bound
batch counts, unknown store/series, NULL outs. **red→green** chaos lever `CDBS_TS_CHAOS` (a separate
`test_timeseries_chaos` target, `WILL_FAIL`) skips the append, so "three points after append" must
fail — proving the range read observes the writes.

Gates green: ASan+UBSan 13/13 and TSan 14/14 (both incl. `test_timeseries` + the `WILL_FAIL` chaos
target); no leaks for the new `ts_buffers`/`ts_work` (they live in the one arena).

## Scope / next

Metric (single f64 field) only. Deferred: multi-field series, tags, series enumeration (listing),
retention/downsample over the ABI, and the vector element types beyond f32. Remaining S5 models follow
as further 0.x slices with the same read+write pattern. Enclave stores refused (no key provisioning on
the serve ABI yet).
