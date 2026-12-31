# ADR-0021: ABI 0.9 — relational table write (create + typed row insert)

- Status: proposed (human review)
- Issue: gorovehq/combolite-serve#46 (completes relational; read is ADR-0015 0.5 / #19)
- Supersedes / amends: none (extends ADR-0012 the no-facade core coupling; additive over ADR-0020 0.8)

## Context

The S5 "serve ABI per model" line gives each model a read+write lane. Graph (ADR-0017), vector
(ADR-0018) and time-series (ADR-0020) are done. Relational is the fourth: its **read** already shipped
at ABI 0.5 (`cdbs_row_scan_next` over the core table API, ADR-0015/#19), but nothing created a table or
inserted a row over the port. This slice adds the **write** side, completing relational read+write.

The core table model (`cdb_table_*`, `src/cdb_table.h`) is large: typed columns, primary keys, indexes,
schema evolution, row/columnar layouts, replace/update/delete, revision keep. serve includes core
`src/` directly (ADR-0012), so the ABI is a thin, lock-held, encode/status-mapping wrapper over
`cdb_table_create` + `cdb_table_insert`.

## Decision

Expose typed table creation and row insert at **ABI 0.9** (additive MINOR bump 8→9):

- **`cdbs_table_create`** — a row-layout table (`CDB_TABLE_LAYOUT_ROW`) with `ncols` typed columns
  (name + `CDBS_VAL_*` type + not-null), no primary key. Self-committing (like a catalog change). The
  core assigns each column a **catalog field id** (not positional), so create returns them via
  `out_field_ids` for the caller to use on insert.
- **`cdbs_table_insert`** — one row as `(field_id, cdbs_value)` pairs encoded to the core canonical
  row object `{field_id: value}`. The pairs are **sorted by field id** in the wrapper, so the caller's
  order does not matter (the canonical object directory is id-ordered). Inside a transaction (atomic).
- **Types:** a tagged `cdbs_value` (INT/F64/BOOL/STRING/BINARY, plus NULL as a row value),
  `cdbs_column`, `cdbs_field_value`; `CDBS_MAX_TABLE_COLUMNS` (mirrors `CDB_TABLE_MAX_COLUMNS` = 64).
- **Read** is the existing 0.5 `cdbs_row_scan_next` (raw canonical row bytes; the consumer decodes with
  the public `cdb_value` reader) — row-layout tables are already in its supported set.

**No cfg change:** relational uses the `table_buffers` the handle already provisions for the 0.5 read
surface; nothing new in the arena.

**Status mapping:** `map_core_status` now maps the engine's row errors — `CDB_E_SCHEMA`
(wrong-type value / unknown or not-null-violating column) → `CDBS_E_INVALID_ARG`, and `CDB_E_OVERFLOW`
(row or index key too large) → `CDBS_E_TOO_LARGE`.

**Locking / threads:** every call holds the core db lock (`cdb_db_lock`, re-entrant); insert wraps
`cdb_tx_begin`/`commit`/`abort`. No new thread. TSan-clean. The row is encoded into the handle's
existing `enc_buf` (bounded; writer overflow → `CDBS_E_TOO_LARGE`), exclusive under the lock.

**Security (fail-closed):** `endpoint_public()` refuses a table on an enclave (`CDBS_E_SECURITY`).
Names and counts bounded (CWE-190); NULL/zero/bad column-or-value type → `CDBS_E_INVALID_ARG`; a
STRING/BINARY with a NULL pointer is rejected before encode; unknown table → `CDBS_E_NOT_FOUND`.

## No engine logic in the wrapper

The ABI maps types, encodes the row object, and translates status; all relational semantics (schema
checks, not-null, keys, layout) stay in core. Consistent with ADR-0012 and the Efficiency tenet.

## Tests

`tests/test_relational.c` drives the full loop on the public port: create a typed table (id INT
not-null, name STRING, score F64; field ids returned), insert two rows — one with fields in order, one
**reversed** (order-independence) — then **read them back with the 0.5 `cdbs_row_scan_next`** and decode
with the public `cdb_value` reader, asserting every value round-trips. Then the full fail-closed battery:
NULL/empty/over-long names, bad column/value type, zero/over-bound counts, unknown table, NULL outs, a
wrong-type value (string into the INT column → engine schema → `INVALID_ARG`), and omitting a not-null
column (→ `INVALID_ARG`). **red→green** chaos lever `CDBS_REL_CHAOS` (a separate `test_relational_chaos`
target, `WILL_FAIL`) skips the inserts, so "two rows scanned" must fail — proving the read observes the
writes.

Gates green: ASan+UBSan 15/15 and TSan 16/16 (both incl. `test_relational` + the `WILL_FAIL` chaos
target); no leaks.

## Scope / next

Create + insert on row-layout tables. Deferred: schema evolution, indexes, primary keys,
replace/update/delete, columnar layout, and a typed (decoded) row read over the ABI. Remaining S5:
the enclave lane, and the vector element types beyond f32. Enclave tables refused (no key provisioning
on the serve ABI yet).
