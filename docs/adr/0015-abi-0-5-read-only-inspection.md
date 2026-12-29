# ADR-0015: ABI 0.5 — read-only multi-model inspection surface

- Status: accepted
- Issue: gorovehq/combolite-serve#19
- Supersedes / amends: none (extends ADR-0012 the no-facade core coupling; ABI additive over ADR-0012 0.4 key-CAS)

## Context

Issue #19 asks for a typed, read-only way for a consumer (the jev-observatory inspector)
to explore an existing combolite database through the serve ABI — not just the key/value
façade, but the native models the file actually holds. Slice 1a covers **catalog
enumeration** plus **row read** of the two row-shaped models a consumer first needs:
documents and relational tables.

Two surfaces are added (ABI minor **0.4 → 0.5**, additive — no existing symbol changes):

- `cdbs_catalog_next(s, after_store_id, *out, *done)` — enumerate the database's stores
  (collections) in ascending store-id order; each row carries name, model, store id and a
  full-text flag.
- `cdbs_row_scan_next(s, store_id, after_entry, *entry_id, buf, cap, *len, *done)` — read the
  next live row of a store after `after_entry`, as the row's raw canonical `cdb_value` bytes.

Both are read-only: no write, no transaction, no mutation of the in-handle KV index; both take
the database lock for a consistent snapshot. Enclave (`domain != 0`) stores are never exposed
(`CDBS_E_SECURITY`); dropped stores read as `CDBS_E_NOT_FOUND`.

Two status codes are added additively (`cdbs_status.h`): `CDBS_E_UNSUPPORTED = -8`
(a model/layout with no row shape in this slice) and `CDBS_E_SECURITY = -9` (a
confidentiality boundary — an enclave store).

## Decisions

1. **Serve-only; no core change.** The surface composes existing core calls through the
   direct-`src/` coupling of ADR-0012. Enumeration uses `cdb_catalog_next_store_id` +
   `cdb_catalog_get_store`; document rows use `cdb_doc_next_live` + `cdb_doc_get`.

2. **Relational rows are read through the core table API, not the document iterator.**
   A relational table's rows are *not* plain documents — `cdb_doc_next_live` rejects a table
   store with `CDB_E_INVALID_ARG`. Row-layout tables are read with
   `cdb_table_scan(CDB_TABLE_NO_INDEX, …)` (entry-order) + `cdb_table_get`. To make the core
   table API usable at serve runtime, `cdbs_store_open` now provisions a bounded
   `table_buffers` (`cdb_table_buffers_size(page, doc_max)`) in its db config — serve
   previously provisioned only document-pool buffers.

3. **A columnar table is gated by a slot-free settings probe, NOT `cdb_table_is_column`.**
   `cdb_table_is_column` loads the table into a core *slot* (`table_get`). Loading a
   **columnar** slot, and finalizing it on `cdb_db_close`, needs the `col_work` scratch —
   which this handle deliberately does **not** carry. With a columnar slot open, `cdb_db_close`
   returns `CDB_E_UNSUPPORTED` and bails, leaking the whole db (observed under ASan: the table
   slot, the doc pool, the heartbeat mutex and the coordinator locks all leak). So the columnar
   check must not open the slot: `cdbs_row_scan_next` decodes the store settings object
   (`cdb_store_info.vector`, spec 14.10.1 field 2 `SET_LAYOUT`) directly with the public value
   reader and reports `CDBS_E_UNSUPPORTED` for a columnar table *before* any `cdb_table_*` call.
   This couples serve to the settings field number (documented at the probe), accepted under the
   white-box ADR-0012 coupling. Reading columnar rows (which needs `col_work`) is **deferred**.

4. **Stateless entry cursor, uniform across models.** `after_entry` is the only cursor state.
   The relational path uses a fresh `cdb_table_cursor` each call and returns the first entry
   strictly greater than `after_entry` (entry order is ascending), re-reading up to
   `after_entry` — O(n) per call, acceptable for an inspection surface over modest stores and
   matching the document path's shape. A persistent batched cursor is a later optimization.

5. **Bytes are byte-exact and untrusted.** Store names and row bytes are returned exactly as
   stored; the store never mutates them. A consumer that *displays* them must sanitize dangerous
   Unicode on its own (bidi overrides, zero-width/invisible, homoglyphs — "Trojan Source"). The
   layered policy (identifier validation at the write boundary + sanitize-on-display here) is
   tracked in gorovehq/combolite-core#187; this ADR records only the read-side contract.

## Consequences

- Document and **row-layout** relational stores are fully inspectable now. Columnar relational,
  vector, time-series and graph stores enumerate (model is reported) but `cdbs_row_scan_next`
  returns `CDBS_E_UNSUPPORTED` — never a silently-empty scan.
- `cdbs_store_open` carries one extra bounded buffer per handle (`table_buffers`); `col_work`
  is still not provisioned, bounding per-handle memory and keeping columnar out of scope.
- Tested two ways, ASan+UBSan and TSan green: a **serve-only** test (`test_abi`) covering
  enumeration across two document namespaces, document row scan, and the NULL-arg / `TOO_LARGE`
  / nonexistent-store error branches; and a **core-linked** test (`test_read`) that creates a
  row-layout table and a columnar table directly through combolite-core in one file, then
  through the serve ABI enumerates all three stores with the right models, reads the row
  table's rows, and asserts the columnar table reports `CDBS_E_UNSUPPORTED`.

## Follow-ups

- Slice 1b: the Python binding (`Store.collections()` / `scan_rows()` + a `cdb_value` wire
  decoder), verified in the Python lane.
- Columnar row reads (provision `col_work`, or a column-projection read) if a consumer needs
  them.
- A persistent/batched relational cursor if O(n)-per-call enumeration becomes a cost.
- Vector / time-series / graph row shapes as their own slices.
