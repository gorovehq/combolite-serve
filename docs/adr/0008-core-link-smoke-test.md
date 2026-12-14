# 8. core↔serve coupling smoke test (host env round-trip + red→green lever)

Date: 2026-12-13

## Status

Accepted.

## Context

The coupling (ADR-0006/0007) must be *proven*, not just compiled: a serve
translation unit has to drive a core `cdb_db` and exercise the `cdb_metrics` Cost
API end-to-end, with an exact round-trip. Decisions:

- **Which environment?** core ships a public host (POSIX) environment
  (`cdb_hostenv_init`, in the `combolite` library) and a test-only in-memory
  `cdb_faultenv` (compiled only within core's own test tree, **not** in the
  shipped library). Using faultenv would mean compiling core test-helper sources
  into serve. The host env is both the API serve will actually use in M1b-2 and
  reachable from the shipped library alone — a stronger, cleaner coupling proof.
- **Exactness.** Cost values are DECIMAL (money-adjacent); the readback must be
  **byte-exact** (scale + shortest big-endian two's-complement unscaled bytes),
  not float-tolerant, to prove no precision loss across the engine.
- **Load-bearing proof (red→green).** A green assertion is unproven unless a
  known-bad input is shown to make it red.

## Decision

`tests/test_core_link.c` binds `cdb_hostenv_init`, opens a core `cdb_db` in a
private per-run temp dir (`mkdtemp`, removed on exit), creates a `cdb_ts` store,
records one Cost sample via `cdb_metrics_record_cost` (USD, series `g/cost/usd`,
tags `{run,repo,role}`, DECIMAL `0.10` = scale 2, unscaled `{0x0A}`), then reads
it back via `cdb_metrics_cost_scan` **and** `cdb_metrics_cost_sum_by_phase`,
asserting the value **byte-exact** and the series/convention correct.

House style: caller-owned bounded static work buffers (no heap of ours),
**fail-closed** on every non-`CDB_OK` status (abort, never assert success on
garbage), deterministic + self-contained (fixed literals, no network/shared
state), temp tree cleaned up.

Red→green lever: the serve-local CMake `option(CDBS_CORE_LINK_CHAOS)` — mirroring
the existing `CDBS_SV2_NO_COMPLETE_SIGNAL` pattern — compiles the test to write a
corrupted value (`0.20` instead of `0.10`), so the exact-readback checks **fail**.
It is **serve-local** and does **not** reuse core's own `CDB_METRICS_CHAOS`: the
pinned core is never modified (ADR-0006).

## Consequences

- One `ctest` target, `test_core_link`, proves: the submodule is present + pinned,
  the concurrent build links, and the `cdb_metrics` API round-trips exactly from
  serve. It runs ASan+UBSan clean under an `CDBS_SANITIZE=address` build (ADR-0007
  propagation).
- `-DCDBS_CORE_LINK_CHAOS=ON` makes it go red; the default makes it green —
  red→green proven, while SV1/SV2 (`test_pool`, `test_future`) stay green.
- The test uses the real host env, so it already exercises the environment M1b-2
  will build its ingest/read endpoints on.
