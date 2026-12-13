# 4. SV2 async model — the serving API never blocks the caller

Date: 2026-12-13

## Status

Proposed.

## Context

rule_0206 / ADR-0010 tenet: the public serving API must never block the caller's thread. SV1's
`cdbs_pool_submit` blocks while the queue is full; SV2 must offer a path that does not.

## Decision

- `cdbs_pool_submit_async` — allocates the future *before* taking the pool lock, then takes the
  lock only for a bounded enqueue; never `cnd_wait`s, never sleeps. Full → `CDBS_E_AGAIN` at
  once (it does **not** wait for a slot — that remains the blocking `cdbs_pool_submit`'s job).
- `cdbs_future_poll` — a single mutex-guarded read of `done`; returns immediately.
- `cdbs_future_wait` — the **only** waiting call, **bounded** by `timeout_ns` (relative):
  `cnd_timedwait` on an absolute deadline = now + `timeout_ns`. `timeout_ns < 0` →
  `CDBS_E_INVALID_ARG` (no infinite wait); `== 0` → a single non-blocking check.
- **Timeout is reported via the `done` out-param, not a status** (OQ1): `wait` returns
  `CDBS_OK` on both completion and timeout; `done` disambiguates. Keeps `poll`/`wait` out-param
  shape symmetric and treats a bounded timeout as a normal outcome, reserving status codes for
  genuine misuse.

No sleep anywhere in the submit or poll path. A brief, bounded mutex critical section is not
"blocking the caller waiting for a job" — the oracle (AC7) asserts submit/poll return without a
completion signal present.

## Consequences

Provably non-blocking submit/poll and provably bounded wait — the DoS mitigation (no infinite
wait) and the throughput property ADR-0014's metric ingest builds on.
