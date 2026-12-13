# 3. SV2 cdbs_future state machine

Date: 2026-12-13

## Status

Proposed.

## Context

rule_0208: the completion handle must be an explicit, race-safe, idempotent state machine with
documented transitions and owners, and a single terminal latch, so illegal transitions are
impossible and no future is stranded.

## Decision

States: **CREATED → (RUNNING, collapsed) → COMPLETE (terminal) → RELEASED**.

- **→ CREATED** — `cdbs_pool_submit_async`, under the pool lock, atomically with the enqueue.
  If the enqueue cannot happen (full / shutdown), no future is published and the caller gets a
  status with nothing to release.
- **CREATED → RUNNING** — a worker on dequeue; **collapsed / unobservable** (OQ2): `poll`/`wait`
  expose only `done`, so there is no testable "running" state.
- **→ COMPLETE** — the worker, **exactly once**: write `result` + `job_status`, then latch
  `done = 1` and broadcast the future's condvar, all under the future mutex. One task ⇒ one
  future ⇒ one completion → set-once latch sound by construction. **Failure and shutdown are
  not separate states**: they are COMPLETE with a non-OK `job_status` (e.g. `CDBS_E_SHUTDOWN`),
  so COMPLETE is the single terminal latch.
- **COMPLETE → RELEASED** — the caller, exactly once, via `cdbs_future_release`; repeat release
  guarded fail-closed.

Race-safety: every read/write of `{done, result, job_status, caller_released}` is under the
future mutex; the worker is the sole completion writer; `poll`/`wait` are safe concurrent
readers; no `result`/`job_status` is readable before `done == 1`.

Idempotency: `poll` is a pure repeatable read; `wait` returns at once once done; completion
happens once; `submit_async` → future is 1:1.

Invariant (no stranded future): `cdbs_pool_shutdown` drives every not-yet-complete future to
COMPLETE (queued-unstarted → `E_SHUTDOWN`; in-flight → real status) before joining workers.

## Consequences

Deterministically testable lifecycle; the shutdown invariant and set-once latch are the
security controls against stranded/double-completed work. TSan exercises the race-safety.
