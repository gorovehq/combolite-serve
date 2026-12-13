# 5. SV2 shutdown semantics for async tasks

Date: 2026-12-13

## Status

Proposed.

## Context

AC8 requires `cdbs_pool_shutdown` to drive every not-yet-complete future (queued and in-flight)
to COMPLETE with `job_status = CDBS_E_SHUTDOWN`, with no future left pending. SV1's shutdown
**drains** the queue — workers run every already-queued job before exiting
(`tests/test_pool.c::test_drain_on_shutdown` depends on this). These must be reconciled in one
ring queue that now holds both sync jobs and async tasks.

## Decision

Tag each ring slot as sync or async:

```c
typedef struct job {
    int is_async;            /* 0 = sync (fn), 1 = async (task + future) */
    cdbs_job_fn fn;          /* sync, SV1 unchanged */
    cdbs_task_fn task;       /* async */
    void *arg;
    cdbs_future *future;     /* async only */
} job;
```

`cdbs_pool_worker_main` (SV1's `worker_main`, renamed to match the AC site name) captures
`shutting_down` under the lock at dequeue, then outside the lock:

- **sync job** → run `fn(arg)` — SV1 drain-and-run preserved, including during shutdown.
- **async task, not shutting down** → run `task`, `cdbs__future_complete(f, st, result)`.
- **async task, shutting down** → **do not run**; `cdbs__future_failclose(f)` → COMPLETE with
  `CDBS_E_SHUTDOWN`.

An async task already in-flight when shutdown begins finishes with its real status (AC8:
"in-flight complete or fail-close"). Because workers drain the whole queue before exiting, every
published future is completed (run-status or `E_SHUTDOWN`) before `thrd_join` returns → no
stranded future. Then workers are joined and the pool is freed (SV1 structure, unchanged).

## Consequences

Queued async tasks fail closed on shutdown (no surprise work after shutdown); sync behavior is
byte-for-byte SV1. The shutdown-drain test asserts no future is left pending and nothing leaks
(ASan) with no data race (TSan).
