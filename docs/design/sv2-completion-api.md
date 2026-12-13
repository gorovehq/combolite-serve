# Design — combolite-serve SV2 / ADR-0014 M0: Non-Blocking Completion API

> Architecture for the SV2 slice (ADR-0010). Builds on the SV1 bounded worker pool
> (`cdbs_pool`). Adds a non-blocking async submit that returns a pollable / bounded-wait
> **completion handle** (`cdbs_future`) carrying a `(status, result)`. SV1 sync API is
> unchanged. No SV3 async I/O, no ADR-0014 metric endpoints (M0 is the ingest seam only).

Status: Proposed (architect sign-off). Supersedes nothing; extends SV1.

---

## 1. Components

| Component | File(s) | Responsibility |
|---|---|---|
| `status` | `include/combolite_serve/cdbs_status.h` | Shared `cdbs_status` enum (extracted from `cdbs_pool.h`; values unchanged). One source of truth for both headers → no header cycle. |
| `future` | `include/combolite_serve/cdbs_future.h`, `src/combolite_serve/cdbs_future_internal.h`, `src/cdbs_future.c` | The completion handle: `cdbs_task_fn` result-job shape, opaque `cdbs_future`, public `poll`/`wait`/`release`; src-private internal API (`create`/`complete`/`failclose`/`drop`/`destroy`) the pool drives. Owns the FSM, synchronization, refcount lifetime. |
| `pool` | `include/combolite_serve/cdbs_pool.h`, `src/cdbs_pool.c` | SV1 pool extended: tagged ring slot (sync job \| async task+future), `cdbs_pool_submit_async`, worker async completion, shutdown async fail-close. SV1 sync paths untouched. |
| `tests` | `tests/test_future.c` | SV2 adversarial suite (fan-out, non-blocking, bounded-wait, fail-closed, shutdown-drain, double-release, red→green). `tests/test_pool.c` (SV1) stays green, unmodified. |
| `build` | `CMakeLists.txt` | Add `cdbs_future.c` to the lib; add `test_future` executable + `add_test`. ASan/UBSan + TSan options already present. |

**Why `cdbs_status.h` is extracted:** `cdbs_future.h` needs `cdbs_status`, and `cdbs_pool.h`
needs `cdbs_future`/`cdbs_task_fn`. A shared leaf header avoids a pool↔future include cycle and
keeps each module's edits confined to files it owns (parallel-edit atomicity).

---

## 2. Interfaces (exact signatures)

### `cdbs_status.h`
```c
typedef enum cdbs_status {
    CDBS_OK = 0,
    CDBS_E_INVALID_ARG = -1, /* NULL arg, zero workers/cap, misuse (double release) */
    CDBS_E_NOMEM = -2,       /* allocation / thread-primitive failure */
    CDBS_E_SHUTDOWN = -3,    /* submit after shutdown began; queued-async fail-close */
    CDBS_E_AGAIN = -4        /* non-blocking submit found the bounded queue full */
} cdbs_status;
```
No new codes. A **timeout is not an error** — `cdbs_future_wait` reports it via the `done`
out-param (see ADR-0004), not a status.

### `cdbs_future.h`
```c
/* A result-carrying unit of work: fn(arg) runs on a worker and yields *result + a status.
 * fn owns arg's lifetime; the returned result pointer is caller-owned pass-through
 * (the future stores the pointer value only — never copies/frees/inspects the pointee). */
typedef cdbs_status (*cdbs_task_fn)(void *arg, void **result);

typedef struct cdbs_future cdbs_future;

/* Non-blocking. *done = 0 (not complete) or 1 (complete). When done==1 and the optional
 * job_status/result are non-NULL, they receive the task's status + result. When done==0
 * they are left untouched — reading a result before done==1 is forbidden by contract.
 * E_INVALID_ARG if f or done is NULL. Never waits, never sleeps. */
cdbs_status cdbs_future_poll(cdbs_future *f, int *done, cdbs_status *job_status, void **result);

/* The ONLY waiting call, BOUNDED by timeout_ns (relative). Waits until complete or the
 * deadline, then reports *done like poll. timeout_ns == 0 => a single non-blocking check;
 * timeout_ns < 0 => E_INVALID_ARG (no infinite wait). E_INVALID_ARG if f or done is NULL.
 * Returns CDBS_OK on both completion and timeout (disambiguate via *done). */
cdbs_status cdbs_future_wait(cdbs_future *f, int64_t timeout_ns,
                             int *done, cdbs_status *job_status, void **result);

/* Releases the caller's reference to a future. Call exactly once, after observing
 * completion. E_INVALID_ARG on NULL or a detected repeat release (fail-closed guard;
 * never a use-after-free). Frees only the control block, never arg/result. */
cdbs_status cdbs_future_release(cdbs_future *f);
```

### `cdbs_pool.h` (added to SV1)
```c
/* Non-blocking async submit: enqueues fn(arg) and publishes a completion future WITHOUT
 * blocking the caller. On success *out owns a future the caller must cdbs_future_release.
 *   CDBS_OK          -> future published in *out
 *   CDBS_E_AGAIN     -> bounded queue full (no future published, *out untouched)
 *   CDBS_E_SHUTDOWN  -> shutdown began (job NOT queued, no future, *out untouched)
 *   CDBS_E_INVALID_ARG -> p, fn, or out is NULL
 *   CDBS_E_NOMEM     -> future allocation / primitive init failed (nothing queued)
 * Never blocks, never sleeps; takes the pool lock only for a bounded critical section. */
cdbs_status cdbs_pool_submit_async(cdbs_pool *p, cdbs_task_fn fn, void *arg,
                                   cdbs_future **out);
```
SV1 `cdbs_job_fn`, `cdbs_pool_submit`, `cdbs_pool_try_submit`, `cdbs_pool_shutdown`,
`cdbs_pool_workers`, `cdbs_pool_create` keep their exact signatures and behavior.

### `cdbs_future_internal.h` (src-private — not installed)
```c
cdbs_status cdbs__future_create(cdbs_future **out); /* CREATED, refcount=2 (caller+pool) */
void cdbs__future_complete(cdbs_future *f, cdbs_status st, void *result); /* worker run-path */
void cdbs__future_failclose(cdbs_future *f);        /* worker: COMPLETE w/ E_SHUTDOWN */
void cdbs__future_drop(cdbs_future *f);             /* drop one ref; free on last */
void cdbs__future_destroy(cdbs_future *f);          /* pre-publish cleanup only */
```

---

## 3. Data flows

### Happy path (async submit → complete → consume → release)
```
caller                         pool lock / ring              worker              future
  |-- submit_async(fn,arg) ------>|                                               (alloc, rc=2,
  |      (alloc future, rc=2)     |-- enqueue {async,task,future} --|              CREATED)
  |<-- CDBS_OK, *out=future ------|  (publish, signal not_empty)    |
  |                                                                  |-- dequeue -->|
  |-- poll() -> done=0 ----------------------------------------------|  run task    |
  |                                                                  |-- complete -->| set result,
  |                                                                  |  (rc 2->1)    | status, done=1,
  |-- poll()/wait() -> done=1, result, status <---------------------------------------  broadcast
  |-- future_release()  (rc 1->0 -> free control block) ----------------------------->  (freed)
```
`arg` and `result` are opaque `void*` owned by the caller — passed through untouched (no
copy, no log, no serialization, no inspection; data classification §6).

### Lock discipline (SPEED tenet)
- **Pool lock** held only to enqueue/dequeue a slot — never across a task body or alloc
  (future is allocated *before* taking the pool lock in `submit_async`).
- **Per-future lock** (`fmtx`) held only for the tiny completion write and the poll/wait/
  release reads — never across the task. Completion is signalled on the future's own condvar
  (`fcnd`) so `wait` does not suffer a pool-wide thundering herd.

---

## 4. State machine — `cdbs_future` (rule_0208)

```
            submit_async (under pool lock, atomic w/ enqueue)
                 |
                 v
   [CREATED] --(worker dequeues)--> (RUNNING, collapsed/unobservable)
                 |                              |
                 |  task returns (worker, once) | shutdown: queued task not run (worker, once)
                 v                              v
              [COMPLETE]  <--- single terminal latch (done=1) --->
             /  carries (job_status, result);  failure & shutdown are COMPLETE
            /   with a non-OK job_status, NOT separate states
           |
           | cdbs_future_release (caller, once)
           v
        [RELEASED] -> control block freed when last reference drops
```

**Transitions & owners (illegal transitions impossible by construction):**
- **→ CREATED** — `cdbs_pool_submit_async`, under the pool lock, atomically with the enqueue.
  If the enqueue cannot happen (full → E_AGAIN, shutdown → E_SHUTDOWN), **no future is
  published** (`cdbs__future_destroy` reclaims it); the caller gets a status and has nothing
  to release.
- **CREATED → RUNNING** — a worker on dequeue. **Collapsed and unobservable** (OQ2 decision):
  `poll`/`wait` expose only `done`; there is no observable "running" state.
- **→ COMPLETE** — the worker that ran (or fail-closed) the task, **exactly once**: it writes
  `result` + `job_status`, then latches `done = 1` and broadcasts `fcnd`, all under `fmtx`.
  One task ⇒ one future ⇒ one completion → the set-once latch is sound by construction; a
  second completion is impossible.
- **COMPLETE → RELEASED** — the caller, via `cdbs_future_release`, exactly once. A repeat
  release is guarded fail-closed (see §6 ownership).

**Invariants:**
- No `result`/`job_status` is readable before `done == 1` (poll/wait only populate them when
  `done==1`).
- **No stranded future:** on `cdbs_pool_shutdown`, every not-yet-complete future reaches
  COMPLETE before the pool returns (ADR-0005), then workers are joined.
- **Idempotency:** `poll` is a pure repeatable read; `wait` returns immediately once `done`;
  completion happens once; `submit_async` → future is 1:1. Re-poll/-wait/-release after
  RELEASED is a caller-contract violation (guarded, never UB within a live block).

---

## 5. Async model (rule_0206) — the serving API never blocks the caller

| Call | Blocking? | Guarantee |
|---|---|---|
| `cdbs_pool_submit_async` | **No** | Allocates the future *before* the lock; takes the pool lock only for a bounded enqueue; never `cnd_wait`s, never sleeps. Full → `E_AGAIN` at once (it does **not** wait for a slot — that is the SV1 blocking `cdbs_pool_submit`'s job). |
| `cdbs_future_poll` | **No** | A single `fmtx`-guarded read of `done`; returns immediately. |
| `cdbs_future_wait` | **Bounded only** | The sole waiter; `cnd_timedwait` on an absolute deadline = now + `timeout_ns`. Never infinite; `timeout_ns < 0` → `E_INVALID_ARG`, `== 0` → one check. |

No sleep anywhere in submit/poll. The only wait is `wait`, and it is deadline-bounded (DoS
mitigation). **Timeout surfaces via `done`, not a status** (OQ1 decision) — keeps `poll`/`wait`
out-params symmetric and marks a bounded timeout as a normal outcome, reserving status codes
for genuine misuse.

---

## 6. Ownership & lifetime (resolves OQ3)

- **Future control block:** heap-allocated (host profile). **Dual-reference refcount = 2** at
  creation — one for the caller, one for the pool/worker. The block is freed by whichever
  party drops the **last** reference (`atomic_fetch_sub` observes old value 1). A party never
  touches the block after dropping its own ref; a party's ref keeps the count ≥ 1 until it
  drops, so neither party can free out from under the other → **race-free free regardless of
  worker/caller ordering** (TSan-clean).
- **Caller ref** dropped by `cdbs_future_release`; **pool ref** dropped by the worker inside
  `complete`/`failclose`. Pre-publish failure paths reclaim via `cdbs__future_destroy`.
- **No retained future list:** the pool holds a ref only while a future is queued/in-flight
  (each is dequeued by a worker during normal run *or* shutdown drain and completed there), so
  future memory is bounded by `queue_cap + workers` — not unbounded (DoS tenet).
- **Double-release guard (AC9):** `caller_released` flag under `fmtx`; a repeat release on a
  still-live block returns `E_INVALID_ARG` (never a double-free). The deterministic, ASan-clean
  double-release test exercises the **in-flight ordering** (release before completion → block
  kept alive by the pool ref → second release soundly rejected → worker later frees). Releasing
  after completion frees on the first call; a subsequent release of that surrendered handle is a
  contract violation (documented, like double-free).
- **Result ownership:** the `result` `void*` is **caller-owned pass-through**. The future stores
  only the pointer value; `cdbs_future_release` frees **only** the control block, never the
  result or arg. Tests that produce a heap result free it themselves after retrieval.

---

## 7. Shutdown semantics for async (ADR-0005)

Reconciles AC8 (queued async → `E_SHUTDOWN`) with SV1's drain-and-run (sync jobs still run on
shutdown — `tests/test_pool.c::test_drain_on_shutdown` stays green). The ring slot is **tagged**:

```c
typedef struct job {
    int           is_async;  /* 0 = sync (fn), 1 = async (task + future) */
    cdbs_job_fn   fn;        /* sync path  (SV1, unchanged) */
    cdbs_task_fn  task;      /* async path */
    void         *arg;
    cdbs_future  *future;    /* async only */
} job;
```
`cdbs_pool_worker_main` (SV1's `worker_main`, renamed to match the AC site name), on dequeue,
captures `shutting_down` under the lock, then outside the lock:
- **sync job** → run `fn(arg)` (SV1 drain-and-run preserved, including during shutdown).
- **async task, not shutting down** → run `task`, `cdbs__future_complete(future, st, result)`.
- **async task, shutting down** → **do not run**; `cdbs__future_failclose(future)` → COMPLETE
  with `job_status = CDBS_E_SHUTDOWN`.

An async task already **in-flight** when shutdown begins finishes with its real status
("in-flight complete or fail-close"). Because workers drain the whole queue before exiting,
**every** published future is completed (run-status or `E_SHUTDOWN`) before `thrd_join` returns
→ no stranded future (AC8).

---

## 8. Trust boundaries & STRIDE

The new boundary is an **in-process concurrency boundary** between caller thread(s), the async
submit surface, and the worker pool / shared future state — one trust domain, so correctness of
synchronization *is* the security control. (Threat-model per `workflow-threat-model.md`.)

| STRIDE | Threat | Mitigation |
|---|---|---|
| **S**poofing | — | N/A: in-process, no principals/identities crossing. |
| **T**ampering | Data race / torn read of `{done,result,job_status,caller_released}`; reading a result before it is written | All of them `fmtx`-guarded; refcount atomic; **set-once terminal latch**; result unreadable before `done==1`. **TSan is the data-race gate** (CI/cot if sandbox-blocked). |
| **R**epudiation / stranded work | A future left pending forever after shutdown | Shutdown invariant (§7, AC8): every queued/in-flight future driven terminal before `join`; deterministic shutdown test. |
| **I**nfo disclosure | Leaking opaque payloads | `arg`/`result` are pass-through only — never copied/logged/serialized/inspected (§6, data classification). Future state in-process only. |
| **D**oS | Unbounded queue growth; infinite wait; unbounded future memory | Bounded ring (`E_AGAIN` on full, never grows); `wait` bounded by `timeout_ns` (negative rejected); no sleep in submit/poll; future memory bounded by `queue_cap + workers` (no retained list). |
| **E**levation / memory-safety misuse | Use-after-free / double-free via misuse | Double-release guarded (`caller_released` → `E_INVALID_ARG`); read-before-done forbidden; NULL args → `E_INVALID_ARG`; dual-ref free is ordering-race-free (§6). |

---

## 9. Decisions (ADRs)

- **ADR-0002** — Completion handle = heap `cdbs_future`, dual-reference refcount, explicit
  caller release; result is caller-owned pass-through. (Alternatives: caller-provided no-heap
  storage — deferred; pool-owned future list freed at shutdown — rejected, unbounded/DoS.)
- **ADR-0003** — `cdbs_future` FSM: CREATED → (RUNNING collapsed) → COMPLETE (single terminal
  latch) → RELEASED; failure/shutdown = COMPLETE with non-OK status; set-once by the sole
  worker writer.
- **ADR-0004** — Async model: only `cdbs_future_wait` waits and it is `timeout_ns`-bounded
  (`<0` → `E_INVALID_ARG`, `0` → poll-once); submit/poll never wait or sleep; timeout via
  `done`, not a status.
- **ADR-0005** — Async shutdown: queued-but-unstarted async tasks fail-closed with
  `E_SHUTDOWN`; in-flight complete with real status; SV1 sync drain-and-run preserved via a
  tagged ring slot.

See `docs/adr/0002..0005`.

---

## 10. Red→green lever (AC10)

A compile-time macro `CDBS_SV2_NO_COMPLETE_SIGNAL`, when defined, makes `cdbs__future_complete`
skip the `done = 1` + `cnd_broadcast` latch (it still drops the pool ref to avoid a leak in the
red build). With it defined, futures never report complete → `test_poll_before_and_after` and
`test_wait_bounded_timeout` go **red**; undefined (default) they are **green**. This proves the
completion signal is load-bearing, not vacuously green. The behavioral gate flips the macro.

---

## 11. Test map (sites ↔ tests)

| AC | Sites | Test |
|---|---|---|
| AC1 | `cdbs_future`, `cdbs_future_release` | `tests/test_future.c::test_future_lifecycle_release` |
| AC2 | `cdbs_task_fn`, `cdbs_pool_submit_async` | `test_future.c::test_task_delivers_result`, `tests/test_pool.c::test_fanout` |
| AC3 | `cdbs_pool_submit_async` | `test_future.c::test_submit_async_failclosed` |
| AC4 | `cdbs_future_poll`, `cdbs_pool_worker_main` | `test_future.c::test_poll_before_and_after` |
| AC5 | `cdbs_future_wait` | `test_future.c::test_wait_bounded_timeout` |
| AC6 | `cdbs_pool_submit_async`, `cdbs_pool_worker_main`, `cdbs_future_poll` | `test_future.c::test_async_fanout` |
| AC7 | `cdbs_pool_submit_async`, `cdbs_future_poll` | `test_future.c::test_submit_poll_nonblocking` |
| AC8 | `cdbs_pool_shutdown`, `cdbs_pool_worker_main` | `test_future.c::test_shutdown_completes_all_futures` |
| AC9 | `cdbs_future_release` | `test_future.c::test_double_release_guarded` |
| AC10 | `cdbs_pool_worker_main` | `test_future.c::test_poll_before_and_after`, `::test_wait_bounded_timeout` |

**Site rename:** SV1's static `worker_main` → `cdbs_pool_worker_main` so the behavioral gate's
named-site traceability lines up with the AC `sites:` lines.
