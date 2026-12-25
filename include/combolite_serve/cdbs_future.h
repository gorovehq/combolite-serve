/* combolite-serve: non-blocking completion handle (ADR-0010 slice SV2 / ADR-0014 M0).
 *
 * A cdbs_future is the completion handle returned by cdbs_pool_submit_async: the
 * caller polls it (non-blocking) or bounded-waits on it (never an infinite block),
 * and releases it exactly once. It carries the task's (status, result). This is the
 * seam that lets the public serving API stop blocking the caller's thread.
 *
 * Lifecycle (ADR-0003): CREATED -> (RUNNING, collapsed/unobservable) -> COMPLETE
 * (single terminal latch carrying job_status + result; a failure or shutdown is
 * COMPLETE with a non-OK job_status, NOT a separate state) -> RELEASED.
 *
 * Tenets (combolite CLAUDE.md): EFFICIENCY -- stdlib-only (POSIX pthreads), one small
 * heap block per future, no retained list (bounded by queue_cap + workers); SPEED --
 * the per-future lock is held only for the tiny completion write and the poll/wait
 * reads, never across a task body; SECURITY -- fail-closed on NULL / misuse / repeat
 * release (never a use-after-free), bounded wait (DoS), result is opaque pass-through
 * (never copied / logged / inspected).
 */
#ifndef COMBOLITE_SERVE_CDBS_FUTURE_H
#define COMBOLITE_SERVE_CDBS_FUTURE_H

#include <stdint.h>

#include "combolite_serve/cdbs_status.h"

#ifdef __cplusplus
extern "C" {
#endif

/* A result-carrying unit of work: fn(arg) runs on a worker thread and yields a
 * result via *result plus a cdbs_status. fn owns arg's lifetime; the returned result
 * pointer is caller-owned PASS-THROUGH -- the future stores the pointer value only
 * and never copies, frees, or inspects the pointee. fn must not block forever. */
typedef cdbs_status (*cdbs_task_fn)(void *arg, void **result);

/* Opaque completion handle. */
typedef struct cdbs_future cdbs_future;

/* Non-blocking completion check. Writes *done = 0 (not yet complete) or 1 (complete).
 * When done == 1 and the optional job_status / result pointers are non-NULL, they
 * receive the task's status and result. When done == 0 they are left untouched --
 * reading a result before done == 1 is forbidden by contract. Returns
 * CDBS_E_INVALID_ARG if f or done is NULL. Never waits, never sleeps. */
cdbs_status cdbs_future_poll(cdbs_future *f, int *done, cdbs_status *job_status,
                            void **result);

/* The ONLY waiting call, and it is BOUNDED by timeout_ns (a relative nanosecond
 * budget). Waits until the future completes or the deadline elapses, then reports
 * *done / job_status / result exactly like cdbs_future_poll. timeout_ns == 0 performs
 * a single non-blocking check; timeout_ns < 0 returns CDBS_E_INVALID_ARG (no infinite
 * wait is ever permitted). Returns CDBS_E_INVALID_ARG if f or done is NULL. Returns
 * CDBS_OK on both completion and timeout -- disambiguate via *done. */
cdbs_status cdbs_future_wait(cdbs_future *f, int64_t timeout_ns, int *done,
                            cdbs_status *job_status, void **result);

/* Releases the caller's reference to the future. Call exactly once, after observing
 * completion (or to abandon a still-pending future -- the pool keeps it alive until
 * the worker drives it terminal). Returns CDBS_E_INVALID_ARG on NULL or a detected
 * repeat release of a still-live block (fail-closed guard; never a double-free).
 * Frees only the control block -- never arg or result. */
cdbs_status cdbs_future_release(cdbs_future *f);

#ifdef __cplusplus
}
#endif

#endif /* COMBOLITE_SERVE_CDBS_FUTURE_H */
