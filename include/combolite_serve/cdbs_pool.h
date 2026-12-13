/* combolite-serve: worker pool (ADR-0010 slice SV1).
 *
 * A fixed-size pool of stdlib (C11 <threads.h>) worker threads draining a
 * BOUNDED job queue. This is the concurrency infrastructure for the async
 * serving layer above the embeddable combolite-core: parallelism lives here, the
 * core stays single-threaded and is never linked with threads. SV1 provides the
 * pool + a synchronous submit; the non-blocking completion API (SV2) and the
 * per-worker core-session binding (needs cdb_db.h promoted to a public header)
 * build on it.
 *
 * Tenets (combolite CLAUDE.md): EFFICIENCY -- bounded queue, no unbounded growth,
 * stdlib-only, one small heap allocation at create; SPEED -- lock-held only to
 * hand a job across, never across the job body; SECURITY -- fail-closed on a full
 * or shutting-down pool, graceful drain on shutdown (no job silently dropped, no
 * worker leaked).
 */
#ifndef COMBOLITE_SERVE_CDBS_POOL_H
#define COMBOLITE_SERVE_CDBS_POOL_H

#include <stddef.h>

#include "combolite_serve/cdbs_future.h" /* cdbs_future, cdbs_task_fn (SV2) */
#include "combolite_serve/cdbs_status.h" /* cdbs_status (shared leaf header) */

#ifdef __cplusplus
extern "C" {
#endif

/* A unit of work: fn(arg) runs on a worker thread. fn must not block forever and
 * owns the lifetime of whatever arg points at. */
typedef void (*cdbs_job_fn)(void *arg);

/* Opaque pool handle. */
typedef struct cdbs_pool cdbs_pool;

/* Creates a pool of `workers` threads draining a queue of at most `queue_cap`
 * pending jobs. CDBS_E_INVALID_ARG if out is NULL, workers is 0, or queue_cap is
 * 0; CDBS_E_NOMEM on an allocation / thread-primitive failure (fully cleaned up,
 * *out left NULL). On success *out owns one heap allocation freed by
 * cdbs_pool_shutdown. */
cdbs_status cdbs_pool_create(cdbs_pool **out, unsigned workers, size_t queue_cap);

/* Submits fn(arg). Blocks while the queue is full until space appears (or the
 * pool shuts down). CDBS_E_SHUTDOWN if shutdown has begun (fail closed -- the job
 * is NOT queued); CDBS_E_INVALID_ARG if p or fn is NULL. */
cdbs_status cdbs_pool_submit(cdbs_pool *p, cdbs_job_fn fn, void *arg);

/* As cdbs_pool_submit but never blocks: CDBS_E_AGAIN if the queue is full. */
cdbs_status cdbs_pool_try_submit(cdbs_pool *p, cdbs_job_fn fn, void *arg);

/* Non-blocking async submit (SV2): enqueues the result-carrying task fn(arg) and
 * publishes a completion future WITHOUT blocking the caller's thread. On CDBS_OK,
 * *out receives a future the caller must eventually cdbs_future_release. On any error
 * nothing is queued and *out is left NULL:
 *   CDBS_OK            -> future published in *out
 *   CDBS_E_AGAIN       -> bounded queue full (it does NOT wait for a slot)
 *   CDBS_E_SHUTDOWN    -> shutdown has begun (fail closed -- task NOT queued)
 *   CDBS_E_INVALID_ARG -> p, fn, or out is NULL
 *   CDBS_E_NOMEM       -> future allocation / thread-primitive init failed
 * Never blocks, never sleeps; takes the pool lock only for a bounded critical section
 * (the future is allocated before the lock is taken). */
cdbs_status cdbs_pool_submit_async(cdbs_pool *p, cdbs_task_fn fn, void *arg,
                                   cdbs_future **out);

/* Stops accepting new jobs, lets the workers DRAIN every already-queued job,
 * joins all workers, and frees the pool. Idempotent-safe to call once; p is
 * invalid afterwards. No queued job is dropped; no worker is leaked. */
void cdbs_pool_shutdown(cdbs_pool *p);

/* The number of worker threads (for tests / introspection). 0 if p is NULL. */
unsigned cdbs_pool_workers(const cdbs_pool *p);

#ifdef __cplusplus
}
#endif

#endif /* COMBOLITE_SERVE_CDBS_POOL_H */
