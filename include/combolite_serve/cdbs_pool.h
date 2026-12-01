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

#ifdef __cplusplus
extern "C" {
#endif

/* Status codes. 0 is success; errors are negative, like combolite-core. */
typedef enum cdbs_status {
    CDBS_OK = 0,
    CDBS_E_INVALID_ARG = -1, /* NULL argument, zero workers, or zero capacity */
    CDBS_E_NOMEM = -2,       /* allocation or thread-primitive creation failed */
    CDBS_E_SHUTDOWN = -3,    /* submit after shutdown began (fail closed) */
    CDBS_E_AGAIN = -4        /* non-blocking submit found the queue full */
} cdbs_status;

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
