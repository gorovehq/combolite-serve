/* combolite-serve: src-private future API driven by the pool (ADR-0010 slice SV2).
 *
 * NOT installed. Only cdbs_pool.c (the sole future producer/completer) and
 * cdbs_future.c (the implementation) include it. It exposes the lifecycle hooks the
 * pool/worker drive; the public cdbs_future.h exposes only the caller-facing
 * poll/wait/release. The cdbs_future struct stays private to cdbs_future.c.
 */
#ifndef COMBOLITE_SERVE_CDBS_FUTURE_INTERNAL_H
#define COMBOLITE_SERVE_CDBS_FUTURE_INTERNAL_H

#include "combolite_serve/cdbs_future.h"
#include "combolite_serve/cdbs_status.h"

/* Allocates a future in state CREATED with refcount = 2 (one caller ref, one
 * pool/worker ref). CDBS_E_INVALID_ARG if out is NULL; CDBS_E_NOMEM on an allocation
 * or thread-primitive failure (fully cleaned up, *out left NULL). */
cdbs_status cdbs__future_create(cdbs_future **out);

/* Worker run-path: latches COMPLETE carrying (st, result) exactly once -- writes
 * result + status, sets the done flag, broadcasts the future's condvar (all under the
 * future lock), then drops the pool reference. Called once per future. */
void cdbs__future_complete(cdbs_future *f, cdbs_status st, void *result);

/* Worker shutdown-path: COMPLETE with job_status = CDBS_E_SHUTDOWN, result = NULL
 * (a queued-but-unstarted async task that will not run). Drops the pool reference. */
void cdbs__future_failclose(cdbs_future *f);

/* Pre-publish cleanup: frees a future that was created but never handed out or queued
 * (submit_async hit a full / shut-down pool). Single-owner, no other thread sees it. */
void cdbs__future_destroy(cdbs_future *f);

#endif /* COMBOLITE_SERVE_CDBS_FUTURE_INTERNAL_H */
