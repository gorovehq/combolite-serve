/* combolite-serve: completion handle implementation (ADR-0010 slice SV2). */
#include "combolite_serve/cdbs_future.h"

#include <stdatomic.h>
#include <stdlib.h>
#include <errno.h>
#include <pthread.h>
#include <time.h>

#include "combolite_serve/cdbs_future_internal.h"

/* 1e9 ns per second -- used to split a relative timeout onto an absolute deadline. */
#define CDBS_NS_PER_SEC 1000000000LL

/* The future control block (ADR-0003 FSM, ADR-0002 ownership). All of
 * {done, job_status, result, caller_released} are guarded by `fmtx`; the sole
 * completion writer is the worker, concurrent readers are poll/wait. `refcount` is a
 * dual-reference latch (caller + pool); whoever drops the last reference frees. */
struct cdbs_future {
    pthread_mutex_t fmtx;
    pthread_cond_t fcnd;              /* broadcast once on completion */
    int done;               /* set-once terminal latch; 0 until COMPLETE */
    cdbs_status job_status; /* valid only once done == 1 */
    void *result;           /* caller-owned pass-through; valid only once done == 1 */
    int caller_released;    /* double-release guard (fail-closed, under fmtx) */
    atomic_int refcount;    /* 2 at create: caller ref + pool ref */
};

cdbs_status cdbs__future_create(cdbs_future **out)
{
    cdbs_future *f;

    if (out == NULL)
        return CDBS_E_INVALID_ARG;
    *out = NULL;

    f = (cdbs_future *)calloc(1, sizeof *f);
    if (f == NULL)
        return CDBS_E_NOMEM;

    if (pthread_mutex_init(&f->fmtx, NULL) != 0) {
        free(f);
        return CDBS_E_NOMEM;
    }
    if (pthread_cond_init(&f->fcnd, NULL) != 0) {
        pthread_mutex_destroy(&f->fmtx);
        free(f);
        return CDBS_E_NOMEM;
    }

    f->done = 0;
    f->job_status = CDBS_OK;
    f->result = NULL;
    f->caller_released = 0;
    atomic_init(&f->refcount, 2); /* CREATED: caller ref + pool ref */

    *out = f;
    return CDBS_OK;
}

/* Drop one reference; free the control block on the last drop. A party never touches
 * the block after calling this. */
static void future_drop(cdbs_future *f)
{
    if (atomic_fetch_sub_explicit(&f->refcount, 1, memory_order_acq_rel) == 1) {
        pthread_cond_destroy(&f->fcnd);
        pthread_mutex_destroy(&f->fmtx);
        free(f);
    }
}

void cdbs__future_complete(cdbs_future *f, cdbs_status st, void *result)
{
    if (f == NULL)
        return;

    pthread_mutex_lock(&f->fmtx);
    f->job_status = st;
    f->result = result;
#ifndef CDBS_SV2_NO_COMPLETE_SIGNAL
    /* The completion signal is the load-bearing latch; the red->green behavioral gate
     * (CDBS_SV2_NO_COMPLETE_SIGNAL) skips it to prove the poll/wait tests go red. The
     * pool reference is still dropped below so the red build does not leak. */
    f->done = 1;
    pthread_cond_broadcast(&f->fcnd);
#endif
    pthread_mutex_unlock(&f->fmtx);

    future_drop(f); /* drop the pool reference */
}

void cdbs__future_failclose(cdbs_future *f)
{
    cdbs__future_complete(f, CDBS_E_SHUTDOWN, NULL);
}

void cdbs__future_destroy(cdbs_future *f)
{
    if (f == NULL)
        return;
    pthread_cond_destroy(&f->fcnd);
    pthread_mutex_destroy(&f->fmtx);
    free(f);
}

cdbs_status cdbs_future_poll(cdbs_future *f, int *done, cdbs_status *job_status,
                            void **result)
{
    if (f == NULL || done == NULL)
        return CDBS_E_INVALID_ARG;

    pthread_mutex_lock(&f->fmtx);
    *done = f->done;
    if (f->done) {
        if (job_status != NULL)
            *job_status = f->job_status;
        if (result != NULL)
            *result = f->result;
    }
    pthread_mutex_unlock(&f->fmtx);
    return CDBS_OK;
}

cdbs_status cdbs_future_wait(cdbs_future *f, int64_t timeout_ns, int *done,
                            cdbs_status *job_status, void **result)
{
    if (f == NULL || done == NULL || timeout_ns < 0)
        return CDBS_E_INVALID_ARG; /* fail closed: no infinite wait */

    pthread_mutex_lock(&f->fmtx);
    if (!f->done && timeout_ns > 0) {
        struct timespec deadline;
        int64_t sec, nsec;

        timespec_get(&deadline, TIME_UTC);
        sec = (int64_t)deadline.tv_sec + timeout_ns / CDBS_NS_PER_SEC;
        nsec = (int64_t)deadline.tv_nsec + timeout_ns % CDBS_NS_PER_SEC;
        if (nsec >= CDBS_NS_PER_SEC) {
            nsec -= CDBS_NS_PER_SEC;
            sec += 1;
        }
        deadline.tv_sec = (time_t)sec;
        deadline.tv_nsec = (long)nsec;

        while (!f->done) {
            int r = pthread_cond_timedwait(&f->fcnd, &f->fmtx, &deadline);
            if (r == ETIMEDOUT)
                break; /* bounded: deadline reached */
            if (r != 0)
                break; /* fail closed: stop waiting on a primitive error */
        }
    }
    *done = f->done;
    if (f->done) {
        if (job_status != NULL)
            *job_status = f->job_status;
        if (result != NULL)
            *result = f->result;
    }
    pthread_mutex_unlock(&f->fmtx);
    return CDBS_OK;
}

cdbs_status cdbs_future_release(cdbs_future *f)
{
    if (f == NULL)
        return CDBS_E_INVALID_ARG;

    pthread_mutex_lock(&f->fmtx);
    if (f->caller_released) {
        /* Repeat release of a still-live block: guarded fail-closed, never a second
         * drop / double-free. (The block is alive here because the pool reference is
         * still held -- i.e. the future was released before completion.) */
        pthread_mutex_unlock(&f->fmtx);
        return CDBS_E_INVALID_ARG;
    }
    f->caller_released = 1;
    pthread_mutex_unlock(&f->fmtx);

    future_drop(f); /* drop the caller reference */
    return CDBS_OK;
}
