/* combolite-serve: worker pool implementation (ADR-0010 slices SV1 + SV2).
 *
 * SV1: a fixed pool of stdlib worker threads draining a BOUNDED ring queue; a
 * synchronous submit (blocking) and try_submit (non-blocking). SV2 (ADR-0005) tags
 * each ring slot sync | async and adds cdbs_pool_submit_async, returning a
 * non-blocking completion future that the worker signals when the task returns. SV1
 * sync behavior is byte-for-byte preserved (drain-and-run on shutdown included).
 */
#include "combolite_serve/cdbs_pool.h"

#include <stdlib.h>
#include <pthread.h>

#include "combolite_serve/cdbs_future_internal.h"

/* A ring slot: a sync job (SV1 fn) OR an async task (SV2 task + future). */
typedef struct job {
    int is_async;        /* 0 = sync (fn), 1 = async (task + future) */
    cdbs_job_fn fn;      /* sync path (SV1, unchanged) */
    cdbs_task_fn task;   /* async path (SV2) */
    void *arg;
    cdbs_future *future; /* async only */
} job;

struct cdbs_pool {
    pthread_mutex_t lock;
    pthread_cond_t not_empty; /* signalled when a job is enqueued or shutdown begins */
    pthread_cond_t not_full;  /* signalled when a job is dequeued or shutdown begins */

    job *ring;       /* bounded ring buffer, cap entries */
    size_t cap;
    size_t head;     /* next dequeue slot */
    size_t count;    /* queued jobs */

    int shutting_down; /* set once; submit then fails closed, workers drain+exit */

    pthread_t *threads;
    unsigned nthreads;
    unsigned started; /* how many threads were actually created (for cleanup) */
};

/* Worker loop: take the oldest slot under the lock (capturing shutting_down at
 * dequeue), run it OUTSIDE the lock, and exit only once shutdown has begun AND the
 * queue is drained. A sync job always runs (SV1 drain-and-run). An async task runs
 * only if shutdown had not begun at its dequeue; otherwise it is fail-closed with
 * CDBS_E_SHUTDOWN (ADR-0005). Either way the future is driven terminal. */
static void *cdbs_pool_worker_main(void *v)
{
    cdbs_pool *p = (cdbs_pool *)v;
    for (;;) {
        job j;
        int sd;
        pthread_mutex_lock(&p->lock);
        while (p->count == 0 && !p->shutting_down)
            pthread_cond_wait(&p->not_empty, &p->lock);
        if (p->count == 0 && p->shutting_down) {
            pthread_mutex_unlock(&p->lock);
            return NULL; /* drained */
        }
        j = p->ring[p->head];
        p->head = (p->head + 1u) % p->cap;
        p->count--;
        sd = p->shutting_down;
        pthread_cond_signal(&p->not_full);
        pthread_mutex_unlock(&p->lock);

        if (!j.is_async) {
            j.fn(j.arg); /* sync job: run (SV1), never under the lock */
        } else if (sd) {
            cdbs__future_failclose(j.future); /* queued async during shutdown */
        } else {
            void *result = NULL;
            cdbs_status st = j.task(j.arg, &result); /* never under the lock */
            cdbs__future_complete(j.future, st, result);
        }
    }
}

cdbs_status cdbs_pool_create(cdbs_pool **out, unsigned workers, size_t queue_cap)
{
    cdbs_pool *p;
    unsigned i;

    if (out == NULL || workers == 0u || queue_cap == 0u)
        return CDBS_E_INVALID_ARG;
    *out = NULL;

    p = (cdbs_pool *)calloc(1, sizeof *p);
    if (p == NULL)
        return CDBS_E_NOMEM;
    p->ring = (job *)calloc(queue_cap, sizeof *p->ring);
    p->threads = (pthread_t *)calloc(workers, sizeof *p->threads);
    if (p->ring == NULL || p->threads == NULL)
        goto nomem;
    p->cap = queue_cap;
    p->nthreads = workers;

    if (pthread_mutex_init(&p->lock, NULL) != 0)
        goto nomem_pre_mtx;
    if (pthread_cond_init(&p->not_empty, NULL) != 0)
        goto nomem_pre_ne;
    if (pthread_cond_init(&p->not_full, NULL) != 0)
        goto nomem_pre_nf;

    for (i = 0; i < workers; i++) {
        if (pthread_create(&p->threads[i], NULL, cdbs_pool_worker_main, p) != 0) {
            /* Shut down the threads started so far, then clean up. */
            pthread_mutex_lock(&p->lock);
            p->shutting_down = 1;
            pthread_cond_broadcast(&p->not_empty);
            pthread_mutex_unlock(&p->lock);
            {
                unsigned k;
                for (k = 0; k < i; k++)
                    pthread_join(p->threads[k], NULL);
            }
            pthread_cond_destroy(&p->not_full);
            pthread_cond_destroy(&p->not_empty);
            pthread_mutex_destroy(&p->lock);
            free(p->threads);
            free(p->ring);
            free(p);
            return CDBS_E_NOMEM;
        }
        p->started++;
    }

    *out = p;
    return CDBS_OK;

nomem_pre_nf:
    pthread_cond_destroy(&p->not_empty);
nomem_pre_ne:
    pthread_mutex_destroy(&p->lock);
nomem_pre_mtx:
nomem:
    free(p->threads);
    free(p->ring);
    free(p);
    return CDBS_E_NOMEM;
}

static cdbs_status submit_impl(cdbs_pool *p, cdbs_job_fn fn, void *arg, int blocking)
{
    size_t tail;
    if (p == NULL || fn == NULL)
        return CDBS_E_INVALID_ARG;

    pthread_mutex_lock(&p->lock);
    if (p->shutting_down) {
        pthread_mutex_unlock(&p->lock);
        return CDBS_E_SHUTDOWN; /* fail closed: never queue after shutdown */
    }
    while (p->count == p->cap && !p->shutting_down) {
        if (!blocking) {
            pthread_mutex_unlock(&p->lock);
            return CDBS_E_AGAIN;
        }
        pthread_cond_wait(&p->not_full, &p->lock);
    }
    if (p->shutting_down) { /* woke because of shutdown, not space */
        pthread_mutex_unlock(&p->lock);
        return CDBS_E_SHUTDOWN;
    }
    tail = (p->head + p->count) % p->cap;
    p->ring[tail].is_async = 0;
    p->ring[tail].fn = fn;
    p->ring[tail].task = NULL;
    p->ring[tail].arg = arg;
    p->ring[tail].future = NULL;
    p->count++;
    pthread_cond_signal(&p->not_empty);
    pthread_mutex_unlock(&p->lock);
    return CDBS_OK;
}

cdbs_status cdbs_pool_submit(cdbs_pool *p, cdbs_job_fn fn, void *arg)
{
    return submit_impl(p, fn, arg, 1);
}

cdbs_status cdbs_pool_try_submit(cdbs_pool *p, cdbs_job_fn fn, void *arg)
{
    return submit_impl(p, fn, arg, 0);
}

cdbs_status cdbs_pool_submit_async(cdbs_pool *p, cdbs_task_fn fn, void *arg,
                                   cdbs_future **out)
{
    cdbs_future *f;
    cdbs_status rc;
    size_t tail;

    if (p == NULL || fn == NULL || out == NULL)
        return CDBS_E_INVALID_ARG;
    *out = NULL;

    /* Allocate the future BEFORE taking the pool lock (SPEED tenet: no alloc under
     * the lock) and so the non-blocking contract holds. */
    rc = cdbs__future_create(&f);
    if (rc != CDBS_OK)
        return rc;

    pthread_mutex_lock(&p->lock);
    if (p->shutting_down) {
        pthread_mutex_unlock(&p->lock);
        cdbs__future_destroy(f); /* nothing published -- single-owner free */
        return CDBS_E_SHUTDOWN;   /* fail closed: task NOT queued */
    }
    if (p->count == p->cap) {
        pthread_mutex_unlock(&p->lock);
        cdbs__future_destroy(f);
        return CDBS_E_AGAIN; /* non-blocking: never wait for a slot */
    }
    tail = (p->head + p->count) % p->cap;
    p->ring[tail].is_async = 1;
    p->ring[tail].fn = NULL;
    p->ring[tail].task = fn;
    p->ring[tail].arg = arg;
    p->ring[tail].future = f;
    p->count++;
    pthread_cond_signal(&p->not_empty);
    pthread_mutex_unlock(&p->lock);

    *out = f; /* publish: the caller now owns one reference */
    return CDBS_OK;
}

void cdbs_pool_shutdown(cdbs_pool *p)
{
    unsigned i;
    if (p == NULL)
        return;
    pthread_mutex_lock(&p->lock);
    p->shutting_down = 1;
    pthread_cond_broadcast(&p->not_empty); /* wake idle workers so they can drain+exit */
    pthread_cond_broadcast(&p->not_full);  /* wake any blocked submitters -> CDBS_E_SHUTDOWN */
    pthread_mutex_unlock(&p->lock);

    /* Workers drain the whole queue: every sync job runs, every queued async task is
     * fail-closed, every in-flight async task completes -- so no future is left
     * pending before the joins return (ADR-0005). */
    for (i = 0; i < p->started; i++)
        pthread_join(p->threads[i], NULL);

    pthread_cond_destroy(&p->not_full);
    pthread_cond_destroy(&p->not_empty);
    pthread_mutex_destroy(&p->lock);
    free(p->threads);
    free(p->ring);
    free(p);
}

unsigned cdbs_pool_workers(const cdbs_pool *p)
{
    return p == NULL ? 0u : p->nthreads;
}
