/* combolite-serve: worker-pool tests (ADR-0010 slice SV1).
 *
 * Deterministic + TSan-clean: every job runs (fan-out), no queued job is dropped
 * on shutdown (drain), the bounded queue fails closed (try_submit -> AGAIN), and
 * bad arguments fail closed. Plain C + <stdatomic.h> -- no test framework, to
 * keep combolite-serve dependency-free (Efficiency tenet). */
#include "combolite_serve/cdbs_pool.h"

#include <assert.h>
#include <stdatomic.h>
#include <stddef.h>
#include <stdio.h>
#include <pthread.h>
#include <sched.h>

static atomic_int g_counter;

static void inc_job(void *arg)
{
    (void)arg;
    atomic_fetch_add_explicit(&g_counter, 1, memory_order_relaxed);
}

/* Every submitted job runs; the final count matches the number submitted. */
static void test_fanout(void)
{
    cdbs_pool *p = NULL;
    int i;
    atomic_store(&g_counter, 0);
    assert(cdbs_pool_create(&p, 4u, 64u) == CDBS_OK);
    assert(cdbs_pool_workers(p) == 4u);
    for (i = 0; i < 1000; i++)
        assert(cdbs_pool_submit(p, inc_job, NULL) == CDBS_OK);
    cdbs_pool_shutdown(p); /* drains + joins */
    assert(atomic_load(&g_counter) == 1000);
    printf("test_fanout: PASS\n");
}

/* Jobs queued but not yet run are all drained by shutdown -- none dropped. */
static void test_drain_on_shutdown(void)
{
    cdbs_pool *p = NULL;
    int i;
    atomic_store(&g_counter, 0);
    /* One slow-ish worker, a big queue: most jobs are still pending at shutdown. */
    assert(cdbs_pool_create(&p, 1u, 1024u) == CDBS_OK);
    for (i = 0; i < 500; i++)
        assert(cdbs_pool_submit(p, inc_job, NULL) == CDBS_OK);
    cdbs_pool_shutdown(p);
    assert(atomic_load(&g_counter) == 500); /* all drained */
    printf("test_drain_on_shutdown: PASS\n");
}

/* A job that blocks until released, so the queue can be filled deterministically. */
static atomic_int g_started;
static atomic_int g_release;

static void gate_job(void *arg)
{
    (void)arg;
    atomic_store(&g_started, 1);
    while (atomic_load_explicit(&g_release, memory_order_acquire) == 0)
        sched_yield();
}

/* A full bounded queue rejects a non-blocking submit with CDBS_E_AGAIN. */
static void test_bounded_try_submit(void)
{
    cdbs_pool *p = NULL;
    atomic_store(&g_started, 0);
    atomic_store(&g_release, 0);
    assert(cdbs_pool_create(&p, 1u, 2u) == CDBS_OK); /* 1 worker, cap 2 */

    /* A occupies the single worker and blocks. */
    assert(cdbs_pool_submit(p, gate_job, NULL) == CDBS_OK);
    while (atomic_load(&g_started) == 0)
        sched_yield(); /* A is now running + blocked */

    /* Fill the queue to capacity (2), then the next try must fail closed. */
    assert(cdbs_pool_try_submit(p, inc_job, NULL) == CDBS_OK);
    assert(cdbs_pool_try_submit(p, inc_job, NULL) == CDBS_OK);
    assert(cdbs_pool_try_submit(p, inc_job, NULL) == CDBS_E_AGAIN);

    atomic_store_explicit(&g_release, 1, memory_order_release); /* let A finish */
    cdbs_pool_shutdown(p);
    printf("test_bounded_try_submit: PASS\n");
}

/* Bad arguments fail closed; shutdown(NULL) is a no-op. */
static void test_invalid_args(void)
{
    cdbs_pool *p = NULL;
    assert(cdbs_pool_create(NULL, 1u, 1u) == CDBS_E_INVALID_ARG);
    assert(cdbs_pool_create(&p, 0u, 1u) == CDBS_E_INVALID_ARG);
    assert(p == NULL);
    assert(cdbs_pool_create(&p, 1u, 0u) == CDBS_E_INVALID_ARG);
    assert(p == NULL);
    assert(cdbs_pool_submit(NULL, inc_job, NULL) == CDBS_E_INVALID_ARG);
    assert(cdbs_pool_workers(NULL) == 0u);
    cdbs_pool_shutdown(NULL);

    /* A live pool rejects a NULL job function. */
    assert(cdbs_pool_create(&p, 2u, 8u) == CDBS_OK);
    assert(cdbs_pool_submit(p, NULL, NULL) == CDBS_E_INVALID_ARG);
    cdbs_pool_shutdown(p);
    printf("test_invalid_args: PASS\n");
}

int main(void)
{
    test_fanout();
    test_drain_on_shutdown();
    test_bounded_try_submit();
    test_invalid_args();
    printf("ALL PASS\n");
    return 0;
}
