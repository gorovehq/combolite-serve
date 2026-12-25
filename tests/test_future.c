/* combolite-serve: SV2 completion-API tests (ADR-0010 slice SV2 / ADR-0014 M0).
 *
 * Deterministic + adversarial (concurrent state -> the standing requirement): fan-out
 * with per-future results, non-blocking submit/poll, bounded wait (no hang), the
 * fail-closed surface (full queue, shutdown, NULL/misuse), shutdown drives every
 * future terminal (no stranded future), and the guarded double-release. Timing is
 * controlled with atomic gates (never sleeps), so results and statuses are
 * reproducible. Plain C + <stdatomic.h> -- no test framework (Efficiency tenet).
 *
 * Red->green lever: building cdbs_future.c with -DCDBS_SV2_NO_COMPLETE_SIGNAL drops
 * the completion latch, so test_poll_before_and_after and test_wait_bounded_timeout
 * go RED (the completion signal is proven load-bearing, not vacuously green).
 */
#include "combolite_serve/cdbs_future.h"
#include "combolite_serve/cdbs_pool.h"

#include <assert.h>
#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <pthread.h>
#include <sched.h>

/* A generous but BOUNDED wait budget for tasks we expect to complete promptly. */
#define WAIT_GENEROUS_NS ((int64_t)5 * 1000 * 1000 * 1000) /* 5 s */

/* ---- tasks ---------------------------------------------------------------- */

/* Doubles the small integer passed via arg; delivers it as a heap result the caller
 * frees. Deterministic status OK. */
static cdbs_status task_double(void *arg, void **result)
{
    int *out = (int *)malloc(sizeof *out);
    if (out == NULL)
        return CDBS_E_NOMEM;
    *out = (int)(intptr_t)arg * 2;
    *result = out;
    return CDBS_OK;
}

/* A no-op task: no result, status OK. */
static cdbs_status task_noop(void *arg, void **result)
{
    (void)arg;
    *result = NULL;
    return CDBS_OK;
}

/* A task gated by an atomic flag so completion timing is caller-controlled (no
 * sleeps). It announces it is running via g_started, then spins on g_gate. */
static atomic_int g_gate;
static atomic_int g_started;

static cdbs_status task_gated(void *arg, void **result)
{
    (void)arg;
    atomic_store_explicit(&g_started, 1, memory_order_release);
    while (atomic_load_explicit(&g_gate, memory_order_acquire) == 0)
        sched_yield();
    *result = NULL;
    return CDBS_OK;
}

static void reset_gate(void)
{
    atomic_store(&g_gate, 0);
    atomic_store(&g_started, 0);
}

/* ---- AC1: lifecycle + explicit release ------------------------------------ */

static void test_future_lifecycle_release(void)
{
    cdbs_pool *p = NULL;
    cdbs_future *f = NULL;
    int done = 0;
    cdbs_status st = CDBS_E_INVALID_ARG;

    assert(cdbs_pool_create(&p, 1u, 4u) == CDBS_OK);
    assert(cdbs_pool_submit_async(p, task_noop, NULL, &f) == CDBS_OK);
    assert(f != NULL);
    assert(cdbs_future_wait(f, WAIT_GENEROUS_NS, &done, &st, NULL) == CDBS_OK);
    assert(done == 1);
    assert(st == CDBS_OK);
    assert(cdbs_future_release(f) == CDBS_OK);
    assert(cdbs_future_release(NULL) == CDBS_E_INVALID_ARG);
    cdbs_pool_shutdown(p);
    printf("test_future_lifecycle_release: PASS\n");
}

/* ---- AC2: result-carrying task -------------------------------------------- */

static void test_task_delivers_result(void)
{
    cdbs_pool *p = NULL;
    cdbs_future *f = NULL;
    int done = 0;
    cdbs_status st = CDBS_E_INVALID_ARG;
    void *result = NULL;

    assert(cdbs_pool_create(&p, 1u, 4u) == CDBS_OK);
    assert(cdbs_pool_submit_async(p, task_double, (void *)(intptr_t)21, &f) == CDBS_OK);
    assert(cdbs_future_wait(f, WAIT_GENEROUS_NS, &done, &st, &result) == CDBS_OK);
    assert(done == 1);
    assert(st == CDBS_OK);
    assert(result != NULL);
    assert(*(int *)result == 42);
    free(result);
    assert(cdbs_future_release(f) == CDBS_OK);
    cdbs_pool_shutdown(p);
    printf("test_task_delivers_result: PASS\n");
}

/* ---- AC6: fan-out --------------------------------------------------------- */

static void test_async_fanout(void)
{
    enum { N = 200 };
    cdbs_pool *p = NULL;
    cdbs_future *fs[N];
    int i;

    assert(cdbs_pool_create(&p, 4u, 256u) == CDBS_OK);
    for (i = 0; i < N; i++) {
        fs[i] = NULL;
        assert(cdbs_pool_submit_async(p, task_double, (void *)(intptr_t)i, &fs[i]) ==
               CDBS_OK);
        assert(fs[i] != NULL);
    }
    for (i = 0; i < N; i++) {
        int done = 0;
        cdbs_status st = CDBS_E_INVALID_ARG;
        void *result = NULL;
        assert(cdbs_future_wait(fs[i], WAIT_GENEROUS_NS, &done, &st, &result) == CDBS_OK);
        assert(done == 1);
        assert(st == CDBS_OK);
        assert(result != NULL);
        assert(*(int *)result == i * 2);
        free(result);
        assert(cdbs_future_release(fs[i]) == CDBS_OK);
    }
    cdbs_pool_shutdown(p);
    printf("test_async_fanout: PASS\n");
}

/* ---- AC4 + AC10: poll before/after completion ----------------------------- */

static void test_poll_before_and_after(void)
{
    cdbs_pool *p = NULL;
    cdbs_future *f = NULL;
    int done = -1;
    cdbs_status st = CDBS_E_INVALID_ARG;

    reset_gate();
    assert(cdbs_pool_create(&p, 1u, 4u) == CDBS_OK);
    assert(cdbs_pool_submit_async(p, task_gated, NULL, &f) == CDBS_OK);

    /* Before completion: poll is non-blocking and reports not-done. */
    assert(cdbs_future_poll(f, &done, NULL, NULL) == CDBS_OK);
    assert(done == 0);

    /* Release the gate; the worker completes the task -> the latch flips. */
    atomic_store_explicit(&g_gate, 1, memory_order_release);
    assert(cdbs_future_wait(f, WAIT_GENEROUS_NS, &done, &st, NULL) == CDBS_OK);
    assert(done == 1); /* RED without the completion signal (AC10 lever) */
    assert(st == CDBS_OK);

    /* Poll is a repeatable pure read. */
    done = -1;
    assert(cdbs_future_poll(f, &done, NULL, NULL) == CDBS_OK);
    assert(done == 1);

    assert(cdbs_future_release(f) == CDBS_OK);
    cdbs_pool_shutdown(p);
    printf("test_poll_before_and_after: PASS\n");
}

/* ---- AC5 + AC10: bounded wait --------------------------------------------- */

static void test_wait_bounded_timeout(void)
{
    cdbs_pool *p = NULL;
    cdbs_future *f = NULL;
    int done = -1;
    cdbs_status st = CDBS_E_INVALID_ARG;

    reset_gate();
    assert(cdbs_pool_create(&p, 1u, 4u) == CDBS_OK);
    assert(cdbs_pool_submit_async(p, task_gated, NULL, &f) == CDBS_OK);

    /* A short wait on an unfinished task returns (does NOT hang) with done == 0. */
    assert(cdbs_future_wait(f, (int64_t)10 * 1000 * 1000, &done, NULL, NULL) == CDBS_OK);
    assert(done == 0);

    /* After the task completes, wait returns at once with done == 1. */
    atomic_store_explicit(&g_gate, 1, memory_order_release);
    done = -1;
    assert(cdbs_future_wait(f, WAIT_GENEROUS_NS, &done, &st, NULL) == CDBS_OK);
    assert(done == 1); /* RED without the completion signal (AC10 lever) */
    assert(st == CDBS_OK);

    assert(cdbs_future_release(f) == CDBS_OK);
    cdbs_pool_shutdown(p);
    printf("test_wait_bounded_timeout: PASS\n");
}

/* ---- AC7: submit + poll never block --------------------------------------- */

static void test_submit_poll_nonblocking(void)
{
    cdbs_pool *p = NULL;
    cdbs_future *f = NULL;
    int done = -1;

    reset_gate();
    assert(cdbs_pool_create(&p, 1u, 4u) == CDBS_OK);

    /* submit_async returns immediately even while the single worker is occupied. */
    assert(cdbs_pool_submit_async(p, task_gated, NULL, &f) == CDBS_OK);
    assert(f != NULL);

    /* poll returns immediately, reporting not-done. */
    assert(cdbs_future_poll(f, &done, NULL, NULL) == CDBS_OK);
    assert(done == 0);

    atomic_store_explicit(&g_gate, 1, memory_order_release);
    assert(cdbs_future_wait(f, WAIT_GENEROUS_NS, &done, NULL, NULL) == CDBS_OK);
    assert(done == 1);
    assert(cdbs_future_release(f) == CDBS_OK);
    cdbs_pool_shutdown(p);
    printf("test_submit_poll_nonblocking: PASS\n");
}

/* ---- AC3: fail-closed on a full bounded queue + NULL args ------------------ */

static void test_submit_async_failclosed(void)
{
    cdbs_pool *p = NULL;
    cdbs_future *f0 = NULL, *f1 = NULL, *f2 = NULL, *fx = NULL;

    reset_gate();
    assert(cdbs_pool_create(&p, 1u, 2u) == CDBS_OK); /* 1 worker, cap 2 */

    /* NULL args fail closed, no future created. */
    assert(cdbs_pool_submit_async(NULL, task_noop, NULL, &fx) == CDBS_E_INVALID_ARG);
    assert(fx == NULL);
    assert(cdbs_pool_submit_async(p, NULL, NULL, &fx) == CDBS_E_INVALID_ARG);
    assert(fx == NULL);
    assert(cdbs_pool_submit_async(p, task_noop, NULL, NULL) == CDBS_E_INVALID_ARG);

    /* Occupy the single worker with a gated task, then fill the queue (cap 2). */
    assert(cdbs_pool_submit_async(p, task_gated, NULL, &f0) == CDBS_OK);
    while (atomic_load_explicit(&g_started, memory_order_acquire) == 0)
        sched_yield(); /* f0 is now in-flight and blocked */
    assert(cdbs_pool_submit_async(p, task_noop, NULL, &f1) == CDBS_OK);
    assert(cdbs_pool_submit_async(p, task_noop, NULL, &f2) == CDBS_OK);

    /* The queue is full: the next async submit fails closed, no future published. */
    fx = NULL;
    assert(cdbs_pool_submit_async(p, task_noop, NULL, &fx) == CDBS_E_AGAIN);
    assert(fx == NULL);

    atomic_store_explicit(&g_gate, 1, memory_order_release); /* drain */
    assert(cdbs_future_release(f0) == CDBS_OK);
    assert(cdbs_future_release(f1) == CDBS_OK);
    assert(cdbs_future_release(f2) == CDBS_OK);
    cdbs_pool_shutdown(p);
    printf("test_submit_async_failclosed: PASS\n");
}

/* ---- AC3: fail-closed after shutdown has begun ---------------------------- */

static void *shutdown_thread(void *arg)
{
    cdbs_pool_shutdown((cdbs_pool *)arg); /* frees the pool on return */
    return NULL;
}

static void test_submit_after_shutdown(void)
{
    cdbs_pool *p = NULL;
    cdbs_future *f0 = NULL;
    pthread_t t;

    reset_gate();
    assert(cdbs_pool_create(&p, 1u, 32u) == CDBS_OK);

    /* Gate the single worker so shutdown's join blocks: the shutting_down flag is set
     * and sticky while the pool is still alive, giving a deterministic window. */
    assert(cdbs_pool_submit_async(p, task_gated, NULL, &f0) == CDBS_OK);
    while (atomic_load_explicit(&g_started, memory_order_acquire) == 0)
        sched_yield();
    assert(pthread_create(&t, NULL, shutdown_thread, p) == 0);

    /* Spin until submit observes the shutdown flag (guaranteed: the shutdown thread
     * sets it before joining, and it never clears). Interim OK submits are released;
     * the drain will fail-close them. No sleeps. */
    for (;;) {
        cdbs_future *probe = NULL;
        cdbs_status s = cdbs_pool_submit_async(p, task_noop, NULL, &probe);
        if (s == CDBS_E_SHUTDOWN) {
            assert(probe == NULL); /* fail closed: nothing published */
            break;
        }
        if (s == CDBS_OK)
            assert(cdbs_future_release(probe) == CDBS_OK);
        /* s == CDBS_E_AGAIN -> queue momentarily full; retry. */
        sched_yield();
    }

    atomic_store_explicit(&g_gate, 1, memory_order_release); /* unblock -> join finishes */
    assert(pthread_join(t, NULL) == 0);
    assert(cdbs_future_release(f0) == CDBS_OK); /* f0 completed; drop caller ref */
    printf("test_submit_after_shutdown: PASS\n");
}

/* ---- AC8: shutdown drives every future terminal (no stranded future) ------- */

static void test_shutdown_completes_all_futures(void)
{
    enum { Q = 5 };
    cdbs_pool *p = NULL;
    cdbs_future *fg = NULL;
    cdbs_future *fs[Q];
    pthread_t t;
    int i;
    int done = 0;
    cdbs_status st = CDBS_E_INVALID_ARG;

    reset_gate();
    assert(cdbs_pool_create(&p, 1u, 64u) == CDBS_OK);

    /* An in-flight gated task (will COMPLETE with its real OK status)... */
    assert(cdbs_pool_submit_async(p, task_gated, NULL, &fg) == CDBS_OK);
    while (atomic_load_explicit(&g_started, memory_order_acquire) == 0)
        sched_yield();
    /* ...plus Q queued tasks behind it that cannot run while the worker is gated. */
    for (i = 0; i < Q; i++) {
        fs[i] = NULL;
        assert(cdbs_pool_submit_async(p, task_noop, NULL, &fs[i]) == CDBS_OK);
    }

    assert(pthread_create(&t, NULL, shutdown_thread, p) == 0);

    /* Confirm the shutdown flag is committed (so the queued tasks are guaranteed to
     * be fail-closed, not run) BEFORE releasing the gate. */
    for (;;) {
        cdbs_future *probe = NULL;
        cdbs_status s = cdbs_pool_submit_async(p, task_noop, NULL, &probe);
        if (s == CDBS_E_SHUTDOWN)
            break;
        if (s == CDBS_OK)
            assert(cdbs_future_release(probe) == CDBS_OK);
        sched_yield();
    }

    atomic_store_explicit(&g_gate, 1, memory_order_release);
    assert(pthread_join(t, NULL) == 0); /* pool fully drained + freed */

    /* Every future is terminal: none left pending (no stranded future). The in-flight
     * gated task completed OK; the queued tasks were fail-closed with E_SHUTDOWN. */
    assert(cdbs_future_poll(fg, &done, &st, NULL) == CDBS_OK);
    assert(done == 1);
    assert(st == CDBS_OK);
    assert(cdbs_future_release(fg) == CDBS_OK);
    for (i = 0; i < Q; i++) {
        done = 0;
        st = CDBS_OK;
        assert(cdbs_future_poll(fs[i], &done, &st, NULL) == CDBS_OK);
        assert(done == 1); /* terminal */
        assert(st == CDBS_E_SHUTDOWN); /* queued-but-unstarted -> fail closed */
        assert(cdbs_future_release(fs[i]) == CDBS_OK);
    }
    printf("test_shutdown_completes_all_futures: PASS\n");
}

/* ---- AC9: guarded double-release (in-flight ordering) --------------------- */

static void test_double_release_guarded(void)
{
    cdbs_pool *p = NULL;
    cdbs_future *f = NULL;

    reset_gate();
    assert(cdbs_pool_create(&p, 1u, 4u) == CDBS_OK);
    assert(cdbs_pool_submit_async(p, task_gated, NULL, &f) == CDBS_OK);
    while (atomic_load_explicit(&g_started, memory_order_acquire) == 0)
        sched_yield(); /* f is in-flight, not yet complete */

    /* Release the caller ref while the pool ref still holds the block alive. A second
     * release is rejected fail-closed -- never a double-free (ASan clean). */
    assert(cdbs_future_release(f) == CDBS_OK);
    assert(cdbs_future_release(f) == CDBS_E_INVALID_ARG);

    atomic_store_explicit(&g_gate, 1, memory_order_release); /* worker frees via pool ref */
    cdbs_pool_shutdown(p);
    printf("test_double_release_guarded: PASS\n");
}

/* ---- poll / wait argument validation -------------------------------------- */

static void test_poll_wait_invalid_args(void)
{
    cdbs_pool *p = NULL;
    cdbs_future *f = NULL;
    int done = 0;

    assert(cdbs_future_poll(NULL, &done, NULL, NULL) == CDBS_E_INVALID_ARG);
    assert(cdbs_future_wait(NULL, 0, &done, NULL, NULL) == CDBS_E_INVALID_ARG);

    assert(cdbs_pool_create(&p, 1u, 4u) == CDBS_OK);
    assert(cdbs_pool_submit_async(p, task_noop, NULL, &f) == CDBS_OK);
    assert(cdbs_future_wait(f, WAIT_GENEROUS_NS, &done, NULL, NULL) == CDBS_OK);
    assert(done == 1);

    assert(cdbs_future_poll(f, NULL, NULL, NULL) == CDBS_E_INVALID_ARG);  /* done NULL */
    assert(cdbs_future_wait(f, 0, NULL, NULL, NULL) == CDBS_E_INVALID_ARG); /* done NULL */
    assert(cdbs_future_wait(f, -1, &done, NULL, NULL) == CDBS_E_INVALID_ARG); /* no infinite wait */

    assert(cdbs_future_release(f) == CDBS_OK);
    cdbs_pool_shutdown(p);
    printf("test_poll_wait_invalid_args: PASS\n");
}

int main(void)
{
    test_future_lifecycle_release();
    test_task_delivers_result();
    test_async_fanout();
    test_poll_before_and_after();
    test_wait_bounded_timeout();
    test_submit_poll_nonblocking();
    test_submit_async_failclosed();
    test_submit_after_shutdown();
    test_shutdown_completes_all_futures();
    test_double_release_guarded();
    test_poll_wait_invalid_args();
    printf("ALL PASS\n");
    return 0;
}
