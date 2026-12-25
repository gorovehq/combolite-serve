/* combolite-serve: TSan gate preflight (serve#16, ADR-0013).
 *
 * A fail-closed guard that the ThreadSanitizer runtime can actually instrument
 * THIS toolchain's threading BEFORE the data-race gate's verdict is trusted. It
 * exercises the exact pattern the gate depends on: a worker thread's first act is
 * to touch heap allocated by ANOTHER thread (the main thread), under a lock.
 *
 * Why it exists: TSan publishes the parent's shadow state to a child only through
 * its intercepted pthread_create. A threading primitive TSan does not instrument
 * (e.g. C11 thrd_create -- the serve#16 root cause) produces a child whose shadow
 * view of parent-allocated heap is unmapped, so the worker SEGVs at entry. That
 * SEGV reads like nothing (or worse, is mistaken for a data race). This preflight
 * turns that silent/confusing failure into an explicit, explained gate failure:
 *
 *   - Runtime instruments threads correctly  -> exits 0, the gate proceeds.
 *   - Runtime cannot instrument this toolchain -> SEGVs here with the banner below
 *     already flushed, so the operator sees the data-race gate is UNENFORCEABLE
 *     (fix the toolchain / primitive; do NOT ignore), not that there is a race.
 *
 * Registered only in the thread-sanitized build, as a required SETUP FIXTURE for
 * the threaded tests (CMakeLists): if it fails, test_pool / test_future do not run.
 *
 * CDBS_TSAN_PREFLIGHT_CHAOS (red->green lever): builds the worker on C11
 * thrd_create -- the exact primitive TSan does NOT instrument -- so under TSan this
 * preflight SEGVs, proving the guard genuinely goes red when the runtime is blind.
 * OFF by default; the forbidden <threads.h> is compiled only under the lever.
 */
#include <stdio.h>
#include <stdlib.h>

#ifdef CDBS_TSAN_PREFLIGHT_CHAOS
#include <threads.h> /* chaos ONLY: the uninstrumented primitive (serve#16) */
#else
#include <pthread.h>
#endif

/* Heap block allocated by main and handed to the worker: cross-thread heap -- the
 * access TSan must be able to instrument. */
typedef struct {
    int ran;   /* worker sets this: proves it executed */
    long data; /* worker mutates this under the lock */
} shared;

#ifdef CDBS_TSAN_PREFLIGHT_CHAOS
static mtx_t g_mtx;
static int worker(void *v)
{
    shared *s = (shared *)v;
    mtx_lock(&g_mtx);
    s->data += 1; /* cross-thread heap write under the lock */
    s->ran = 1;
    mtx_unlock(&g_mtx);
    return 0;
}
#else
static pthread_mutex_t g_mtx = PTHREAD_MUTEX_INITIALIZER;
static void *worker(void *v)
{
    shared *s = (shared *)v;
    pthread_mutex_lock(&g_mtx);
    s->data += 1; /* cross-thread heap write under the lock */
    s->ran = 1;
    pthread_mutex_unlock(&g_mtx);
    return NULL;
}
#endif

int main(void)
{
    shared *s;

    fprintf(stderr,
            "TSan preflight (serve#16 / ADR-0013): exercising a cross-thread heap "
            "write under a lock with the thread sanitizer active.\n"
            "  A SEGV or race HERE means the TSan runtime cannot instrument this "
            "toolchain's threads -- the data-race gate is UNENFORCEABLE (fix the "
            "toolchain/primitive; do NOT ignore), NOT a real race.\n");
    fflush(stderr); /* flush BEFORE the risky thread work, so a SEGV still shows it */

    s = (shared *)calloc(1, sizeof *s);
    if (s == NULL) {
        fprintf(stderr, "TSan preflight: FAIL -- calloc returned NULL.\n");
        return 2; /* fail closed */
    }

#ifdef CDBS_TSAN_PREFLIGHT_CHAOS
    if (mtx_init(&g_mtx, mtx_plain) != thrd_success) {
        free(s);
        return 2;
    }
    {
        thrd_t t;
        if (thrd_create(&t, worker, s) != thrd_success) {
            mtx_destroy(&g_mtx);
            free(s);
            return 2;
        }
        if (thrd_join(t, NULL) != thrd_success) {
            mtx_destroy(&g_mtx);
            free(s);
            return 2;
        }
    }
    mtx_destroy(&g_mtx);
#else
    {
        pthread_t t;
        if (pthread_create(&t, NULL, worker, s) != 0) {
            free(s);
            return 2;
        }
        if (pthread_join(t, NULL) != 0) {
            free(s);
            return 2;
        }
    }
#endif

    /* Read the worker's cross-thread writes AFTER the join (join = happens-before,
     * so this is race-free and TSan must report zero races). */
    if (s->ran != 1 || s->data != 1) {
        fprintf(stderr, "TSan preflight: FAIL -- worker did not run as expected "
                        "(ran=%d data=%ld).\n", s->ran, s->data);
        free(s);
        return 3; /* fail closed */
    }

    free(s);
    fprintf(stderr, "TSan preflight: OK -- the runtime instruments threads "
                    "correctly; the data-race gate is enforceable.\n");
    return 0;
}
