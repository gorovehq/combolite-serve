/* Adversarial C unit test for the vector model over the C ABI (ABI 0.7, issue
 * #40) -- ctest, ASan+UBSan. A writable non-document model, so the suite covers
 * both directions and the write trust boundary:
 *   - write: create an f32 collection, insert vectors (transactional), delete;
 *   - read: k-NN search (nearest first, under the base measure) and a whole-store
 *     live scan (scan_next) with an `after` cursor;
 *   - fail-closed battery: NULL/empty/over-long name, zero/over-bound dims, bad
 *     measure, zero/over-bound k, shape mismatch, unknown collection, NULL outs;
 *   - a red->green chaos lever.
 *
 * House style (matches tests/test_abi.c / test_graph.c): plain C, no framework,
 * deterministic + hermetic (a private per-run temp dir, fixed literals),
 * caller-owned bounded buffers, fail-closed. The temp dir is removed. Drives only
 * the public port -- no white-box core.
 *
 * red->green (ADR-0011 gate): build with -DCDBS_VEC_CHAOS and the test SKIPS the
 * delete, so the "two vectors remain after delete" assertion FAILS -- proving that
 * assertion observes the removal. OFF (default) = green. The lever is test-local;
 * the ABI and the pinned core are untouched.
 */
#define _XOPEN_SOURCE 700

#include <ftw.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "combolite_serve/cdbs_abi.h"

static int g_failures = 0;

static void check(int cond, const char *what)
{
    if (!cond) {
        fprintf(stderr, "test_vector: FAIL: %s\n", what);
        g_failures++;
    }
}

/* ---------------------------------------------------------- temp-dir harness */
static int rm_entry(const char *path, const struct stat *sb, int type, struct FTW *ftw)
{
    (void)sb;
    (void)type;
    (void)ftw;
    return remove(path);
}

static void rmtree(const char *dir)
{
    if (nftw(dir, rm_entry, 8, FTW_DEPTH | FTW_PHYS) != 0)
        fprintf(stderr, "test_vector: warning: could not fully remove %s\n", dir);
}

static cdbs_store *open_fresh(char *dir_out, size_t dir_cap, char *base_out, size_t base_cap)
{
    const char *tmp = getenv("TMPDIR");
    char tmpl[256];
    char *dir;
    cdbs_store *s = NULL;

    if (tmp == NULL || tmp[0] == '\0')
        tmp = "/tmp";
    (void)snprintf(tmpl, sizeof tmpl, "%s/cdbs_vec_XXXXXX", tmp);
    dir = mkdtemp(tmpl);
    if (dir == NULL) {
        fprintf(stderr, "test_vector: FATAL: mkdtemp failed\n");
        exit(2);
    }
    (void)snprintf(dir_out, dir_cap, "%s", dir);
    (void)snprintf(base_out, base_cap, "%s/db", dir);

    if (cdbs_store_open(&s, base_out, "tenant_a") != CDBS_OK || s == NULL) {
        fprintf(stderr, "test_vector: FATAL: cdbs_store_open failed in setup\n");
        rmtree(dir);
        exit(2);
    }
    return s;
}

/* Count the LIVE vectors in `vstore` via the one-at-a-time scan_next cursor. */
static int scan_count(cdbs_store *s, uint64_t vstore)
{
    uint64_t after = 0;
    uint64_t entry = 0;
    int done = 0;
    int n = 0;

    for (;;) {
        cdbs_status rc = cdbs_vec_scan_next(s, vstore, after, &entry, &done);
        check(rc == CDBS_OK, "scan_next OK");
        if (rc != CDBS_OK || done)
            break;
        after = entry;
        n++;
        if (n > 64) {
            check(0, "scan_next runaway");
            break;
        }
    }
    return n;
}

static void test_vector_rw_and_failclosed(void)
{
    char dir[300], base[320];
    cdbs_store *s = open_fresh(dir, sizeof dir, base, sizeof base);
    uint64_t vstore = 0;
    uint64_t e0 = 0, e1 = 0, e2 = 0;
    cdbs_vec_hit hits[8];
    uint32_t n = 0;
    cdbs_status rc;

    /* 4-dim f32 collection, cosine base measure. */
    const float v0[4] = {1.0f, 0.0f, 0.0f, 0.0f};
    const float v1[4] = {0.0f, 1.0f, 0.0f, 0.0f};
    const float v2[4] = {0.9f, 0.1f, 0.0f, 0.0f};
    const float q[4] = {1.0f, 0.0f, 0.0f, 0.0f};

    /* -- write ------------------------------------------------------------- */
    rc = cdbs_vec_create(s, "embeddings", 10u, 4u, CDBS_VEC_MEASURE_COSINE, "test-model", 10u, "v1",
                         2u, &vstore);
    check(rc == CDBS_OK, "vec_create OK");
    check(vstore != 0u, "vec_create returns a store id");

    check(cdbs_vec_insert(s, vstore, v0, 4u, &e0) == CDBS_OK, "insert v0");
    check(cdbs_vec_insert(s, vstore, v1, 4u, &e1) == CDBS_OK, "insert v1");
    check(cdbs_vec_insert(s, vstore, v2, 4u, &e2) == CDBS_OK, "insert v2");
    check(e0 != e1 && e1 != e2 && e0 != e2, "insert yields distinct entries");

    /* -- read: scan + search ---------------------------------------------- */
    check(scan_count(s, vstore) == 3, "scan sees three vectors");

    n = 0;
    rc = cdbs_vec_search(s, vstore, q, 4u, 3u, hits, &n);
    check(rc == CDBS_OK, "search OK");
    check(n == 3u, "search returns three hits");
    check(hits[0].entry == e0, "nearest to v0 is v0 (cosine)");
    check(hits[0].distance <= hits[1].distance, "hits ordered by distance");

    /* -- delete (chaos lever skips it) ------------------------------------ */
#ifndef CDBS_VEC_CHAOS
    check(cdbs_vec_delete(s, vstore, e1) == CDBS_OK, "delete e1");
#endif
    check(scan_count(s, vstore) == 2, "two vectors remain after delete");
    check(cdbs_vec_delete(s, vstore, e1) == CDBS_E_NOT_FOUND, "re-delete e1 -> NOT_FOUND");

    n = 0;
    check(cdbs_vec_search(s, vstore, q, 4u, 3u, hits, &n) == CDBS_OK, "search after delete OK");
    check(n == 2u, "search returns two hits after delete");

    /* -- fail-closed battery: create (m/mv = valid model + version) -------- */
#define M "m", 1u, "v", 1u /* a valid model + version, so other args are the probe */
    check(cdbs_vec_create(NULL, "x", 1u, 4u, CDBS_VEC_MEASURE_COSINE, M, &vstore) ==
              CDBS_E_INVALID_ARG,
          "create NULL store");
    check(cdbs_vec_create(s, NULL, 1u, 4u, CDBS_VEC_MEASURE_COSINE, M, &vstore) ==
              CDBS_E_INVALID_ARG,
          "create NULL name");
    check(cdbs_vec_create(s, "x", 0u, 4u, CDBS_VEC_MEASURE_COSINE, M, &vstore) == CDBS_E_INVALID_ARG,
          "create empty name");
    check(cdbs_vec_create(s, "x", 1u, 0u, CDBS_VEC_MEASURE_COSINE, M, &vstore) == CDBS_E_INVALID_ARG,
          "create zero dims");
    check(cdbs_vec_create(s, "x", 1u, CDBS_MAX_VEC_DIMS + 1u, CDBS_VEC_MEASURE_COSINE, M, &vstore) ==
              CDBS_E_TOO_LARGE,
          "create over-bound dims -> TOO_LARGE");
    check(cdbs_vec_create(s, "x", CDBS_MAX_COLLECTION_NAME_LEN + 1u, 4u, CDBS_VEC_MEASURE_COSINE, M,
                          &vstore) == CDBS_E_TOO_LARGE,
          "create over-long name -> TOO_LARGE");
    check(cdbs_vec_create(s, "x", 1u, 4u, 0u, M, &vstore) == CDBS_E_INVALID_ARG,
          "create bad measure (0)");
    check(cdbs_vec_create(s, "x", 1u, 4u, 99u, M, &vstore) == CDBS_E_INVALID_ARG,
          "create bad measure (99)");
    check(cdbs_vec_create(s, "x", 1u, 4u, CDBS_VEC_MEASURE_COSINE, NULL, 1u, "v", 1u, &vstore) ==
              CDBS_E_INVALID_ARG,
          "create NULL model");
    check(cdbs_vec_create(s, "x", 1u, 4u, CDBS_VEC_MEASURE_COSINE, "m", 0u, "v", 1u, &vstore) ==
              CDBS_E_INVALID_ARG,
          "create empty model");
    check(cdbs_vec_create(s, "x", 1u, 4u, CDBS_VEC_MEASURE_COSINE, "m", 1u, NULL, 1u, &vstore) ==
              CDBS_E_INVALID_ARG,
          "create NULL version");
    check(cdbs_vec_create(s, "x", 1u, 4u, CDBS_VEC_MEASURE_COSINE, "m", CDBS_MAX_VEC_MODEL_LEN + 1u,
                          "v", 1u, &vstore) == CDBS_E_TOO_LARGE,
          "create over-long model -> TOO_LARGE");
    check(cdbs_vec_create(s, "x", 1u, 4u, CDBS_VEC_MEASURE_COSINE, M, NULL) == CDBS_E_INVALID_ARG,
          "create NULL out");
#undef M

    /* -- fail-closed battery: insert -------------------------------------- */
    check(cdbs_vec_insert(s, vstore, NULL, 4u, &e0) == CDBS_E_INVALID_ARG, "insert NULL vec");
    check(cdbs_vec_insert(s, vstore, v0, 0u, &e0) == CDBS_E_INVALID_ARG, "insert zero dims");
    check(cdbs_vec_insert(s, vstore, v0, CDBS_MAX_VEC_DIMS + 1u, &e0) == CDBS_E_TOO_LARGE,
          "insert over-bound dims -> TOO_LARGE");
    check(cdbs_vec_insert(s, vstore, v0, 4u, NULL) == CDBS_E_INVALID_ARG, "insert NULL out");
    check(cdbs_vec_insert(s, 999999u, v0, 4u, &e0) == CDBS_E_NOT_FOUND, "insert unknown store");
    {
        const float v3[3] = {1.0f, 0.0f, 0.0f}; /* wrong shape for a dim-4 collection */
        check(cdbs_vec_insert(s, vstore, v3, 3u, &e0) == CDBS_E_INVALID_ARG,
              "insert shape mismatch -> INVALID_ARG");
    }

    /* -- fail-closed battery: search -------------------------------------- */
    check(cdbs_vec_search(s, vstore, NULL, 4u, 3u, hits, &n) == CDBS_E_INVALID_ARG,
          "search NULL query");
    check(cdbs_vec_search(s, vstore, q, 0u, 3u, hits, &n) == CDBS_E_INVALID_ARG, "search zero dims");
    check(cdbs_vec_search(s, vstore, q, 4u, 0u, hits, &n) == CDBS_E_INVALID_ARG, "search zero k");
    check(cdbs_vec_search(s, vstore, q, 4u, CDBS_MAX_VEC_K + 1u, hits, &n) == CDBS_E_TOO_LARGE,
          "search over-bound k -> TOO_LARGE");
    check(cdbs_vec_search(s, vstore, q, 4u, 3u, NULL, &n) == CDBS_E_INVALID_ARG, "search NULL hits");
    check(cdbs_vec_search(s, vstore, q, 4u, 3u, hits, NULL) == CDBS_E_INVALID_ARG, "search NULL n");
    check(cdbs_vec_search(s, 999999u, q, 4u, 3u, hits, &n) == CDBS_E_NOT_FOUND,
          "search unknown store");

    /* -- fail-closed battery: delete + scan ------------------------------- */
    check(cdbs_vec_delete(s, vstore, 123456u) == CDBS_E_NOT_FOUND, "delete unknown entry");
    check(cdbs_vec_delete(s, 999999u, e0) == CDBS_E_NOT_FOUND, "delete unknown store");
    {
        uint64_t e = 0;
        int done = 0;
        check(cdbs_vec_scan_next(s, vstore, 0u, NULL, &done) == CDBS_E_INVALID_ARG,
              "scan NULL out_entry");
        check(cdbs_vec_scan_next(s, vstore, 0u, &e, NULL) == CDBS_E_INVALID_ARG, "scan NULL done");
        check(cdbs_vec_scan_next(s, 999999u, 0u, &e, &done) == CDBS_E_NOT_FOUND,
              "scan unknown store");
    }

    cdbs_store_close(s);
    rmtree(dir);
}

int main(void)
{
    fprintf(stderr, "test_vector: ABI version %u.%u\n", CDBS_ABI_VERSION_MAJOR,
            CDBS_ABI_VERSION_MINOR);
    test_vector_rw_and_failclosed();
    if (g_failures != 0) {
        fprintf(stderr, "test_vector: %d FAILURE(S)\n", g_failures);
        return 1;
    }
    fprintf(stderr, "test_vector: PASS (vector read+write ABI 0.7)\n");
    return 0;
}
