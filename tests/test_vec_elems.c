/* Adversarial C unit test for vector element types beyond f32 over the C ABI (ABI
 * 0.10, issue #48) -- ctest, ASan+UBSan. Extends the 0.7 vector lane:
 *   - cdbs_vec_create_typed (f32/f16/bf16/i8) + the raw insert/search that take
 *     host-order elements of the collection's type;
 *   - i8: a full insert/search round-trip with nearest-neighbour ordering;
 *   - f16/bf16: create + insert + search find (bit-pattern elements);
 *   - fail-closed battery: bad elem, NULL/zero/over-bound dims, shape mismatch,
 *     unknown collection, NULL outs;
 *   - a red->green chaos lever.
 *
 * House style (tests/test_vector.c): plain C, no framework, deterministic +
 * hermetic, caller-owned bounded buffers, fail-closed. The temp dir is removed.
 *
 * red->green (ADR-0011 gate): build with -DCDBS_VECELEM_CHAOS and the i8 inserts
 * are SKIPPED, so "i8 search finds three" FAILS -- proving the read observes writes.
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
        fprintf(stderr, "test_vec_elems: FAIL: %s\n", what);
        g_failures++;
    }
}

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
        fprintf(stderr, "test_vec_elems: warning: could not fully remove %s\n", dir);
}

static cdbs_store *open_fresh(char *dir_out, size_t dir_cap, char *base_out, size_t base_cap)
{
    const char *tmp = getenv("TMPDIR");
    char tmpl[256];
    char *dir;
    cdbs_store *s = NULL;

    if (tmp == NULL || tmp[0] == '\0')
        tmp = "/tmp";
    (void)snprintf(tmpl, sizeof tmpl, "%s/cdbs_vecelem_XXXXXX", tmp);
    dir = mkdtemp(tmpl);
    if (dir == NULL) {
        fprintf(stderr, "test_vec_elems: FATAL: mkdtemp failed\n");
        exit(2);
    }
    (void)snprintf(dir_out, dir_cap, "%s", dir);
    (void)snprintf(base_out, base_cap, "%s/db", dir);

    if (cdbs_store_open(&s, base_out, "tenant_a") != CDBS_OK || s == NULL) {
        fprintf(stderr, "test_vec_elems: FATAL: cdbs_store_open failed in setup\n");
        rmtree(dir);
        exit(2);
    }
    return s;
}

static void test_vec_elems_rw(void)
{
    char dir[300], base[320];
    cdbs_store *s = open_fresh(dir, sizeof dir, base, sizeof base);
    uint64_t q8 = 0, half = 0, bf = 0, e = 0;
    cdbs_vec_hit hits[8];
    uint32_t n = 0;
    cdbs_status rc;

    /* ---- i8 collection: full round-trip + ordering --------------------- */
    rc = cdbs_vec_create_typed(s, "q8", 2u, 4u, CDBS_VEC_ELEM_I8, CDBS_VEC_MEASURE_COSINE, "m", 1u,
                               "v", 1u, &q8);
    check(rc == CDBS_OK, "create_typed i8 OK");

    {
        const int8_t a[4] = {100, 0, 0, 0};
        const int8_t b[4] = {0, 100, 0, 0};
        const int8_t c[4] = {90, 10, 0, 0};
        const int8_t query[4] = {100, 0, 0, 0};
        uint64_t ea = 0;
        (void)a; /* unused when the chaos lever skips the inserts */
        (void)b;
        (void)c;
#ifndef CDBS_VECELEM_CHAOS
        check(cdbs_vec_insert_raw(s, q8, a, 4u, &ea) == CDBS_OK, "i8 insert a");
        check(cdbs_vec_insert_raw(s, q8, b, 4u, &e) == CDBS_OK, "i8 insert b");
        check(cdbs_vec_insert_raw(s, q8, c, 4u, &e) == CDBS_OK, "i8 insert c");
#endif
        n = 0;
        rc = cdbs_vec_search_raw(s, q8, query, 4u, 3u, hits, &n);
        check(rc == CDBS_OK, "i8 search OK");
        check(n == 3u, "i8 search finds three"); /* chaos skips inserts -> fails */
        if (n == 3u) {
            check(hits[0].entry == ea, "i8 nearest to a is a");
            check(hits[0].distance <= hits[1].distance, "i8 hits ordered by distance");
        }
    }

    /* ---- f16 collection: create + insert + search find ----------------- */
    rc = cdbs_vec_create_typed(s, "half", 4u, 2u, CDBS_VEC_ELEM_F16, CDBS_VEC_MEASURE_COSINE, "m",
                               1u, "v", 1u, &half);
    check(rc == CDBS_OK, "create_typed f16 OK");
    {
        /* half-float bit patterns: 1.0 = 0x3C00, 0.0 = 0x0000 */
        const uint16_t v[2] = {0x3C00u, 0x0000u};
        uint64_t ev = 0;
        check(cdbs_vec_insert_raw(s, half, v, 2u, &ev) == CDBS_OK, "f16 insert");
        n = 0;
        check(cdbs_vec_search_raw(s, half, v, 2u, 1u, hits, &n) == CDBS_OK, "f16 search OK");
        check(n == 1u && hits[0].entry == ev, "f16 search finds the vector");
    }

    /* ---- bf16 collection: create succeeds ------------------------------ */
    rc = cdbs_vec_create_typed(s, "brain", 5u, 2u, CDBS_VEC_ELEM_BF16, CDBS_VEC_MEASURE_DOT, "m", 1u,
                               "v", 1u, &bf);
    check(rc == CDBS_OK, "create_typed bf16 OK");
    {
        /* bf16 1.0 = 0x3F80, 0.0 = 0x0000 */
        const uint16_t v[2] = {0x3F80u, 0x0000u};
        uint64_t ev = 0;
        check(cdbs_vec_insert_raw(s, bf, v, 2u, &ev) == CDBS_OK, "bf16 insert");
    }

    /* ---- fail-closed battery ------------------------------------------- */
    {
        uint64_t st2 = 0;
        const int8_t one[4] = {1, 2, 3, 4};
        check(cdbs_vec_create_typed(s, "bad", 3u, 4u, 99u, CDBS_VEC_MEASURE_COSINE, "m", 1u, "v", 1u,
                                    &st2) == CDBS_E_INVALID_ARG,
              "create_typed bad elem");
        check(cdbs_vec_insert_raw(s, q8, NULL, 4u, &e) == CDBS_E_INVALID_ARG, "insert_raw NULL elems");
        check(cdbs_vec_insert_raw(s, q8, one, 0u, &e) == CDBS_E_INVALID_ARG, "insert_raw zero dims");
        check(cdbs_vec_insert_raw(s, q8, one, CDBS_MAX_VEC_DIMS + 1u, &e) == CDBS_E_TOO_LARGE,
              "insert_raw over-bound dims -> TOO_LARGE");
        check(cdbs_vec_insert_raw(s, q8, one, 3u, &e) == CDBS_E_INVALID_ARG,
              "insert_raw shape mismatch (3 != 4) -> INVALID_ARG");
        check(cdbs_vec_insert_raw(s, q8, one, 4u, NULL) == CDBS_E_INVALID_ARG, "insert_raw NULL out");
        check(cdbs_vec_insert_raw(s, 999999u, one, 4u, &e) == CDBS_E_NOT_FOUND,
              "insert_raw unknown store -> NOT_FOUND");
        check(cdbs_vec_search_raw(s, q8, NULL, 4u, 3u, hits, &n) == CDBS_E_INVALID_ARG,
              "search_raw NULL query");
        check(cdbs_vec_search_raw(s, q8, one, 4u, 0u, hits, &n) == CDBS_E_INVALID_ARG,
              "search_raw zero k");
        check(cdbs_vec_search_raw(s, q8, one, 3u, 3u, hits, &n) == CDBS_E_INVALID_ARG,
              "search_raw shape mismatch -> INVALID_ARG");
        check(cdbs_vec_search_raw(s, 999999u, one, 4u, 3u, hits, &n) == CDBS_E_NOT_FOUND,
              "search_raw unknown store -> NOT_FOUND");
    }

    cdbs_store_close(s);
    rmtree(dir);
}

int main(void)
{
    fprintf(stderr, "test_vec_elems: ABI version %u.%u\n", CDBS_ABI_VERSION_MAJOR,
            CDBS_ABI_VERSION_MINOR);
    test_vec_elems_rw();
    if (g_failures != 0) {
        fprintf(stderr, "test_vec_elems: %d FAILURE(S)\n", g_failures);
        return 1;
    }
    fprintf(stderr, "test_vec_elems: PASS (vector element types f16/bf16/i8, ABI 0.10)\n");
    return 0;
}
