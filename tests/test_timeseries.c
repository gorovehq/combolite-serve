/* Adversarial C unit test for the time-series metric lane over the C ABI (ABI 0.8,
 * issue #44) -- ctest, ASan+UBSan. A writable non-document model:
 *   - write: create a store, create a single-f64-field series (idempotent; create
 *     flag), append (ts, value) points transactionally;
 *   - read: resolve an existing series without creating (create=0), range over a
 *     [from, to) window (oldest first), decode the f64 field back;
 *   - fail-closed battery: NULL/empty/over-long names, bad precision, zero/over-
 *     bound batch counts, unknown store/series, NULL outs;
 *   - a red->green chaos lever.
 *
 * House style (tests/test_abi.c / test_vector.c): plain C, no framework,
 * deterministic + hermetic (private per-run temp dir), caller-owned bounded
 * buffers, fail-closed. The temp dir is removed. Drives only the public port.
 *
 * red->green (ADR-0011 gate): build with -DCDBS_TS_CHAOS and the test SKIPS the
 * append, so "three points after append" FAILS -- proving that read observes the
 * writes. OFF (default) = green. The lever is test-local; ABI/core untouched.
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
        fprintf(stderr, "test_timeseries: FAIL: %s\n", what);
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
        fprintf(stderr, "test_timeseries: warning: could not fully remove %s\n", dir);
}

static cdbs_store *open_fresh(char *dir_out, size_t dir_cap, char *base_out, size_t base_cap)
{
    const char *tmp = getenv("TMPDIR");
    char tmpl[256];
    char *dir;
    cdbs_store *s = NULL;

    if (tmp == NULL || tmp[0] == '\0')
        tmp = "/tmp";
    (void)snprintf(tmpl, sizeof tmpl, "%s/cdbs_ts_XXXXXX", tmp);
    dir = mkdtemp(tmpl);
    if (dir == NULL) {
        fprintf(stderr, "test_timeseries: FATAL: mkdtemp failed\n");
        exit(2);
    }
    (void)snprintf(dir_out, dir_cap, "%s", dir);
    (void)snprintf(base_out, base_cap, "%s/db", dir);

    if (cdbs_store_open(&s, base_out, "tenant_a") != CDBS_OK || s == NULL) {
        fprintf(stderr, "test_timeseries: FATAL: cdbs_store_open failed in setup\n");
        rmtree(dir);
        exit(2);
    }
    return s;
}

static void test_ts_rw_and_failclosed(void)
{
    char dir[300], base[320];
    cdbs_store *s = open_fresh(dir, sizeof dir, base, sizeof base);
    uint64_t tstore = 0, series = 0, series2 = 0, found_series = 0;
    int created = -1;
    const int64_t ts[3] = {1000, 2000, 3000};
    const double vals[3] = {1.5, 2.5, 3.5};
    int64_t out_ts[8];
    double out_val[8];
    uint32_t n = 0;
    int64_t next = 0;
    cdbs_status rc;

    /* -- write: store + series ------------------------------------------- */
    rc = cdbs_ts_create(s, "metrics", 7u, &tstore);
    check(rc == CDBS_OK, "ts_create OK");
    check(tstore != 0u, "ts_create returns a store id");

    rc = cdbs_ts_series(s, tstore, "cpu", 3u, CDBS_TS_MILLIS, 1, &series, &created);
    check(rc == CDBS_OK, "ts_series create OK");
    check(created == 1, "series created");
    check(series != 0u, "series has an id");

    created = -1;
    rc = cdbs_ts_series(s, tstore, "cpu", 3u, CDBS_TS_MILLIS, 1, &series2, &created);
    check(rc == CDBS_OK && series2 == series, "re-create returns same series");
    check(created == 0, "existing series not re-created");

    rc = cdbs_ts_series(s, tstore, "cpu", 3u, CDBS_TS_MILLIS, 0, &found_series, NULL);
    check(rc == CDBS_OK && found_series == series, "find (create=0) resolves the series");
    check(cdbs_ts_series(s, tstore, "nope", 4u, CDBS_TS_MILLIS, 0, &found_series, NULL) ==
              CDBS_E_NOT_FOUND,
          "find missing series -> NOT_FOUND");

    /* -- write: append --------------------------------------------------- */
#ifndef CDBS_TS_CHAOS
    check(cdbs_ts_append(s, tstore, series, ts, vals, 3u) == CDBS_OK, "append three points");
#endif

    /* -- read: range ----------------------------------------------------- */
    n = 0;
    rc = cdbs_ts_range(s, tstore, series, 0, 10000, out_ts, out_val, 8u, &n, &next);
    check(rc == CDBS_OK, "range OK");
    check(n == 3u, "three points after append"); /* chaos skips append -> fails here */
    if (n == 3u) {
        check(out_ts[0] == 1000 && out_ts[1] == 2000 && out_ts[2] == 3000, "timestamps round-trip");
        check(out_val[0] == 1.5 && out_val[1] == 2.5 && out_val[2] == 3.5, "values round-trip");
    }

    /* half-open window [2000, 3000): only ts 2000 */
    n = 0;
    rc = cdbs_ts_range(s, tstore, series, 2000, 3000, out_ts, out_val, 8u, &n, &next);
    check(rc == CDBS_OK, "windowed range OK");
#ifndef CDBS_TS_CHAOS
    check(n == 1u && out_ts[0] == 2000 && out_val[0] == 2.5, "half-open window is [from, to)");
#endif

    /* -- fail-closed battery: create ------------------------------------- */
    check(cdbs_ts_create(NULL, "x", 1u, &tstore) == CDBS_E_INVALID_ARG, "create NULL store");
    check(cdbs_ts_create(s, NULL, 1u, &tstore) == CDBS_E_INVALID_ARG, "create NULL name");
    check(cdbs_ts_create(s, "x", 0u, &tstore) == CDBS_E_INVALID_ARG, "create empty name");
    check(cdbs_ts_create(s, "x", CDBS_MAX_COLLECTION_NAME_LEN + 1u, &tstore) == CDBS_E_TOO_LARGE,
          "create over-long name -> TOO_LARGE");
    check(cdbs_ts_create(s, "x", 1u, NULL) == CDBS_E_INVALID_ARG, "create NULL out");

    /* -- fail-closed battery: series ------------------------------------- */
    check(cdbs_ts_series(s, tstore, NULL, 1u, CDBS_TS_MILLIS, 1, &series, NULL) ==
              CDBS_E_INVALID_ARG,
          "series NULL name");
    check(cdbs_ts_series(s, tstore, "x", 0u, CDBS_TS_MILLIS, 1, &series, NULL) == CDBS_E_INVALID_ARG,
          "series empty name");
    check(cdbs_ts_series(s, tstore, "x", 1u, 4u, 1, &series, NULL) == CDBS_E_INVALID_ARG,
          "series bad precision -> INVALID_ARG");
    check(cdbs_ts_series(s, tstore, "x", CDBS_MAX_COLLECTION_NAME_LEN + 1u, CDBS_TS_MILLIS, 1,
                         &series, NULL) == CDBS_E_TOO_LARGE,
          "series over-long name -> TOO_LARGE");
    check(cdbs_ts_series(s, tstore, "x", 1u, CDBS_TS_MILLIS, 1, NULL, NULL) == CDBS_E_INVALID_ARG,
          "series NULL out");
    check(cdbs_ts_series(s, 999999u, "x", 1u, CDBS_TS_MILLIS, 1, &series, NULL) ==
              CDBS_E_NOT_FOUND,
          "series unknown store -> NOT_FOUND");

    /* -- fail-closed battery: append ------------------------------------- */
    check(cdbs_ts_append(s, tstore, series, NULL, vals, 1u) == CDBS_E_INVALID_ARG,
          "append NULL ts");
    check(cdbs_ts_append(s, tstore, series, ts, NULL, 1u) == CDBS_E_INVALID_ARG, "append NULL vals");
    check(cdbs_ts_append(s, tstore, series, ts, vals, 0u) == CDBS_E_INVALID_ARG, "append zero n");
    check(cdbs_ts_append(s, tstore, series, ts, vals, CDBS_MAX_TS_BATCH + 1u) == CDBS_E_TOO_LARGE,
          "append over-bound n -> TOO_LARGE");
    check(cdbs_ts_append(s, 999999u, series, ts, vals, 1u) == CDBS_E_NOT_FOUND,
          "append unknown store -> NOT_FOUND");
    check(cdbs_ts_append(s, tstore, 888888u, ts, vals, 1u) == CDBS_E_NOT_FOUND,
          "append unknown series -> NOT_FOUND");

    /* -- fail-closed battery: range -------------------------------------- */
    check(cdbs_ts_range(s, tstore, series, 0, 10, NULL, out_val, 8u, &n, &next) ==
              CDBS_E_INVALID_ARG,
          "range NULL out_ts");
    check(cdbs_ts_range(s, tstore, series, 0, 10, out_ts, NULL, 8u, &n, &next) ==
              CDBS_E_INVALID_ARG,
          "range NULL out_val");
    check(cdbs_ts_range(s, tstore, series, 0, 10, out_ts, out_val, 8u, NULL, &next) ==
              CDBS_E_INVALID_ARG,
          "range NULL n");
    check(cdbs_ts_range(s, tstore, series, 0, 10, out_ts, out_val, 0u, &n, &next) ==
              CDBS_E_INVALID_ARG,
          "range zero max");
    check(cdbs_ts_range(s, tstore, series, 0, 10, out_ts, out_val, CDBS_MAX_TS_BATCH + 1u, &n,
                        &next) == CDBS_E_TOO_LARGE,
          "range over-bound max -> TOO_LARGE");
    check(cdbs_ts_range(s, 999999u, series, 0, 10, out_ts, out_val, 8u, &n, &next) ==
              CDBS_E_NOT_FOUND,
          "range unknown store -> NOT_FOUND");

    cdbs_store_close(s);
    rmtree(dir);
}

int main(void)
{
    fprintf(stderr, "test_timeseries: ABI version %u.%u\n", CDBS_ABI_VERSION_MAJOR,
            CDBS_ABI_VERSION_MINOR);
    test_ts_rw_and_failclosed();
    if (g_failures != 0) {
        fprintf(stderr, "test_timeseries: %d FAILURE(S)\n", g_failures);
        return 1;
    }
    fprintf(stderr, "test_timeseries: PASS (time-series read+write ABI 0.8)\n");
    return 0;
}
