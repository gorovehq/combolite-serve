/* Adversarial C unit test for the relational table lane over the C ABI (ABI 0.9,
 * issue #46) -- ctest, ASan+UBSan. The write side (create typed table + insert
 * typed rows); the read side is the 0.5 inspection surface (cdbs_row_scan_next), so
 * the test drives the full loop: write with 0.9, read back with 0.5, decode the
 * canonical row with the public cdb_value reader and check the values round-trip.
 *   - write: cdbs_table_create (typed columns, catalog-assigned field ids) +
 *     cdbs_table_insert (typed (field, value) pairs; order-independent);
 *   - read: cdbs_row_scan_next + cdb_value decode;
 *   - fail-closed battery: NULL/empty/over-long names, bad column/value type, zero/
 *     over-bound counts, unknown table, NULL outs, wrong-type value, not-null omitted;
 *   - a red->green chaos lever.
 *
 * House style (tests/test_abi.c): plain C, no framework, deterministic + hermetic,
 * caller-owned bounded buffers, fail-closed. The temp dir is removed.
 *
 * red->green (ADR-0011 gate): build with -DCDBS_REL_CHAOS and the inserts are
 * SKIPPED, so "two rows scanned" FAILS -- proving the read observes the writes.
 */
#define _XOPEN_SOURCE 700

#include <ftw.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "combolite/cdb_value.h" /* public reader: decode the canonical row */
#include "combolite_serve/cdbs_abi.h"

static int g_failures = 0;

static void check(int cond, const char *what)
{
    if (!cond) {
        fprintf(stderr, "test_relational: FAIL: %s\n", what);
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
        fprintf(stderr, "test_relational: warning: could not fully remove %s\n", dir);
}

static cdbs_store *open_fresh(char *dir_out, size_t dir_cap, char *base_out, size_t base_cap)
{
    const char *tmp = getenv("TMPDIR");
    char tmpl[256];
    char *dir;
    cdbs_store *s = NULL;

    if (tmp == NULL || tmp[0] == '\0')
        tmp = "/tmp";
    (void)snprintf(tmpl, sizeof tmpl, "%s/cdbs_rel_XXXXXX", tmp);
    dir = mkdtemp(tmpl);
    if (dir == NULL) {
        fprintf(stderr, "test_relational: FATAL: mkdtemp failed\n");
        exit(2);
    }
    (void)snprintf(dir_out, dir_cap, "%s", dir);
    (void)snprintf(base_out, base_cap, "%s/db", dir);

    if (cdbs_store_open(&s, base_out, "tenant_a") != CDBS_OK || s == NULL) {
        fprintf(stderr, "test_relational: FATAL: cdbs_store_open failed in setup\n");
        rmtree(dir);
        exit(2);
    }
    return s;
}

/* Decode one row: int field `idf`, string field `nf`, f64 field `sf`. */
static void decode_row(const uint8_t *buf, size_t len, uint64_t idf, uint64_t nf, uint64_t sf,
                       int64_t *id, char *name, size_t name_cap, double *score)
{
    cdb_value obj, f;
    int found = 0;
    *id = 0;
    *score = 0.0;
    name[0] = '\0';
    if (cdb_value_read(buf, len, CDB_ORDER_LITTLE, &obj) != CDB_OK)
        return;
    if (cdb_value_object_get(&obj, CDB_ORDER_LITTLE, idf, &f, &found) == CDB_OK && found
        && f.type == CDB_TYPE_INT)
        *id = f.as.i64;
    if (cdb_value_object_get(&obj, CDB_ORDER_LITTLE, nf, &f, &found) == CDB_OK && found
        && f.type == CDB_TYPE_STRING) {
        size_t n = f.payload_len < name_cap - 1u ? f.payload_len : name_cap - 1u;
        memcpy(name, f.payload, n);
        name[n] = '\0';
    }
    if (cdb_value_object_get(&obj, CDB_ORDER_LITTLE, sf, &f, &found) == CDB_OK && found
        && f.type == CDB_TYPE_F64)
        *score = f.as.f64;
}

static void test_rel_rw_and_failclosed(void)
{
    char dir[300], base[320];
    cdbs_store *s = open_fresh(dir, sizeof dir, base, sizeof base);
    uint64_t tstore = 0, e = 0;
    uint64_t fids[3] = {0, 0, 0};
    int rows = 0;
    cdbs_status rc;

    const cdbs_column cols[3] = {
        {"id", 2u, CDBS_VAL_INT, 1},
        {"name", 4u, CDBS_VAL_STRING, 0},
        {"score", 5u, CDBS_VAL_F64, 0},
    };

    /* -- write: create ----------------------------------------------------- */
    rc = cdbs_table_create(s, "users", 5u, cols, 3u, &tstore, fids);
    check(rc == CDBS_OK, "table_create OK");
    check(tstore != 0u, "table_create returns a store id");
    check(fids[0] != 0u && fids[1] != 0u && fids[2] != 0u, "field ids assigned");

#ifndef CDBS_REL_CHAOS
    {
        /* row 1, fields in order */
        cdbs_field_value r1[3];
        r1[0].field_id = fids[0];
        r1[0].value.type = CDBS_VAL_INT;
        r1[0].value.i64 = 1;
        r1[1].field_id = fids[1];
        r1[1].value.type = CDBS_VAL_STRING;
        r1[1].value.ptr = "alice";
        r1[1].value.len = 5u;
        r1[2].field_id = fids[2];
        r1[2].value.type = CDBS_VAL_F64;
        r1[2].value.f64 = 9.5;
        check(cdbs_table_insert(s, tstore, r1, 3u, &e) == CDBS_OK, "insert row 1");

        /* row 2, fields in REVERSE order (order-independence) */
        cdbs_field_value r2[3];
        r2[0].field_id = fids[2];
        r2[0].value.type = CDBS_VAL_F64;
        r2[0].value.f64 = 8.0;
        r2[1].field_id = fids[1];
        r2[1].value.type = CDBS_VAL_STRING;
        r2[1].value.ptr = "bob";
        r2[1].value.len = 3u;
        r2[2].field_id = fids[0];
        r2[2].value.type = CDBS_VAL_INT;
        r2[2].value.i64 = 2;
        check(cdbs_table_insert(s, tstore, r2, 3u, &e) == CDBS_OK, "insert row 2 (reordered)");
    }
#endif

    /* -- read back via the 0.5 scan + decode ------------------------------- */
    {
        uint64_t after = 0, eid = 0;
        uint8_t buf[2048];
        size_t len = 0;
        int done = 0;
        for (;;) {
            rc = cdbs_row_scan_next(s, tstore, after, &eid, buf, sizeof buf, &len, &done);
            check(rc == CDBS_OK, "row_scan_next OK");
            if (rc != CDBS_OK || done)
                break;
            {
                int64_t id = 0;
                double score = 0.0;
                char name[64];
                decode_row(buf, len, fids[0], fids[1], fids[2], &id, name, sizeof name, &score);
                if (rows == 0)
                    check(id == 1 && strcmp(name, "alice") == 0 && score == 9.5, "row 1 round-trip");
                if (rows == 1)
                    check(id == 2 && strcmp(name, "bob") == 0 && score == 8.0,
                          "row 2 round-trip (reordered fields)");
            }
            after = eid;
            rows++;
            if (rows > 16) {
                check(0, "scan runaway");
                break;
            }
        }
        check(rows == 2, "two rows scanned"); /* chaos skips inserts -> fails here */
    }

    /* -- fail-closed battery: create -------------------------------------- */
    {
        uint64_t st2 = 0;
        const cdbs_column one[1] = {{"c", 1u, CDBS_VAL_INT, 0}};
        const cdbs_column badtype[1] = {{"c", 1u, 99u, 0}};
        const cdbs_column noname[1] = {{NULL, 0u, CDBS_VAL_INT, 0}};
        check(cdbs_table_create(NULL, "t", 1u, one, 1u, &st2, NULL) == CDBS_E_INVALID_ARG,
              "create NULL store");
        check(cdbs_table_create(s, NULL, 1u, one, 1u, &st2, NULL) == CDBS_E_INVALID_ARG,
              "create NULL name");
        check(cdbs_table_create(s, "t", 0u, one, 1u, &st2, NULL) == CDBS_E_INVALID_ARG,
              "create empty name");
        check(cdbs_table_create(s, "t", 1u, NULL, 1u, &st2, NULL) == CDBS_E_INVALID_ARG,
              "create NULL cols");
        check(cdbs_table_create(s, "t", 1u, one, 0u, &st2, NULL) == CDBS_E_INVALID_ARG,
              "create zero ncols");
        check(cdbs_table_create(s, "t", 1u, one, CDBS_MAX_TABLE_COLUMNS + 1u, &st2, NULL) ==
                  CDBS_E_TOO_LARGE,
              "create over-bound ncols -> TOO_LARGE");
        check(cdbs_table_create(s, "t", 1u, badtype, 1u, &st2, NULL) == CDBS_E_INVALID_ARG,
              "create bad column type");
        check(cdbs_table_create(s, "t", 1u, noname, 1u, &st2, NULL) == CDBS_E_INVALID_ARG,
              "create empty column name");
        check(cdbs_table_create(s, "t", CDBS_MAX_COLLECTION_NAME_LEN + 1u, one, 1u, &st2, NULL) ==
                  CDBS_E_TOO_LARGE,
              "create over-long name -> TOO_LARGE");
        check(cdbs_table_create(s, "t", 1u, one, 1u, NULL, NULL) == CDBS_E_INVALID_ARG,
              "create NULL out_store");
    }

    /* -- fail-closed battery: insert -------------------------------------- */
    {
        cdbs_field_value one[1];
        one[0].field_id = fids[0];
        one[0].value.type = CDBS_VAL_INT;
        one[0].value.i64 = 7;
        check(cdbs_table_insert(s, tstore, NULL, 1u, &e) == CDBS_E_INVALID_ARG, "insert NULL fields");
        check(cdbs_table_insert(s, tstore, one, 0u, &e) == CDBS_E_INVALID_ARG, "insert zero n");
        check(cdbs_table_insert(s, tstore, one, CDBS_MAX_TABLE_COLUMNS + 1u, &e) == CDBS_E_TOO_LARGE,
              "insert over-bound n -> TOO_LARGE");
        check(cdbs_table_insert(s, tstore, one, 1u, NULL) == CDBS_E_INVALID_ARG, "insert NULL out");
        check(cdbs_table_insert(s, 999999u, one, 1u, &e) == CDBS_E_NOT_FOUND,
              "insert unknown table -> NOT_FOUND");
        {
            cdbs_field_value bad[1];
            bad[0].field_id = fids[0];
            bad[0].value.type = 99u; /* bad value type */
            check(cdbs_table_insert(s, tstore, bad, 1u, &e) == CDBS_E_INVALID_ARG,
                  "insert bad value type");
            bad[0].value.type = CDBS_VAL_STRING;
            bad[0].value.ptr = NULL;
            bad[0].value.len = 3u;
            check(cdbs_table_insert(s, tstore, bad, 1u, &e) == CDBS_E_INVALID_ARG,
                  "insert NULL string ptr");
        }
        {
            /* wrong type for the column (string into the INT id column) */
            cdbs_field_value wt[1];
            wt[0].field_id = fids[0];
            wt[0].value.type = CDBS_VAL_STRING;
            wt[0].value.ptr = "x";
            wt[0].value.len = 1u;
            check(cdbs_table_insert(s, tstore, wt, 1u, &e) == CDBS_E_INVALID_ARG,
                  "insert wrong-type value -> INVALID_ARG (engine schema)");
        }
        {
            /* omit the not-null id column: only name */
            cdbs_field_value nn[1];
            nn[0].field_id = fids[1];
            nn[0].value.type = CDBS_VAL_STRING;
            nn[0].value.ptr = "z";
            nn[0].value.len = 1u;
            check(cdbs_table_insert(s, tstore, nn, 1u, &e) == CDBS_E_INVALID_ARG,
                  "insert omitting not-null column -> INVALID_ARG");
        }
    }

    cdbs_store_close(s);
    rmtree(dir);
}

int main(void)
{
    fprintf(stderr, "test_relational: ABI version %u.%u\n", CDBS_ABI_VERSION_MAJOR,
            CDBS_ABI_VERSION_MINOR);
    test_rel_rw_and_failclosed();
    if (g_failures != 0) {
        fprintf(stderr, "test_relational: %d FAILURE(S)\n", g_failures);
        return 1;
    }
    fprintf(stderr, "test_relational: PASS (relational write + 0.5 read loop, ABI 0.9)\n");
    return 0;
}
