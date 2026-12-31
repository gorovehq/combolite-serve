/* Adversarial C unit test for the graph / link model over the C ABI (ABI 0.6,
 * issue #38) -- ctest, ASan+UBSan. The first WRITABLE non-document model on the
 * port, so the suite covers both directions and the new write trust boundary:
 *   - write: define a link type (idempotent id capture via find_type), add typed
 *     directed edges, reject a duplicate (CDBS_E_EXISTS), remove (tombstone);
 *   - read: per-entry traversal (list_next OUT) and whole-store scan (scan_next),
 *     one edge at a time with an `after` cursor, live links only;
 *   - fail-closed battery: over-long / empty / NULL type names, unknown type,
 *     unknown endpoint entry/store, bad direction, NULL out/done;
 *   - a red->green chaos lever.
 *
 * House style (matches tests/test_abi.c): plain C, no framework (serve stays
 * dependency-free), deterministic + hermetic (a private per-run temp dir, fixed
 * literals), caller-owned bounded buffers, fail-closed. The temp dir is removed.
 *
 * Entries to link are created through the ABI itself: cdbs_kv_put writes document
 * rows, cdbs_catalog_next recovers the store id, cdbs_row_scan_next yields their
 * entry ids -- so the test drives only the public port, no white-box core.
 *
 * red->green (ADR-0011 gate): build with -DCDBS_GRAPH_CHAOS and the test SKIPS the
 * link_remove, so the "exactly one edge remains after remove" assertion FAILS --
 * proving that assertion observes the removal. OFF (default) = green. The lever is
 * test-local; the ABI and the pinned core are untouched.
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
        fprintf(stderr, "test_graph: FAIL: %s\n", what);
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
        fprintf(stderr, "test_graph: warning: could not fully remove %s\n", dir);
}

static cdbs_store *open_fresh(char *dir_out, size_t dir_cap, char *base_out, size_t base_cap)
{
    const char *tmp = getenv("TMPDIR");
    char tmpl[256];
    char *dir;
    cdbs_store *s = NULL;

    if (tmp == NULL || tmp[0] == '\0')
        tmp = "/tmp";
    (void)snprintf(tmpl, sizeof tmpl, "%s/cdbs_graph_XXXXXX", tmp);
    dir = mkdtemp(tmpl);
    if (dir == NULL) {
        fprintf(stderr, "test_graph: FATAL: mkdtemp failed\n");
        exit(2);
    }
    (void)snprintf(dir_out, dir_cap, "%s", dir);
    (void)snprintf(base_out, base_cap, "%s/db", dir);

    if (cdbs_store_open(&s, base_out, "tenant_a") != CDBS_OK || s == NULL) {
        fprintf(stderr, "test_graph: FATAL: cdbs_store_open failed in setup\n");
        rmtree(dir);
        exit(2);
    }
    return s;
}

/* Count the LIVE OUT edges of (sid, entry) of one type, via the one-at-a-time
 * list_next cursor; also records the first two target entries seen. */
static int count_out(cdbs_store *s, uint64_t sid, uint64_t entry, uint64_t type, uint64_t *t0,
                     uint64_t *t1)
{
    cdbs_link cur;
    cdbs_link prev;
    const cdbs_link *after = NULL;
    int done = 0;
    int n = 0;

    for (;;) {
        cdbs_status rc = cdbs_link_list_next(s, sid, entry, CDBS_LINK_OUT, type, after, &cur, &done);
        check(rc == CDBS_OK, "list_next OK");
        if (rc != CDBS_OK || done)
            break;
        if (n == 0 && t0 != NULL)
            *t0 = cur.tgt_entry;
        if (n == 1 && t1 != NULL)
            *t1 = cur.tgt_entry;
        n++;
        prev = cur;
        after = &prev;
        if (n > 64) {
            check(0, "list_next runaway");
            break;
        }
    }
    return n;
}

static void test_graph_rw_and_failclosed(void)
{
    char dir[300], base[320];
    cdbs_store *s = open_fresh(dir, sizeof dir, base, sizeof base);

    const uint8_t k0[] = {'n', '0'}, k1[] = {'n', '1'}, k2[] = {'n', '2'};
    const uint8_t v[] = {0x01};
    cdbs_collection col;
    uint64_t sid = 0, e[3] = {0, 0, 0};
    uint64_t type = 0, type2 = 0;
    uint64_t t0 = 0, t1 = 0;
    int done = 0, found = 0, ne = 0, nscan = 0, out_n;
    uint8_t rb[CDBS_MAX_ROW_LEN];
    size_t rl = 0;
    uint64_t after, eid = 0;
    char longname[CDBS_MAX_LINK_TYPE_NAME_LEN + 2];
    cdbs_link one;

    /* Seed three document entries and recover their store id + entry ids. */
    check(cdbs_kv_put(s, k0, sizeof k0, v, sizeof v) == CDBS_OK, "put n0");
    check(cdbs_kv_put(s, k1, sizeof k1, v, sizeof v) == CDBS_OK, "put n1");
    check(cdbs_kv_put(s, k2, sizeof k2, v, sizeof v) == CDBS_OK, "put n2");

    after = 0;
    for (;;) {
        cdbs_status rc = cdbs_catalog_next(s, after, &col, &done);
        check(rc == CDBS_OK, "catalog_next OK");
        if (rc != CDBS_OK || done)
            break;
        if (col.name_len == 8u && memcmp(col.name, "tenant_a", 8) == 0)
            sid = col.store_id;
        after = col.store_id;
    }
    check(sid != 0, "found tenant_a store id");

    after = 0;
    for (;;) {
        int rdone = 0;
        cdbs_status rc = cdbs_row_scan_next(s, sid, after, &eid, rb, sizeof rb, &rl, &rdone);
        check(rc == CDBS_OK, "row_scan_next OK");
        if (rc != CDBS_OK || rdone)
            break;
        if (ne < 3)
            e[ne] = eid;
        ne++;
        after = eid;
    }
    check(ne == 3, "three seed entries");

    /* --- write: define a link type, idempotent id capture --- */
    check(cdbs_link_define_type(s, "cites", 5u, CDBS_LINK_CARD_N_M, 0, CDBS_LINK_ON_DELETE_TOMBSTONE,
                                &type) == CDBS_OK,
          "define_type cites");
    check(cdbs_link_find_type(s, "cites", 5u, &type2, &found) == CDBS_OK && found == 1,
          "find_type cites found");
    check(type2 == type, "find_type returns the same id");

    found = 1;
    check(cdbs_link_find_type(s, "nope", 4u, &type2, &found) == CDBS_OK && found == 0,
          "find_type missing -> not found");

    /* --- write: add two directed edges from e0 --- */
    check(cdbs_link_add(s, type, sid, e[0], sid, e[1], 1.0f) == CDBS_OK, "add e0->e1");
    check(cdbs_link_add(s, type, sid, e[0], sid, e[2], 2.0f) == CDBS_OK, "add e0->e2");
    check(cdbs_link_add(s, type, sid, e[0], sid, e[1], 1.0f) == CDBS_E_EXISTS,
          "duplicate edge -> EXISTS");

    /* --- read: per-entry traversal and whole-store scan both see two edges --- */
    out_n = count_out(s, sid, e[0], type, &t0, &t1);
    check(out_n == 2, "two OUT edges from e0");
    check((t0 == e[1] || t0 == e[2]) && (t1 == e[1] || t1 == e[2]) && t0 != t1,
          "OUT targets are e1 and e2");

    {
        const cdbs_link *after_l = NULL;
        cdbs_link prev;
        int sdone = 0;
        for (;;) {
            cdbs_status rc = cdbs_link_scan_next(s, after_l, &one, &sdone);
            check(rc == CDBS_OK, "scan_next OK");
            if (rc != CDBS_OK || sdone)
                break;
            check(one.type == type, "scanned edge has our type");
            nscan++;
            prev = one;
            after_l = &prev;
            if (nscan > 64) {
                check(0, "scan_next runaway");
                break;
            }
        }
        check(nscan == 2, "scan sees two edges");
    }

    /* --- write: remove one edge (skipped under chaos so the count below bites) --- */
#ifndef CDBS_GRAPH_CHAOS
    check(cdbs_link_remove(s, type, sid, e[0], sid, e[1]) == CDBS_OK, "remove e0->e1");
    check(cdbs_link_remove(s, type, sid, e[0], sid, e[1]) == CDBS_E_NOT_FOUND,
          "remove again -> NOT_FOUND");
#endif
    out_n = count_out(s, sid, e[0], type, NULL, NULL);
    check(out_n == 1, "exactly one OUT edge after remove");

    /* --- fail-closed battery --- */
    memset(longname, 'x', sizeof longname);
    longname[sizeof longname - 1] = '\0';
    check(cdbs_link_define_type(s, longname, sizeof longname - 1, 0u, 0, 0u, &type2) ==
              CDBS_E_TOO_LARGE,
          "define_type over-long name -> TOO_LARGE");
    check(cdbs_link_define_type(s, "x", 0u, 0u, 0, 0u, &type2) == CDBS_E_INVALID_ARG,
          "define_type empty name -> INVALID_ARG");
    check(cdbs_link_define_type(s, NULL, 3u, 0u, 0, 0u, &type2) == CDBS_E_INVALID_ARG,
          "define_type NULL name -> INVALID_ARG");
    check(cdbs_link_define_type(s, "y", 1u, 0u, 0, 0u, NULL) == CDBS_E_INVALID_ARG,
          "define_type NULL out -> INVALID_ARG");

    check(cdbs_link_add(s, 999999u, sid, e[0], sid, e[2], 1.0f) == CDBS_E_NOT_FOUND,
          "add unknown type -> NOT_FOUND");
    check(cdbs_link_add(s, type, sid, 777777u, sid, e[2], 1.0f) == CDBS_E_NOT_FOUND,
          "add unknown src entry -> NOT_FOUND");
    check(cdbs_link_add(s, type, 888888u, e[0], sid, e[2], 1.0f) == CDBS_E_NOT_FOUND,
          "add unknown src store -> NOT_FOUND");
    check(cdbs_link_add(NULL, type, sid, e[0], sid, e[2], 1.0f) == CDBS_E_INVALID_ARG,
          "add NULL store -> INVALID_ARG");

    check(cdbs_link_list_next(s, sid, e[0], 2, type, NULL, &one, &done) == CDBS_E_INVALID_ARG,
          "list_next bad direction -> INVALID_ARG");
    check(cdbs_link_list_next(s, sid, e[0], CDBS_LINK_OUT, type, NULL, NULL, &done) ==
              CDBS_E_INVALID_ARG,
          "list_next NULL out -> INVALID_ARG");
    check(cdbs_link_list_next(s, sid, e[0], CDBS_LINK_OUT, type, NULL, &one, NULL) ==
              CDBS_E_INVALID_ARG,
          "list_next NULL done -> INVALID_ARG");
    check(cdbs_link_scan_next(s, NULL, NULL, &done) == CDBS_E_INVALID_ARG,
          "scan_next NULL out -> INVALID_ARG");
    check(cdbs_link_scan_next(NULL, NULL, &one, &done) == CDBS_E_INVALID_ARG,
          "scan_next NULL store -> INVALID_ARG");

    check(cdbs_store_close(s) == CDBS_OK, "close");
    rmtree(dir);
}

int main(void)
{
    printf("test_graph: ABI version %u.%u\n", CDBS_ABI_VERSION_MAJOR, CDBS_ABI_VERSION_MINOR);
    test_graph_rw_and_failclosed();
    if (g_failures != 0) {
        fprintf(stderr, "test_graph: %d check(s) FAILED\n", g_failures);
        return 1;
    }
    printf("test_graph: PASS (graph read+write ABI 0.6)\n");
    return 0;
}
