/* combolite-serve <-> combolite-core coupling: ABUSE / negative-path battery
 * (ADR-0014 M1b step 1, QA).
 *
 * The happy-path round-trip lives in tests/test_core_link.c (the smoke test).
 * This file is the adversarial complement: it drives the pinned combolite-core
 * cdb_metrics Cost API from a serve translation unit with HOSTILE and
 * BOUNDARY inputs and proves serve observes the documented FAIL-CLOSED contract
 * end-to-end:
 *
 *   - every rejected cdb_metrics_record_cost returns a TYPED negative
 *     cdb_status (never CDB_OK, never a hang / garbage) for: NULL db / work /
 *     value, an unknown meter, a NULL tag / field, an over-long tag value, an
 *     over-long phase / step, a zero-length value, an over-long value, a
 *     non-canonical decimal, and a work buffer too small;
 *   - a rejected record appends NOTHING -- after the whole reject battery a scan
 *     of the targeted series returns zero points (the "nothing partially
 *     appended" guarantee, proven by observation, not by trust);
 *   - the read side fails closed too: a missing series reads as CDB_OK with
 *     n = 0 (not an error, not garbage), and an output buffer too small returns
 *     CDB_E_BUFFER_TOO_SMALL with n = 0 and NO partial emission;
 *   - a multi-sample happy path still aggregates EXACTLY (group-by-phase gives
 *     exact decimal SUMs, drill-down scan returns every point oldest-first) so
 *     the negative battery is anchored against known-good behaviour.
 *
 * Scope note (M1b-1): this is the build-wiring + coupling proof only. It adds NO
 * ingest / read serve endpoint and NO tenant derivation (that is M1b-2); it only
 * proves the cdb_metrics API's fail-closed contract is reachable and correct
 * from inside serve, through the pinned concurrent-profile core.
 *
 * House style, mirroring the smoke test: deterministic + self-contained (a
 * private mkdtemp'd db, cleaned up), caller-owned work buffers (no heap of
 * ours), fail-closed asserts. A serve-local red->green lever
 * (CDBS_CORE_LINK_ABUSE_CHAOS) proves the "nothing appended" observation is
 * load-bearing: with it ON, one valid sample is slipped into the reject series,
 * so a correct impl makes that scan return a point and the n==0 assertion fails
 * -- proving the nothing-appended check actually observes appends (a passing
 * default run therefore means the rejected calls truly appended nothing). The
 * lever is serve-local and does NOT modify / reuse any core chaos switch
 * (ADR-0006: the pinned core is never touched). */
#define _XOPEN_SOURCE 700

#include <ftw.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "combolite/cdb_env.h"
#include "cdb_metrics.h"
#include "cdb_ts.h"

#define PAGE_LOG2 10u
#define PAGE (1u << PAGE_LOG2)
#define NODES 24u

static cdb_hostenv he;
static cdb_env env;

static uint8_t arena[NODES * 2u * PAGE + 2u * PAGE];
static cdb_pager_node nodes[NODES];
static cdb_free_extent free_list[4096];
static uint8_t record_buf[2u * PAGE];
static uint8_t cat_work[24u * 1024u];
static cdb_index_entry cat_entries[512];
static uint8_t cat_page[PAGE];
static uint8_t doc_buffers[8u * PAGE];
static uint8_t ts_buffers[3u * PAGE];
static uint8_t ts_work[(CDB_TS_BLOCK_MAX_POINTS + 1u) * sizeof(cdb_ts_point)];
static cdb_db_config cfg;
static cdb_db db;
static uint64_t g_store = 0; /* the real cost store; rec() targets it */

/* Shared caller-owned work buffers (no heap of ours). */
static uint8_t work[CDB_METRICS_RECORD_WORK_MIN];
static uint8_t scan_buf[8u * PAGE];
static cdb_metrics_sum_row sum_rows[8];
static cdb_metrics_point points[8];

/* A valid minimal money value: 0.10 at scale 2 => unscaled {0x0A}. */
static const uint8_t v_010[1] = {0x0A};
static const uint64_t SCALE2 = 2;

static void require_ok(cdb_status st, const char *what)
{
    if (st != CDB_OK) {
        fprintf(stderr, "test_core_link_abuse: FAIL: %s returned status %d (wanted CDB_OK)\n", what,
                (int)st);
        exit(1);
    }
}

static void require(int cond, const char *what)
{
    if (!cond) {
        fprintf(stderr, "test_core_link_abuse: FAIL: %s\n", what);
        exit(1);
    }
}

/* A rejected record MUST return a documented, negative, typed status -- never
 * CDB_OK, and never an out-of-band / positive value. This is the fail-closed
 * contract: hostile input yields the parser's typed error, not success. */
static void require_rejected(cdb_status st, const char *what)
{
    if (st == CDB_OK) {
        fprintf(stderr, "test_core_link_abuse: FAIL: %s was ACCEPTED (status CDB_OK) -- expected a "
                        "fail-closed rejection\n",
                what);
        exit(1);
    }
    if ((int)st > 0 || (int)st < CDB_E_SECURITY) {
        fprintf(stderr,
                "test_core_link_abuse: FAIL: %s returned undocumented status %d (not a typed "
                "cdb_status error)\n",
                what, (int)st);
        exit(1);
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
        fprintf(stderr, "test_core_link_abuse: warning: could not fully remove %s\n", dir);
}

static void init_cfg(void)
{
    memset(&cfg, 0, sizeof cfg);
    cfg.max_open = 0;
    cfg.pager.arena = arena;
    cfg.pager.arena_size = sizeof arena;
    cfg.pager.nodes = nodes;
    cfg.pager.node_cap = NODES;
    cfg.pager.free_list = free_list;
    cfg.pager.free_cap = sizeof free_list / sizeof free_list[0];
    cfg.record_buf = record_buf;
    cfg.record_buf_size = sizeof record_buf;
    cfg.catalog_work.bytes = cat_work;
    cfg.catalog_work.bytes_size = sizeof cat_work;
    cfg.catalog_work.entries = cat_entries;
    cfg.catalog_work.entries_cap = 512;
    cfg.catalog_page = cat_page;
    cfg.doc_buffers = doc_buffers;
    cfg.ts_buffers = ts_buffers;
    cfg.ts_work = ts_work;
    cfg.ts_work_size = sizeof ts_work;
    cfg.durability = CDB_DURABILITY_FULL;
}

static cdb_status open_db(const char *base)
{
    cdb_header h;
    memset(&h, 0, sizeof h);
    h.order = CDB_ORDER_LITTLE;
    h.layout_flags = CDB_LAYOUT_ADDR64;
    h.default_page_log2 = (uint8_t)PAGE_LOG2;
    memset(h.db_id, 0x7E, sizeof h.db_id);
    return cdb_db_open(&db, &env, base, &cfg, &h);
}

/* Convenience: a record call on the "reject battery" series (run=rej). Only the
 * argument under test varies; everything else is a valid default. */
static cdb_status rec(int metric, const char *run, const char *repo, const char *role,
                      const char *phase, const char *step, uint64_t scale, const uint8_t *val,
                      size_t vlen, uint8_t *w, size_t wcap)
{
    return cdb_metrics_record_cost(&db, g_store, metric, run, repo, role, phase, step, scale, val,
                                   vlen, 100, w, wcap);
}

int main(void)
{
    uint64_t store = 0;
    size_t n = 0;
    cdb_metrics_selector sel;
    const char *tmp;
    char tmpl[256];
    char base[300];
    char *dir;

    /* Over-long inputs: one byte past each documented cap. */
    char long_tag[CDB_METRICS_TAG_VALUE_MAX + 2];
    char long_field[CDB_METRICS_FIELD_STR_MAX + 2];
    static uint8_t long_val[CDB_DEC_MAX_BYTES + 1];

    memset(long_tag, 'x', sizeof long_tag - 1);
    long_tag[sizeof long_tag - 1] = '\0'; /* 129 chars, cap is 128 */
    memset(long_field, 'y', sizeof long_field - 1);
    long_field[sizeof long_field - 1] = '\0'; /* 129 chars, cap is 128 */
    memset(long_val, 0x01, sizeof long_val);   /* 129 bytes, DEC cap is 128 */

    tmp = getenv("TMPDIR");
    if (tmp == NULL || tmp[0] == '\0')
        tmp = "/tmp";
    (void)snprintf(tmpl, sizeof tmpl, "%s/cdbs_core_link_abuse_XXXXXX", tmp);
    dir = mkdtemp(tmpl);
    require(dir != NULL, "mkdtemp created a private temp dir");
    (void)snprintf(base, sizeof base, "%s/db", dir);

    cdb_hostenv_init(&he, &env);
    init_cfg();

    require_ok(open_db(base), "cdb_db_open (host/concurrent)");
    require_ok(cdb_ts_create(&db, "cost", 4, CDB_TS_LATE_ACCEPT, 0, &store), "cdb_ts_create");
    g_store = store; /* rec() and the batteries below target the real store */

    /* ------------------------------------------------------------------ *
     * 1) record_cost fail-closed battery. Each call targets the SAME
     *    series (run=rej) with exactly one hostile argument; a correct impl
     *    rejects every one with a typed negative status and appends nothing.
     * ------------------------------------------------------------------ */

    /* NULL db -> INVALID_ARG (documented). Called directly: rec() uses &db. */
    require_rejected(cdb_metrics_record_cost(NULL, store, CDB_METRIC_COST_USD, "rej", "repo",
                                             "ingest", "design", "s1", SCALE2, v_010, 1, 100, work,
                                             sizeof work),
                     "NULL db");
    require(cdb_metrics_record_cost(NULL, store, CDB_METRIC_COST_USD, "rej", "repo", "ingest",
                                    "design", "s1", SCALE2, v_010, 1, 100, work, sizeof work) ==
                CDB_E_INVALID_ARG,
            "NULL db status is CDB_E_INVALID_ARG");

    /* NULL work buffer. */
    require_rejected(cdb_metrics_record_cost(&db, store, CDB_METRIC_COST_USD, "rej", "repo",
                                             "ingest", "design", "s1", SCALE2, v_010, 1, 100, NULL,
                                             sizeof work),
                     "NULL work");

    /* NULL value pointer. */
    require_rejected(cdb_metrics_record_cost(&db, store, CDB_METRIC_COST_USD, "rej", "repo",
                                             "ingest", "design", "s1", SCALE2, NULL, 1, 100, work,
                                             sizeof work),
                     "NULL value_unscaled_be");

    /* Unknown meters (0, and one past the enum). */
    require_rejected(cdb_metrics_record_cost(&db, store, 0, "rej", "repo", "ingest", "design", "s1",
                                             SCALE2, v_010, 1, 100, work, sizeof work),
                     "unknown metric 0");
    require_rejected(cdb_metrics_record_cost(&db, store, 99, "rej", "repo", "ingest", "design",
                                             "s1", SCALE2, v_010, 1, 100, work, sizeof work),
                     "unknown metric 99");

    /* NULL tag values and NULL payload fields. */
    require_rejected(rec(CDB_METRIC_COST_USD, NULL, "repo", "ingest", "design", "s1", SCALE2, v_010,
                         1, work, sizeof work),
                     "NULL run tag");
    require_rejected(rec(CDB_METRIC_COST_USD, "rej", NULL, "ingest", "design", "s1", SCALE2, v_010,
                         1, work, sizeof work),
                     "NULL repo tag");
    require_rejected(rec(CDB_METRIC_COST_USD, "rej", "repo", NULL, "design", "s1", SCALE2, v_010, 1,
                         work, sizeof work),
                     "NULL role tag");
    require_rejected(rec(CDB_METRIC_COST_USD, "rej", "repo", "ingest", NULL, "s1", SCALE2, v_010, 1,
                         work, sizeof work),
                     "NULL phase field");
    require_rejected(rec(CDB_METRIC_COST_USD, "rej", "repo", "ingest", "design", NULL, SCALE2, v_010,
                         1, work, sizeof work),
                     "NULL step field");

    /* Over-long tag value (> CDB_METRICS_TAG_VALUE_MAX). */
    require_rejected(rec(CDB_METRIC_COST_USD, long_tag, "repo", "ingest", "design", "s1", SCALE2,
                         v_010, 1, work, sizeof work),
                     "over-long run tag value");

    /* Over-long phase / step (> CDB_METRICS_FIELD_STR_MAX). */
    require_rejected(rec(CDB_METRIC_COST_USD, "rej", "repo", "ingest", long_field, "s1", SCALE2,
                         v_010, 1, work, sizeof work),
                     "over-long phase field");
    require_rejected(rec(CDB_METRIC_COST_USD, "rej", "repo", "ingest", "design", long_field, SCALE2,
                         v_010, 1, work, sizeof work),
                     "over-long step field");

    /* Zero-length value (documented INVALID_ARG). */
    require_rejected(rec(CDB_METRIC_COST_USD, "rej", "repo", "ingest", "design", "s1", SCALE2, v_010,
                         0, work, sizeof work),
                     "zero-length value");

    /* Over-long value (> CDB_DEC_MAX_BYTES). */
    require_rejected(rec(CDB_METRIC_COST_USD, "rej", "repo", "ingest", "design", "s1", SCALE2,
                         long_val, sizeof long_val, work, sizeof work),
                     "over-long value (> CDB_DEC_MAX_BYTES)");

    /* Non-canonical decimal: a redundant leading 0x00 on a positive value.
     * {0x00, 0x0A} is the non-minimal encoding of {0x0A}; the exact-decimal
     * path must reject it rather than silently accept an ambiguous form. */
    {
        const uint8_t noncanon[2] = {0x00, 0x0A};
        require_rejected(rec(CDB_METRIC_COST_USD, "rej", "repo", "ingest", "design", "s1", SCALE2,
                             noncanon, 2, work, sizeof work),
                         "non-canonical decimal value");
    }

    /* Work buffer too small (documented BUFFER_TOO_SMALL). A 1-byte buffer
     * cannot hold the encoded point. */
    {
        uint8_t tiny[1];
        require_rejected(rec(CDB_METRIC_COST_USD, "rej", "repo", "ingest", "design", "s1", SCALE2,
                             v_010, 1, tiny, sizeof tiny),
                         "work buffer too small");
    }

#ifdef CDBS_CORE_LINK_ABUSE_CHAOS
    /* red->green lever: slip ONE valid sample into the reject-battery series
     * before the nothing-appended scan below. A correct impl would then make
     * that scan return a point, so the `n == 0` assertion fails -- proving the
     * nothing-appended check actually observes appends (load-bearing). */
    require_ok(rec(CDB_METRIC_COST_USD, "rej", "repo", "ingest", "design", "s1", SCALE2, v_010, 1,
                   work, sizeof work),
               "CHAOS: inject one valid sample into reject series");
#endif

    /* ------------------------------------------------------------------ *
     * 2) NOTHING appended by the reject battery: scanning run=rej must find
     *    the series missing => CDB_OK with zero points (fail-closed: no
     *    partial / phantom write survived a rejected call).
     * ------------------------------------------------------------------ */
    sel.metric = CDB_METRIC_COST_USD;
    sel.run = "rej";
    sel.repo = "repo";
    sel.role = "ingest";
    n = 123;
    require_ok(cdb_metrics_cost_scan(&db, store, &sel, INT64_MIN, INT64_MAX, scan_buf,
                                     sizeof scan_buf, points, 8, &n),
               "scan of reject series (missing => OK)");
    require(n == 0, "reject battery appended NOTHING (scan returns 0 points)");

    /* ------------------------------------------------------------------ *
     * 3) Read side fail-closed: a never-written series reads as OK/0 for both
     *    the drill-down scan and the grouped aggregate.
     * ------------------------------------------------------------------ */
    sel.run = "ghost";
    n = 123;
    require_ok(cdb_metrics_cost_scan(&db, store, &sel, INT64_MIN, INT64_MAX, scan_buf,
                                     sizeof scan_buf, points, 8, &n),
               "scan of missing series");
    require(n == 0, "missing series scan => 0 points, not an error");
    n = 123;
    require_ok(cdb_metrics_cost_sum_by_phase(&db, store, &sel, INT64_MIN, INT64_MAX, scan_buf,
                                             sizeof scan_buf, sum_rows, 8, &n),
               "sum_by_phase of missing series");
    require(n == 0, "missing series sum => 0 groups, not an error");

    /* ------------------------------------------------------------------ *
     * 4) Known-good multi-sample anchor: record three points across two
     *    phases into run=ok, then prove EXACT aggregation + ordered scan.
     *    design: 0.10 + 0.20 = 0.30 ({0x1E}); build: 0.05 ({0x05}).
     * ------------------------------------------------------------------ */
    {
        const uint8_t v_020[1] = {0x14}; /* 0.20 */
        const uint8_t v_005[1] = {0x05}; /* 0.05 */
        const uint8_t sum_030[1] = {0x1E};
        const uint8_t sum_005[1] = {0x05};
        size_t i;
        int saw_design = 0, saw_build = 0;

        require_ok(cdb_metrics_record_cost(&db, store, CDB_METRIC_COST_USD, "ok", "repo", "ingest",
                                           "design", "s1", SCALE2, v_010, 1, 100, work, sizeof work),
                   "record ok design 0.10 @ts100");
        require_ok(cdb_metrics_record_cost(&db, store, CDB_METRIC_COST_USD, "ok", "repo", "ingest",
                                           "build", "s2", SCALE2, v_005, 1, 200, work, sizeof work),
                   "record ok build 0.05 @ts200");
        require_ok(cdb_metrics_record_cost(&db, store, CDB_METRIC_COST_USD, "ok", "repo", "ingest",
                                           "design", "s3", SCALE2, v_020, 1, 300, work, sizeof work),
                   "record ok design 0.20 @ts300");

        sel.run = "ok";

        /* Drill-down scan: three points, oldest first (ts 100,200,300). */
        n = 0;
        require_ok(cdb_metrics_cost_scan(&db, store, &sel, INT64_MIN, INT64_MAX, scan_buf,
                                         sizeof scan_buf, points, 8, &n),
                   "scan ok series");
        require(n == 3, "scan returns all three points");
        require(points[0].ts == 100 && points[1].ts == 200 && points[2].ts == 300,
                "scan points are oldest-first by ts");
        require(points[0].value_scale == SCALE2 && points[0].value_len == 1 &&
                    points[0].value_unscaled_be[0] == 0x0A,
                "scan point0 value byte-exact 0.10");

        /* Grouped aggregate: exact decimal SUM per phase. */
        n = 0;
        require_ok(cdb_metrics_cost_sum_by_phase(&db, store, &sel, INT64_MIN, INT64_MAX, scan_buf,
                                                 sizeof scan_buf, sum_rows, 8, &n),
                   "sum_by_phase ok series");
        require(n == 2, "sum_by_phase returns exactly two phase groups");
        for (i = 0; i < n; i++) {
            if (sum_rows[i].key_len == 6 && memcmp(sum_rows[i].key, "design", 6) == 0) {
                require(sum_rows[i].value_scale == SCALE2 && sum_rows[i].value_len == 1 &&
                            memcmp(sum_rows[i].value_unscaled_be, sum_030, 1) == 0,
                        "design group SUM byte-exact 0.30");
                saw_design = 1;
            } else if (sum_rows[i].key_len == 5 && memcmp(sum_rows[i].key, "build", 5) == 0) {
                require(sum_rows[i].value_scale == SCALE2 && sum_rows[i].value_len == 1 &&
                            memcmp(sum_rows[i].value_unscaled_be, sum_005, 1) == 0,
                        "build group SUM byte-exact 0.05");
                saw_build = 1;
            } else {
                require(0, "unexpected phase group key");
            }
        }
        require(saw_design && saw_build, "both phase groups present");

        /* ---------------------------------------------------------------- *
         * 5) Read-side buffer-too-small: fail closed with NO partial emit.
         * ---------------------------------------------------------------- */
        n = 123;
        require(cdb_metrics_cost_scan(&db, store, &sel, INT64_MIN, INT64_MAX, scan_buf,
                                      sizeof scan_buf, points, 0, &n) == CDB_E_BUFFER_TOO_SMALL,
                "scan out_cap=0 with points => BUFFER_TOO_SMALL");
        require(n == 0, "scan buffer-too-small emits NOTHING (n_out == 0)");

        n = 123;
        require(cdb_metrics_cost_sum_by_phase(&db, store, &sel, INT64_MIN, INT64_MAX, scan_buf,
                                              sizeof scan_buf, sum_rows, 1, &n) ==
                    CDB_E_BUFFER_TOO_SMALL,
                "sum_by_phase rows_cap=1 with 2 phases => BUFFER_TOO_SMALL");
        require(n == 0, "sum_by_phase buffer-too-small emits NOTHING (n_rows == 0)");
    }

    require_ok(cdb_db_close(&db), "cdb_db_close");
    rmtree(dir);

    printf("test_core_link_abuse: PASS (fail-closed contract reachable + correct from serve)\n");
    return 0;
}
