/* combolite-serve <-> combolite-core coupling smoke test (ADR-0014 M1b step 1).
 *
 * Proves the FOUNDATIONAL coupling only: the pinned combolite-core submodule is
 * present, its CONCURRENT host profile builds and links, and the cdb_metrics
 * Cost engine model is reachable + correct from a serve translation unit. It
 * binds the core's public host (POSIX) environment -- the same env the serving
 * layer will use in M1b-2, not a test-only helper -- opens a core cdb_db,
 * creates a cdb_ts store, records one Cost sample via cdb_metrics_record_cost,
 * then reads it back BYTE-EXACT via cdb_metrics_cost_scan and
 * cdb_metrics_cost_sum_by_phase on series "g/cost/usd". No ingest/read endpoint
 * and no tenant derivation are built here (that is M1b-2) -- this is the build
 * wiring + the round-trip proof.
 *
 * House style: deterministic + self-contained (a private per-run temp dir,
 * fixed synthetic literals, no network, no shared mutable state), caller-owned
 * bounded work buffers, and fail-closed -- every non-CDB_OK status aborts rather
 * than asserting success on garbage. The temp dir is removed on exit. Plain C +
 * fail-closed checks, no test framework, to keep combolite-serve dependency-free
 * (Efficiency tenet).
 *
 * red->green: building with -DCDBS_CORE_LINK_CHAOS=ON corrupts the recorded cost
 * value, so the exact-readback checks FAIL -- proving the round-trip is
 * load-bearing (ADR-0008). Without the define the test passes. The lever is
 * serve-local and does NOT reuse core's own CDB_METRICS_CHAOS (the pinned core
 * is never modified -- ADR-0006). */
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

/* Page/pager sizing (caller-owned static BSS, no heap of ours). */
#define PAGE_LOG2 10u
#define PAGE (1u << PAGE_LOG2)
#define NODES 16u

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

/* Shared caller-owned work buffers (no heap). */
static uint8_t work[CDB_METRICS_RECORD_WORK_MIN];
static uint8_t scan_buf[8u * PAGE];
static cdb_metrics_sum_row sum_rows[8];
static cdb_metrics_point points[8];

/* Fail-closed abort: a core call that did not return CDB_OK is a coupling/API
 * failure; stop rather than proceed on garbage. */
static void require_ok(cdb_status st, const char *what)
{
    if (st != CDB_OK) {
        fprintf(stderr, "test_core_link: FAIL: %s returned status %d\n", what, (int)st);
        exit(1);
    }
}

static void require(int cond, const char *what)
{
    if (!cond) {
        fprintf(stderr, "test_core_link: FAIL: %s\n", what);
        exit(1);
    }
}

static int rm_entry(const char *path, const struct stat *sb, int type, struct FTW *ftw)
{
    (void)sb;
    (void)type;
    (void)ftw;
    return remove(path); /* files before their parent dir (FTW_DEPTH) */
}

static void rmtree(const char *dir)
{
    /* Best-effort cleanup of the private temp tree; not load-bearing for the
     * assertions, so a failure here only warns. */
    if (nftw(dir, rm_entry, 8, FTW_DEPTH | FTW_PHYS) != 0)
        fprintf(stderr, "test_core_link: warning: could not fully remove %s\n", dir);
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

int main(void)
{
    uint64_t store = 0;
    size_t n = 0;
    cdb_metrics_selector sel;
    const char *tmp;
    char tmpl[256];
    char base[300];
    char *dir;

    /* 0.10 at scale 2 (money): the single Cost sample we record then read back.
     * Shortest big-endian two's-complement unscaled integer = {0x0A} = 10. */
    const uint8_t expect_unscaled[1] = {0x0A};
    uint8_t written_unscaled[1] = {0x0A};
    const uint64_t expect_scale = 2;

#ifdef CDBS_CORE_LINK_CHAOS
    /* red->green: corrupt the written value so the exact-readback checks below
     * MUST fail. Proves the round-trip assertions are load-bearing. */
    written_unscaled[0] = 0x14; /* 0.20, not 0.10 */
#endif

    tmp = getenv("TMPDIR");
    if (tmp == NULL || tmp[0] == '\0')
        tmp = "/tmp";
    (void)snprintf(tmpl, sizeof tmpl, "%s/cdbs_core_link_XXXXXX", tmp);
    dir = mkdtemp(tmpl);
    require(dir != NULL, "mkdtemp created a private temp dir");
    (void)snprintf(base, sizeof base, "%s/db", dir);

    cdb_hostenv_init(&he, &env);
    init_cfg();

    require_ok(open_db(base), "cdb_db_open (host/concurrent)");
    require_ok(cdb_ts_create(&db, "cost", 4, CDB_TS_LATE_ACCEPT, 0, &store), "cdb_ts_create");

    /* Record one Cost sample: USD meter, series "g/cost/usd", tags
     * {run=r1, repo=combolite-serve, role=ingest}, payload {phase=design,
     * step=s1, value=0.10}. Caller-owned `work`; its own transaction. */
    require_ok(cdb_metrics_record_cost(&db, store, CDB_METRIC_COST_USD, "r1", "combolite-serve",
                                       "ingest", "design", "s1", expect_scale, written_unscaled, 1,
                                       100 /* ts */, work, sizeof work),
               "cdb_metrics_record_cost");

    /* Drill-down scan: exactly one point, byte-exact value + the convention. */
    sel.metric = CDB_METRIC_COST_USD;
    sel.run = "r1";
    sel.repo = "combolite-serve";
    sel.role = "ingest";
    n = 0;
    require_ok(cdb_metrics_cost_scan(&db, store, &sel, INT64_MIN, INT64_MAX, scan_buf,
                                     sizeof scan_buf, points, 8, &n),
               "cdb_metrics_cost_scan");
    require(n == 1, "scan returned exactly one point");
    require(points[0].ts == 100, "scanned ts matches");
    require(points[0].phase_len == 6 && memcmp(points[0].phase, "design", 6) == 0,
            "scanned phase == \"design\"");
    require(points[0].step_len == 2 && memcmp(points[0].step, "s1", 2) == 0,
            "scanned step == \"s1\"");
    require(points[0].value_scale == expect_scale, "scanned value scale == 2");
    require(points[0].value_len == 1, "scanned value length == 1");
    require(memcmp(points[0].value_unscaled_be, expect_unscaled, 1) == 0,
            "scanned value byte-exact == 0.10");

    /* Aggregate read grouped by phase: one phase, exact SUM == the one sample. */
    n = 0;
    require_ok(cdb_metrics_cost_sum_by_phase(&db, store, &sel, INT64_MIN, INT64_MAX, scan_buf,
                                             sizeof scan_buf, sum_rows, 8, &n),
               "cdb_metrics_cost_sum_by_phase");
    require(n == 1, "sum_by_phase returned exactly one group");
    require(sum_rows[0].key_len == 6 && memcmp(sum_rows[0].key, "design", 6) == 0,
            "sum_by_phase group key == \"design\"");
    require(sum_rows[0].value_scale == expect_scale, "summed value scale == 2");
    require(sum_rows[0].value_len == 1, "summed value length == 1");
    require(memcmp(sum_rows[0].value_unscaled_be, expect_unscaled, 1) == 0,
            "summed value byte-exact == 0.10");

    require_ok(cdb_db_close(&db), "cdb_db_close");

    rmtree(dir);

    printf("test_core_link: PASS (core<->serve cdb_metrics round-trip exact)\n");
    return 0;
}
