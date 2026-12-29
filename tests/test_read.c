/* Core-linked test for the 0.5 read-only inspection surface (issue #19).
 *
 * The serve-only test (test_abi.c::test_catalog_and_row_scan) covers enumeration
 * and the document row scan. This one proves the branches serve alone cannot
 * reach, by creating RELATIONAL stores directly through combolite-core in the
 * same database file, then reading them back through the cdbs ABI:
 *   - a ROW-layout table enumerates (model RELATIONAL) and row-scans (its rows
 *     ride the shared document pool, so cdb_doc_next_live reads them);
 *   - a COLUMN-layout table enumerates but row-scans CDBS_E_UNSUPPORTED (the
 *     cdb_table_is_column gate);
 *   - a document pool created by serve coexists and scans normally.
 *
 * House style matches tests/test_core_link.c: plain C, no framework, a private
 * per-run temp dir, caller-owned bounded buffers, fail-closed (any unexpected
 * status aborts). It links combolite-core directly (ADR-0012) and opens the file
 * with the SAME on-disk header serve uses (little-endian, ADDR64, 4 KiB pages,
 * db_id 0x5D) so the serve handle can reopen it.
 */
#define _XOPEN_SOURCE 700

#include <ftw.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "combolite/cdb_common.h"
#include "combolite/cdb_env.h"
#include "combolite/cdb_value.h"

#include "cdb_db.h"
#include "cdb_doc.h"
#include "cdb_header.h"
#include "cdb_index.h"
#include "cdb_pager.h"
#include "cdb_table.h"

#include "combolite_serve/cdbs_abi.h"

#define PAGE_LOG2 10u
#define PAGE (1u << PAGE_LOG2)
#define NODES 64u

static int g_failures = 0;

static void check(int cond, const char *what)
{
    if (!cond) {
        fprintf(stderr, "test_read: FAIL: %s\n", what);
        g_failures++;
    }
}

static void die(const char *what)
{
    fprintf(stderr, "test_read: FATAL: %s\n", what);
    exit(2);
}

/* --- temp-dir harness (as test_abi.c / test_core_link.c) --- */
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
        fprintf(stderr, "test_read: warning: could not fully remove %s\n", dir);
}

/* --- core db scaffolding (caller-owned; the test may heap, it is not the core) --- */
static cdb_hostenv he;
static cdb_env env;
static uint8_t arena[(NODES * 2u + 2u) * PAGE];
static cdb_pager_node nodes[NODES];
static cdb_free_extent free_list[4096];
static uint8_t record_buf[2u * PAGE];
static uint8_t cat_work[64u * 1024u];
static cdb_index_entry cat_entries[1024];
static uint8_t cat_page[PAGE];
static uint8_t col_work[4u * 1024u * 1024u];
static cdb_db_config cfg;
static cdb_db db;
static uint8_t *doc_buffers;   /* sized at runtime via cdb_doc_buffers_size */
static uint8_t *table_buffers; /* sized at runtime via cdb_table_buffers_size */

static void open_core(const char *base)
{
    cdb_header h;
    size_t dbs = cdb_doc_buffers_size(PAGE, 64u * 1024u);
    size_t tbs = cdb_table_buffers_size(PAGE, 64u * 1024u);

    doc_buffers = malloc(dbs);
    table_buffers = malloc(tbs);
    if (doc_buffers == NULL || table_buffers == NULL)
        die("malloc core buffers");

    cdb_hostenv_init(&he, &env);
    memset(&cfg, 0, sizeof cfg);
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
    cfg.catalog_work.entries_cap = sizeof cat_entries / sizeof cat_entries[0];
    cfg.catalog_page = cat_page;
    cfg.doc_buffers = doc_buffers;
    cfg.table_buffers = table_buffers;
    cfg.col_work = col_work;
    cfg.col_work_size = sizeof col_work;
    cfg.durability = CDB_DURABILITY_FULL;

    memset(&h, 0, sizeof h);
    h.order = CDB_ORDER_LITTLE;
    h.layout_flags = CDB_LAYOUT_ADDR64;
    h.default_page_log2 = (uint8_t)PAGE_LOG2;
    memset(h.db_id, 0x5D, sizeof h.db_id); /* match serve's cdbs_store_open */

    if (cdb_db_open(&db, &env, base, &cfg, &h) != CDB_OK)
        die("cdb_db_open");
}

/* Creates a 2-column (id INT pk, name STRING) table of `layout` and inserts
 * `nrows` rows, returning its store id. */
static uint64_t make_table(const char *name, size_t name_len, unsigned layout, int nrows)
{
    cdb_table_column cols[2];
    cdb_table_def def;
    unsigned pk[1];
    uint64_t store = 0, fid_id = 0, fid_name = 0, entry = 0;
    int i;

    memset(cols, 0, sizeof cols);
    cols[0].name = "id";
    cols[0].name_len = 2;
    cols[0].type = CDB_TYPE_INT;
    cols[0].not_null = 1;
    cols[1].name = "name";
    cols[1].name_len = 4;
    cols[1].type = CDB_TYPE_STRING;
    pk[0] = 0;

    memset(&def, 0, sizeof def);
    def.columns = cols;
    def.ncolumns = 2;
    def.primary_key = pk;
    def.npk = 1;
    def.layout = layout;

    /* DDL (create + column-id resolution) runs outside a transaction; it is
     * auto-durable. Only the row inserts take a transaction. */
    if (cdb_table_create(&db, name, name_len, &def, &store) != CDB_OK)
        die("cdb_table_create");
    if (cdb_table_column_id(&db, store, "id", 2, &fid_id) != CDB_OK ||
        cdb_table_column_id(&db, store, "name", 4, &fid_name) != CDB_OK)
        die("cdb_table_column_id");

    if (cdb_tx_begin(&db, CDB_DURABILITY_FULL) != CDB_OK)
        die("tx_begin insert");
    for (i = 0; i < nrows; i++) {
        uint8_t rb[256];
        cdb_value_writer w;
        char nm[16];
        cdb_value_writer_init(&w, rb, sizeof rb, CDB_ORDER_LITTLE, CDB_DECIMAL_COMPACT);
        cdb_value_begin_object(&w);
        cdb_value_field(&w, fid_id); /* field ids ascend: id < name */
        cdb_value_write_int(&w, (int64_t)(i + 1));
        cdb_value_field(&w, fid_name);
        (void)snprintf(nm, sizeof nm, "row%d", i);
        cdb_value_write_string(&w, nm, strlen(nm));
        cdb_value_end_object(&w);
        if (w.error != CDB_OK)
            die("encode row");
        if (cdb_table_insert(&db, store, rb, cdb_value_writer_len(&w), &entry) != CDB_OK)
            die("cdb_table_insert");
    }
    if (cdb_tx_commit(&db) != CDB_OK)
        die("tx_commit insert");
    return store;
}

/* Counts rows a cdbs row scan yields for `store_id`; returns the final status so
 * the caller can assert OK (rows) vs an error (e.g. UNSUPPORTED). */
static cdbs_status scan_count(cdbs_store *s, uint64_t store_id, int *out_rows)
{
    uint64_t after = 0, eid = 0;
    uint8_t rb[CDBS_MAX_ROW_LEN];
    size_t rl = 0;
    int rdone = 0, rows = 0;
    cdbs_status rc;

    for (;;) {
        rc = cdbs_row_scan_next(s, store_id, after, &eid, rb, sizeof rb, &rl, &rdone);
        if (rc != CDBS_OK || rdone)
            break;
        after = eid;
        if (++rows > 64) {
            rc = CDBS_E_NOMEM; /* runaway guard */
            break;
        }
    }
    *out_rows = rows;
    return rc;
}

int main(void)
{
    const char *tmp = getenv("TMPDIR");
    char tmpl[256], dir[256], base[512];
    char *d;
    uint64_t row_store, col_store, docns_store = 0;
    cdbs_store *s = NULL;
    cdbs_collection col;
    int done = 0, rows = 0;
    uint64_t after;
    int saw_row = 0, saw_col = 0, saw_doc = 0;

    if (tmp == NULL || tmp[0] == '\0')
        tmp = "/tmp";
    (void)snprintf(tmpl, sizeof tmpl, "%s/cdbs_read_XXXXXX", tmp);
    d = mkdtemp(tmpl);
    if (d == NULL)
        die("mkdtemp");
    (void)snprintf(dir, sizeof dir, "%s", d);
    (void)snprintf(base, sizeof base, "%s/db", d);

    /* 1. Write two relational tables (row + columnar) through core. */
    open_core(base);
    row_store = make_table("widgets", 7, CDB_TABLE_LAYOUT_ROW, 2);
    col_store = make_table("metrics_col", 11, CDB_TABLE_LAYOUT_COLUMN, 1);
    if (cdb_db_close(&db) != CDB_OK)
        die("cdb_db_close");

    /* 2. Open the SAME file through serve, which adds a document pool. */
    if (cdbs_store_open(&s, base, "docns") != CDBS_OK || s == NULL)
        die("cdbs_store_open");
    check(cdbs_kv_put(s, (const uint8_t *)"k", 1, (const uint8_t *)"v", 1) == CDBS_OK,
          "read: seed the document pool");

    /* 3. Enumerate: the two tables + the document pool, with the right models. */
    after = 0;
    for (;;) {
        cdbs_status rc = cdbs_catalog_next(s, after, &col, &done);
        check(rc == CDBS_OK, "read: catalog_next OK");
        if (rc != CDBS_OK || done)
            break;
        if (col.store_id == row_store) {
            saw_row = 1;
            check(col.model == (uint32_t)CDBS_MODEL_RELATIONAL, "read: widgets is RELATIONAL");
        } else if (col.store_id == col_store) {
            saw_col = 1;
            check(col.model == (uint32_t)CDBS_MODEL_RELATIONAL, "read: metrics_col is RELATIONAL");
        } else {
            saw_doc = 1;
            docns_store = col.store_id;
            check(col.model == (uint32_t)CDBS_MODEL_DOCUMENT, "read: docns is DOCUMENT");
        }
        after = col.store_id;
    }
    check(saw_row && saw_col && saw_doc, "read: all three stores enumerated");

    /* 4. Row-layout relational scans its rows (shared document pool). */
    check(scan_count(s, row_store, &rows) == CDBS_OK, "read: row-table scan OK");
    check(rows == 2, "read: row-table has two rows");

    /* 5. Columnar relational row-scan is UNSUPPORTED (the is_column gate). */
    check(scan_count(s, col_store, &rows) == CDBS_E_UNSUPPORTED,
          "read: columnar-table scan is UNSUPPORTED");

    /* 6. The document pool scans normally. */
    check(scan_count(s, docns_store, &rows) == CDBS_OK, "read: document scan OK");
    check(rows == 1, "read: document pool has one row");

    cdbs_store_close(s);
    free(doc_buffers);
    free(table_buffers);
    rmtree(dir);

    if (g_failures != 0) {
        fprintf(stderr, "test_read: %d check(s) FAILED\n", g_failures);
        return 1;
    }
    printf("test_read: PASS (0.5 read surface over relational + document)\n");
    return 0;
}
