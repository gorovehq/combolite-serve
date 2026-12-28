/* combolite-serve: the C ABI (port) for KV over a core table -- slice B0a.
 *
 * Implements cdbs_abi.h by COMPOSING combolite-core's relational store (cdb_table
 * on cdb_db); the pinned core is never modified (ADR-0006/0012). One namespace is
 * one table, and one pair is one row (docs/design/kv-on-core-table.md):
 *
 *   digest  binary, primary key   SHA-256 of the key
 *   key     binary                the exact key bytes
 *   value   binary                the value
 *
 * The primary key is what makes a key unique: when two handles, in one process or
 * several, add the same new key at once, the core refuses the later commit and the
 * write is retried here (serve#25). The digest is indexed instead of the key
 * because the core's index can't hold every key of CDBS_MAX_KEY_LEN bytes. The
 * handle keeps no list of keys: every call looks its key up in the table.
 *
 * Discipline (ADR-0011):
 *   - CWE-190: every untrusted length is bounded against a CDBS_MAX_* constant
 *     BEFORE any arithmetic / allocation / memcpy; size math uses the checked
 *     helpers below; nothing is computed on an unchecked length.
 *   - RAII: the handle owns every heap buffer + the core db; store_free() releases
 *     whatever is non-NULL, so partial-open failure (any step) leaks nothing and
 *     no half-built handle escapes (*out stays NULL on error). close frees once.
 *
 * The core's own headers are consumed from its src/ directly (ADR-0012: the core
 * exposes src/ only as PRIVATE on the `combolite` target); this translation unit
 * is the only place core types are in scope -- none crosses the ABI.
 */
#include "combolite_serve/cdbs_abi.h"

#include <stdlib.h>
#include <string.h>

#include "combolite/cdb_common.h"
#include "combolite/cdb_crypto.h"
#include "combolite/cdb_env.h"
#include "combolite/cdb_value.h"

#include "cdb_catalog.h"
#include "cdb_db.h"
#include "cdb_doc.h"
#include "cdb_header.h"
#include "cdb_index.h"
#include "cdb_pager.h"
#include "cdb_table.h"

/* Handle validity sentinels: a live handle carries LIVE; close poisons to DEAD.
 * Guards NULL / never-opened / already-closed misuse fail-closed (reading a
 * freed handle is undefined, as with any C pointer -- callers null after close). */
#define CDBS_STORE_MAGIC_LIVE 0x43425341u /* "CBSA" */
#define CDBS_STORE_MAGIC_DEAD 0xDEAD0B0Au

/* The table's columns, in definition order. */
enum { COL_DIGEST = 0, COL_KEY = 1, COL_VALUE = 2, COL_COUNT = 3 };
static const char *const COL_NAMES[COL_COUNT] = { "digest", "key", "value" };

/* Room for a row beyond its value: the key, the digest and the encoding around
 * the three fields. */
#define CDBS_ROW_OVERHEAD ((size_t)2048u)
/* An encoded array holding one digest: a primary key as cdb_table_find takes it. */
#define CDBS_PK_BUF ((size_t)128u)
/* Unique-key staging for one transaction, which writes at most one row. */
#define CDBS_IDX_STAGE ((size_t)4096u)

/* How long a write keeps retrying after losing to other writers, and the pauses
 * between tries. A write that runs out of time returns CDBS_E_AGAIN. */
#define CDBS_WRITE_WAIT_NS ((int64_t)5000000000)
#define CDBS_WRITE_TRIES_MAX 2000u
#define CDBS_BACKOFF_MIN_NS ((int64_t)500000)
#define CDBS_BACKOFF_MAX_NS ((int64_t)16000000)

/* Fixed page-size class for the composed core db (4 KiB). */
#define CDBS_PAGE_LOG2 12u
#define CDBS_PAGE ((size_t)1u << CDBS_PAGE_LOG2)

/* The keys as cdbs_kv_count last saw them: key i is bytes[ends[i-1] .. ends[i]). */
typedef struct cdbs_key_list {
    uint8_t *bytes;
    size_t bytes_len;
    size_t bytes_cap;
    size_t *ends;
    size_t count;
    size_t ends_cap;
} cdbs_key_list;

/* PRIVATE layout of the opaque handle. All pointers are owner-bound: store_free
 * releases every non-NULL one exactly once. */
struct cdbs_store {
    uint32_t magic;

    /* Core database + its host environment (by value; env points into he). */
    cdb_db db;
    cdb_hostenv he;
    cdb_env env;
    int db_open;       /* 1 once cdb_db_open succeeded (so close calls cdb_db_close) */
    uint64_t store_id; /* the core table named by `namespace` */
    uint64_t col[COL_COUNT]; /* its columns' field IDs */

    /* Caller-owned core config buffers, all heap, outliving the db. */
    cdb_db_config cfg;
    uint8_t *arena;
    cdb_pager_node *nodes;
    cdb_free_extent *free_list;
    uint8_t *record_buf;
    uint8_t *cat_work_bytes;
    cdb_index_entry *cat_entries;
    uint8_t *cat_page;
    uint8_t *doc_buffers;
    uint8_t *doc_stage;
    uint8_t *table_buffers;
    uint8_t *idx_stage;

    /* Serve work buffers: encode (build a row) and decode (cdb_table_get). */
    uint8_t *enc_buf;
    size_t enc_cap;
    uint8_t *dec_buf;
    size_t dec_cap;

    /* Namespace label (owned copy, NUL-terminated) + the enumeration snapshot. */
    char *ns;
    size_t ns_len;
    cdbs_key_list keys;
    int have_keys; /* 1 once a snapshot was taken */
};

/* --------------------------------------------------------- checked arithmetic
 * Saturating add that fails closed on overflow (CWE-190). Inputs here are always
 * already bounded by CDBS_MAX_*, so overflow is unreachable in practice; the
 * guard is defense in depth so no unchecked add ever feeds an allocation. */
static int cdbs_add_size(size_t a, size_t b, size_t *out)
{
    if (a > SIZE_MAX - b)
        return 0; /* would overflow */
    *out = a + b;
    return 1;
}

/* Maps a core cdb_status to the ABI's cdbs_status. Losing to another process, or
 * not getting its turn in time, is CDBS_E_AGAIN; anything unexpected is
 * CDBS_E_INTERNAL (fail-closed: not a caller contract outcome). */
static cdbs_status map_core_status(cdb_status st)
{
    switch (st) {
    case CDB_OK:
        return CDBS_OK;
    case CDB_E_NOT_FOUND:
        return CDBS_E_NOT_FOUND;
    case CDB_E_COLLISION:
    case CDB_E_BUSY:
    case CDB_E_TIMEOUT:
        return CDBS_E_AGAIN;
    default:
        return CDBS_E_INTERNAL;
    }
}

static void key_list_free(cdbs_key_list *l)
{
    free(l->bytes);
    free(l->ends);
    memset(l, 0, sizeof *l);
}

/* ------------------------------------------------------------- RAII teardown
 * Releases every resource the handle owns, in reverse acquisition order, then
 * frees the handle itself. Safe on a partially-built handle (every field is
 * NULL/zero until acquired). Does NOT read the magic (callers gate on it). */
static void store_free(cdbs_store *s)
{
    if (s == NULL)
        return;

    if (s->db_open)
        (void)cdb_db_close(&s->db); /* best-effort: we are tearing down regardless */

    key_list_free(&s->keys);
    free(s->ns);
    free(s->dec_buf);
    free(s->enc_buf);
    free(s->idx_stage);
    free(s->table_buffers);
    free(s->doc_stage);
    free(s->doc_buffers);
    free(s->cat_page);
    free(s->cat_entries);
    free(s->cat_work_bytes);
    free(s->record_buf);
    free(s->free_list);
    free(s->nodes);
    free(s->arena);

    s->magic = CDBS_STORE_MAGIC_DEAD;
    free(s);
}

/* Allocates the core config buffers and wires cfg. Returns CDBS_OK or
 * CDBS_E_NOMEM (caller tears the handle down on failure). */
static cdbs_status store_alloc_buffers(cdbs_store *s)
{
    const size_t page = CDBS_PAGE;
    const size_t node_cap = 128u;
    const size_t free_cap = 4096u;
    /* The catalog index needs at least this many work entries for the page size
     * (cdb_index setup rejects a smaller cap, CDB_E_INVALID_ARG). */
    const size_t cat_entries_cap = cdb_index_entries_needed(page);
    /* doc_max: the largest encoded row. */
    const size_t doc_max = CDBS_MAX_VAL_LEN + CDBS_ROW_OVERHEAD;
    size_t arena_size;
    size_t record_sz;
    size_t cat_work_sz;
    size_t doc_bufs_sz;
    size_t doc_stage_sz = 8u * page;

    /* All sizes below are built from compile-time constants bounded well under
     * SIZE_MAX; the checked add is defense in depth (CWE-190). */
    arena_size = (node_cap * 2u + 2u) * page;
    if (!cdbs_add_size(doc_max, 2u * page, &record_sz))
        return CDBS_E_NOMEM;
    cat_work_sz = cdb_index_work_size(page);
    if (cat_work_sz < 32u * 1024u)
        cat_work_sz = 32u * 1024u;
    doc_bufs_sz = cdb_doc_buffers_size(page, doc_max);

    s->arena = malloc(arena_size);
    s->nodes = calloc(node_cap, sizeof *s->nodes);
    s->free_list = calloc(free_cap, sizeof *s->free_list);
    s->record_buf = malloc(record_sz);
    s->cat_work_bytes = malloc(cat_work_sz);
    s->cat_entries = calloc(cat_entries_cap, sizeof *s->cat_entries);
    s->cat_page = malloc(page);
    s->doc_buffers = malloc(doc_bufs_sz);
    s->doc_stage = malloc(doc_stage_sz);
    s->table_buffers = malloc(cdb_table_buffers_size(page, doc_max));
    s->idx_stage = malloc(CDBS_IDX_STAGE);
    s->enc_cap = doc_max;
    s->enc_buf = malloc(s->enc_cap);
    s->dec_cap = doc_max + 1024u; /* cdb_table_get may ask for a little more than the row */
    s->dec_buf = malloc(s->dec_cap);

    if (s->arena == NULL || s->nodes == NULL || s->free_list == NULL || s->record_buf == NULL ||
        s->cat_work_bytes == NULL || s->cat_entries == NULL || s->cat_page == NULL ||
        s->doc_buffers == NULL || s->doc_stage == NULL || s->table_buffers == NULL ||
        s->idx_stage == NULL || s->enc_buf == NULL || s->dec_buf == NULL)
        return CDBS_E_NOMEM;

    memset(&s->cfg, 0, sizeof s->cfg);
    s->cfg.pager.arena = s->arena;
    s->cfg.pager.arena_size = arena_size;
    s->cfg.pager.nodes = s->nodes;
    s->cfg.pager.node_cap = (unsigned)node_cap;
    s->cfg.pager.free_list = s->free_list;
    s->cfg.pager.free_cap = (unsigned)free_cap;
    s->cfg.record_buf = s->record_buf;
    s->cfg.record_buf_size = record_sz;
    s->cfg.catalog_work.bytes = s->cat_work_bytes;
    s->cfg.catalog_work.bytes_size = cat_work_sz;
    s->cfg.catalog_work.entries = s->cat_entries;
    s->cfg.catalog_work.entries_cap = (unsigned)cat_entries_cap;
    s->cfg.catalog_page = s->cat_page;
    s->cfg.doc_buffers = s->doc_buffers;
    s->cfg.doc_max = doc_max;
    s->cfg.doc_stage = s->doc_stage;
    s->cfg.doc_stage_size = doc_stage_sz;
    s->cfg.table_buffers = s->table_buffers;
    s->cfg.idx_stage = s->idx_stage;
    s->cfg.idx_stage_size = CDBS_IDX_STAGE;
    s->cfg.durability = CDB_DURABILITY_FULL;
    return CDBS_OK;
}

/* Creates the namespace's table: one core commit, so no other process can see it
 * half made. CDB_E_EXISTS if another process created it first. */
static cdb_status create_table(cdbs_store *s)
{
    cdb_table_column cols[COL_COUNT];
    const unsigned pk[1] = { COL_DIGEST };
    cdb_table_def def;
    size_t i;

    memset(cols, 0, sizeof cols);
    for (i = 0; i < COL_COUNT; i++) {
        cols[i].name = COL_NAMES[i];
        cols[i].name_len = strlen(COL_NAMES[i]);
        cols[i].type = CDB_TYPE_BINARY;
        cols[i].not_null = 1;
    }
    memset(&def, 0, sizeof def);
    def.columns = cols;
    def.ncolumns = COL_COUNT;
    def.primary_key = pk;
    def.npk = 1u;
    def.keep = 1u; /* only the current value: no history */
    return cdb_table_create(&s->db, s->ns, s->ns_len, &def, &s->store_id);
}

/* Checks that the namespace's store has exactly the layout create_table makes,
 * and loads its field IDs. A document store is what ABI 0.4 and earlier wrote:
 * it is refused by name, never read or changed. */
static cdbs_status check_table(cdbs_store *s)
{
    cdb_store_info info;
    cdb_table_column_info cols[COL_COUNT];
    unsigned n = 0;
    uint32_t version = 0;
    uint32_t keep = 0;
    cdb_status st;
    size_t i, j;

    st = cdb_catalog_get_store(cdb_db_catalog(&s->db), s->store_id, &info);
    if (st != CDB_OK)
        return map_core_status(st);
    if (info.model == CDB_MODEL_DOCUMENT)
        return CDBS_E_OLD_LAYOUT;
    if (info.model != CDB_MODEL_RELATIONAL)
        return CDBS_E_INVALID_ARG;

    st = cdb_table_describe(&s->db, s->store_id, cols, COL_COUNT, &n, &version, &keep);
    if (st != CDB_OK)
        return map_core_status(st);
    if (n != COL_COUNT || keep != 1u)
        return CDBS_E_INVALID_ARG; /* some other application's table */
    for (i = 0; i < COL_COUNT; i++) {
        st = cdb_table_column_id(&s->db, s->store_id, COL_NAMES[i], strlen(COL_NAMES[i]),
                                 &s->col[i]);
        if (st == CDB_E_NOT_FOUND)
            return CDBS_E_INVALID_ARG;
        if (st != CDB_OK)
            return map_core_status(st);
        for (j = 0; j < COL_COUNT; j++)
            if (cols[j].field_id == s->col[i] &&
                (cols[j].type != CDB_TYPE_BINARY || !cols[j].not_null ||
                 cols[j].primary != (i == COL_DIGEST)))
                return CDBS_E_INVALID_ARG;
    }
    return CDBS_OK;
}

/* Opens the core db at `path` and finds or creates the table `ns`. */
static cdbs_status store_open_core(cdbs_store *s, const char *path)
{
    cdb_header h;
    cdb_status st;
    uint64_t id = 0;
    int found = 0;

    cdb_hostenv_init(&s->he, &s->env);

    memset(&h, 0, sizeof h);
    h.order = CDB_ORDER_LITTLE;
    h.layout_flags = CDB_LAYOUT_ADDR64;
    h.default_page_log2 = (uint8_t)CDBS_PAGE_LOG2;
    memset(h.db_id, 0x5D, sizeof h.db_id);

    st = cdb_db_open(&s->db, &s->env, path, &s->cfg, &h);
    if (st != CDB_OK)
        return st == CDB_E_NOT_FOUND ? CDBS_E_INTERNAL : map_core_status(st);
    s->db_open = 1;

    st = cdb_db_find_store(&s->db, s->ns, s->ns_len, &id, &found);
    if (st == CDB_OK && !found) {
        st = create_table(s);
        if (st == CDB_E_EXISTS) /* another process got there first: use its table */
            st = cdb_db_find_store(&s->db, s->ns, s->ns_len, &id, &found);
        else if (st == CDB_OK) {
            id = s->store_id;
            found = 1;
        }
    }
    if (st != CDB_OK || !found)
        return found || st != CDB_OK ? map_core_status(st) : CDBS_E_INTERNAL;
    s->store_id = id;
    return check_table(s);
}

cdbs_status cdbs_store_open(cdbs_store **out, const char *path, const char *namespace)
{
    cdbs_store *s;
    size_t ns_len;
    cdbs_status rc;

    if (out == NULL)
        return CDBS_E_INVALID_ARG;
    *out = NULL; /* fail-closed: no half-built handle escapes */
    if (path == NULL || namespace == NULL)
        return CDBS_E_INVALID_ARG;

    ns_len = strlen(namespace);
    if (ns_len == 0)
        return CDBS_E_INVALID_ARG;
    if (ns_len > CDBS_MAX_NAMESPACE_LEN)
        return CDBS_E_TOO_LARGE;

    s = calloc(1, sizeof *s);
    if (s == NULL)
        return CDBS_E_NOMEM;
    s->magic = CDBS_STORE_MAGIC_LIVE;

    /* Owned namespace copy (NUL-terminated). ns_len bounded above, +1 cannot
     * overflow (CWE-190). */
    s->ns = malloc(ns_len + 1u);
    if (s->ns == NULL) {
        store_free(s);
        return CDBS_E_NOMEM;
    }
    memcpy(s->ns, namespace, ns_len);
    s->ns[ns_len] = '\0';
    s->ns_len = ns_len;

    rc = store_alloc_buffers(s);
    if (rc != CDBS_OK) {
        store_free(s); /* releases the partial acquisitions */
        return rc;
    }

    rc = store_open_core(s, path);
    if (rc != CDBS_OK) {
        store_free(s); /* partial-open: core (if opened) + all buffers freed */
        return rc;
    }

    *out = s;
    return CDBS_OK;
}

/* ----------------------------------------------------------------------- rows */

/* Encodes one row into s->enc_buf; sets *row_len. */
static cdbs_status encode_row(cdbs_store *s, const uint8_t *key, size_t klen, const uint8_t *val,
                              size_t vlen, size_t *row_len)
{
    uint8_t digest[CDB_CRYPTO_HASH_SIZE];
    cdb_value_writer w;
    size_t i;

    if (cdb_crypto_sha256(key, klen, digest) != CDB_OK)
        return CDBS_E_INTERNAL;
    cdb_value_writer_init(&w, s->enc_buf, s->enc_cap, CDB_ORDER_LITTLE, CDB_DECIMAL_COMPACT);
    cdb_value_begin_object(&w);
    /* The core numbers a new table's columns in order, so these IDs ascend, as the
     * encoding requires; the writer's sticky error catches it if they ever don't. */
    for (i = 0; i < COL_COUNT; i++) {
        cdb_value_field(&w, s->col[i]);
        if (i == COL_DIGEST)
            cdb_value_write_binary(&w, digest, sizeof digest);
        else if (i == COL_KEY)
            cdb_value_write_binary(&w, key, klen);
        else
            cdb_value_write_binary(&w, val, vlen);
    }
    cdb_value_end_object(&w);
    if (w.error != CDB_OK)
        return CDBS_E_INTERNAL; /* enc_buf holds the largest row; a failure is internal */
    *row_len = cdb_value_writer_len(&w);
    return CDBS_OK;
}

/* Reads row `entry` into s->dec_buf and points *key and *value into it. */
static cdb_status read_row(cdbs_store *s, uint64_t entry, cdb_value *key, cdb_value *value)
{
    cdb_value row;
    size_t len = 0;
    int has_key = 0;
    int has_value = 0;
    cdb_status st;

    st = cdb_table_get(&s->db, s->store_id, entry, s->dec_buf, s->dec_cap, &len);
    if (st != CDB_OK)
        return st;
    if (cdb_value_read(s->dec_buf, len, CDB_ORDER_LITTLE, &row) != CDB_OK ||
        row.type != CDB_TYPE_OBJECT ||
        cdb_value_object_get(&row, CDB_ORDER_LITTLE, s->col[COL_KEY], key, &has_key) != CDB_OK ||
        cdb_value_object_get(&row, CDB_ORDER_LITTLE, s->col[COL_VALUE], value, &has_value) !=
            CDB_OK ||
        !has_key || !has_value || key->type != CDB_TYPE_BINARY || value->type != CDB_TYPE_BINARY)
        return CDB_E_CORRUPT;
    return CDB_OK;
}

/* Finds the row of `key` in this handle's view; CDB_E_NOT_FOUND if it has none.
 * *value points into s->dec_buf. The stored key is compared in full, so a digest
 * shared by two keys is an error and never another key's value. */
static cdb_status find_row(cdbs_store *s, const uint8_t *key, size_t klen, uint64_t *entry,
                           cdb_value *value)
{
    uint8_t digest[CDB_CRYPTO_HASH_SIZE];
    uint8_t pk[CDBS_PK_BUF];
    cdb_value_writer w;
    cdb_value stored;
    int found = 0;
    cdb_status st;

    st = cdb_crypto_sha256(key, klen, digest);
    if (st != CDB_OK)
        return st;
    cdb_value_writer_init(&w, pk, sizeof pk, CDB_ORDER_LITTLE, CDB_DECIMAL_COMPACT);
    cdb_value_begin_array(&w);
    cdb_value_write_binary(&w, digest, sizeof digest);
    cdb_value_end_array(&w);
    if (w.error != CDB_OK)
        return w.error;
    st = cdb_table_find(&s->db, s->store_id, pk, cdb_value_writer_len(&w), entry, &found);
    if (st != CDB_OK)
        return st;
    if (!found)
        return CDB_E_NOT_FOUND;
    st = read_row(s, *entry, &stored, value);
    if (st != CDB_OK)
        return st == CDB_E_NOT_FOUND ? CDB_E_CORRUPT : st; /* the index named a missing row */
    if (stored.payload_len != klen || memcmp(stored.payload, key, klen) != 0)
        return CDB_E_CORRUPT;
    return CDB_OK;
}

/* --------------------------------------------------------------------- writes */

/* One write, as asked for by put, del or cas. */
typedef struct cdbs_write {
    enum { WRITE_PUT, WRITE_DEL, WRITE_CAS } op;
    const uint8_t *key;
    size_t klen;
    size_t row_len;          /* the new row, encoded in s->enc_buf (put, cas) */
    const uint8_t *expected; /* cas */
    size_t elen;
} cdbs_write;

/* What one try came to. */
typedef enum cdbs_try {
    TRY_DONE, /* *rc is the answer */
    TRY_LOST, /* another writer got in first; nothing was written */
    TRY_BUSY  /* another process held what was needed; nothing was written */
} cdbs_try;

/* Tries the write once, in one transaction. The lookup is inside it: the begin
 * moves this handle to the newest archive state, and the core refuses the commit
 * if another writer changed the row, or added one with the same digest, since. */
static cdbs_try write_once(cdbs_store *s, const cdbs_write *w, cdbs_status *rc)
{
    uint64_t entry = 0;
    cdb_value current;
    cdb_status st;
    int found;

    st = cdb_tx_begin(&s->db, CDB_DURABILITY_DEFAULT);
    if (st != CDB_OK) {
        *rc = map_core_status(st);
        return *rc == CDBS_E_AGAIN ? TRY_BUSY : TRY_DONE;
    }

    st = find_row(s, w->key, w->klen, &entry, &current);
    found = st == CDB_OK;
    if (st != CDB_OK && st != CDB_E_NOT_FOUND)
        goto abort_tx;
    if (!found && w->op != WRITE_PUT)
        goto abort_tx; /* NOT_FOUND */
    if (w->op == WRITE_CAS && (current.payload_len != w->elen ||
                               (w->elen > 0 && memcmp(current.payload, w->expected, w->elen) != 0))) {
        (void)cdb_tx_abort(&s->db);
        *rc = CDBS_E_AGAIN; /* current != expected: the caller must read it again */
        return TRY_DONE;
    }

#ifdef CDBS_ABI_CHAOS
    /* red->green: skip the delete / swap so the assertions on their effect go RED. */
    if (w->op != WRITE_PUT) {
        (void)cdb_tx_abort(&s->db);
        *rc = CDBS_OK;
        return TRY_DONE;
    }
#endif

    if (w->op == WRITE_DEL)
        st = cdb_table_delete(&s->db, s->store_id, entry);
    else if (found)
        st = cdb_table_replace(&s->db, s->store_id, entry, s->enc_buf, w->row_len);
    else
        st = cdb_table_insert(&s->db, s->store_id, s->enc_buf, w->row_len, &entry);
    if (st != CDB_OK)
        goto abort_tx;

    /* A commit ends the transaction whether or not it succeeds. Only a collision
     * is certain to have written nothing; after any other error the write may
     * still be in the journal, so it is never retried here. */
    st = cdb_tx_commit(&s->db);
    if (st == CDB_E_COLLISION)
        return TRY_LOST;
    *rc = st == CDB_OK ? CDBS_OK : CDBS_E_INTERNAL;
    return TRY_DONE;

abort_tx:
    (void)cdb_tx_abort(&s->db);
    *rc = map_core_status(st);
    return *rc == CDBS_E_AGAIN ? TRY_BUSY : TRY_DONE;
}

/* Whether another process or handle may hold committed changes that are not in
 * the archive yet, and that this handle therefore can't see. */
static int may_miss_changes(cdbs_store *s)
{
    int r;
    cdb_db_lock(&s->db);
    r = s->db.coord.live_others > 0 || s->db.coord.journals_others > 0;
    cdb_db_unlock(&s->db);
    return r;
}

static int64_t now_ns(cdbs_store *s)
{
    int64_t t = 0;
    if (s->env.ops->mono == NULL || s->env.ops->mono(s->env.ctx, &t) != CDB_OK)
        return 0;
    return t;
}

/* Runs a write until it is done or has lost too often. Merging the journals
 * (cdb_db_reconcile) after a loss is what lets the next try see the winner. */
static cdbs_status run_write(cdbs_store *s, const cdbs_write *w)
{
    const int64_t start = now_ns(s);
    int64_t pause = CDBS_BACKOFF_MIN_NS;
    int merged = 0; /* 1 once the journals were merged during this call */
    unsigned tries;

    for (tries = 0; tries < CDBS_WRITE_TRIES_MAX; tries++) {
        cdbs_status rc = CDBS_E_INTERNAL;
        cdbs_try t = write_once(s, w, &rc);

        /* A delete or swap of a key this handle can't see: another process may
         * have just added it, so look once more after merging. */
        if (t == TRY_DONE && (rc != CDBS_E_NOT_FOUND || merged || !may_miss_changes(s)))
            return rc;
        /* The caller of a swap has to read the new value before trying again. */
        if (t == TRY_LOST && w->op == WRITE_CAS) {
            (void)cdb_db_reconcile_request(&s->db); /* does not wait */
            return CDBS_E_AGAIN;
        }
        if (cdb_db_reconcile(&s->db) == CDB_OK)
            merged = 1;
        else
            t = TRY_BUSY; /* it needs a pause; a broken database fails the next begin */
        if (now_ns(s) - start > CDBS_WRITE_WAIT_NS)
            break;
        if (t != TRY_DONE && s->env.ops->sleep != NULL) {
            /* Different processes pause for different times, so they don't keep
             * meeting. */
            s->env.ops->sleep(s->env.ctx, pause + pause * (int64_t)(s->db.coord.me.slot % 8u) / 8);
            if (pause < CDBS_BACKOFF_MAX_NS)
                pause *= 2;
        }
    }
    return CDBS_E_AGAIN;
}

cdbs_status cdbs_kv_put(cdbs_store *s, const uint8_t *key, size_t klen, const uint8_t *val,
                        size_t vlen)
{
    cdbs_write w;
    cdbs_status rc;

    if (s == NULL || s->magic != CDBS_STORE_MAGIC_LIVE || key == NULL || val == NULL)
        return CDBS_E_INVALID_ARG;
    if (klen == 0)
        return CDBS_E_INVALID_ARG;
#ifndef CDBS_ABI_CHAOS
    /* CWE-190 bound checks: reject before any arithmetic/alloc/memcpy. The chaos
     * build (red->green gate) skips them so the oversize test goes RED. */
    if (klen > CDBS_MAX_KEY_LEN || vlen > CDBS_MAX_VAL_LEN)
        return CDBS_E_TOO_LARGE;
#else
    if (klen > s->enc_cap || vlen > s->enc_cap) /* fail the test, don't crash it */
        return CDBS_E_INTERNAL;
#endif

    memset(&w, 0, sizeof w);
    w.op = WRITE_PUT;
    w.key = key;
    w.klen = klen;
    rc = encode_row(s, key, klen, val, vlen, &w.row_len);
    return rc != CDBS_OK ? rc : run_write(s, &w);
}

cdbs_status cdbs_kv_get(cdbs_store *s, const uint8_t *key, size_t klen, uint8_t *buf, size_t cap,
                        size_t *out_len)
{
    cdb_value value;
    uint64_t entry = 0;
    cdb_status st;
    size_t need;

    if (s == NULL || s->magic != CDBS_STORE_MAGIC_LIVE || key == NULL || out_len == NULL)
        return CDBS_E_INVALID_ARG;
    if (klen == 0)
        return CDBS_E_INVALID_ARG;
    if (buf == NULL && cap != 0) /* a NULL buffer is only valid as a 0-cap size probe */
        return CDBS_E_INVALID_ARG;
    if (klen > CDBS_MAX_KEY_LEN || cap > CDBS_MAX_VAL_LEN)
        return CDBS_E_TOO_LARGE;

    *out_len = 0;

    /* One operation scope: the lookup and the read must see the same state, or a
     * row deleted in between would look like damage. */
    cdb_db_op_begin(&s->db);
    st = find_row(s, key, klen, &entry, &value);
    cdb_db_op_end(&s->db);
    if (st != CDB_OK)
        return map_core_status(st);

    need = value.payload_len;
    *out_len = need;
    if (need > cap)
        return CDBS_E_BUFFER_TOO_SMALL; /* nothing written past cap */

    if (need > 0)
        memcpy(buf, value.payload, need);
#ifdef CDBS_ABI_CHAOS
    /* red->green: corrupt a returned byte so the byte-exact test goes RED. */
    if (need > 0)
        buf[0] = (uint8_t)(buf[0] ^ 0xFFu);
#endif
    return CDBS_OK;
}

cdbs_status cdbs_store_refresh(cdbs_store *s)
{
    if (s == NULL || s->magic != CDBS_STORE_MAGIC_LIVE)
        return CDBS_E_INVALID_ARG;
#ifdef CDBS_ABI_CHAOS
    return CDBS_OK; /* red->green: skip it so reads after a refresh stay stale */
#endif
    /* Merges every process's committed transactions into the archive and moves
     * this handle to the result. Always done, not only when other handles are
     * known: that knowledge is up to one heartbeat old. */
    return map_core_status(cdb_db_reconcile(&s->db));
}

/* ---------------------------------------------------------------- enumeration */

static cdbs_status key_list_add(cdbs_key_list *l, const uint8_t *key, size_t klen)
{
    size_t need;

    if (!cdbs_add_size(l->bytes_len, klen, &need))
        return CDBS_E_NOMEM;
    if (need > l->bytes_cap) {
        size_t cap = need > SIZE_MAX / 2u ? need : need * 2u;
        uint8_t *p = realloc(l->bytes, cap);
        if (p == NULL)
            return CDBS_E_NOMEM;
        l->bytes = p;
        l->bytes_cap = cap;
    }
    if (l->count == l->ends_cap) {
        size_t cap = l->ends_cap == 0u ? 64u : l->ends_cap * 2u;
        size_t *p;
        if (cap > SIZE_MAX / sizeof *p)
            return CDBS_E_NOMEM;
        p = realloc(l->ends, cap * sizeof *p);
        if (p == NULL)
            return CDBS_E_NOMEM;
        l->ends = p;
        l->ends_cap = cap;
    }
    memcpy(l->bytes + l->bytes_len, key, klen);
    l->bytes_len = need;
    l->ends[l->count++] = need;
    return CDBS_OK;
}

/* Replaces the snapshot with the keys as they are now. Reads inside one
 * transaction, which holds the handle to one state: no key is listed twice or
 * missed because another process changed the store meanwhile. */
static cdbs_status take_key_list(cdbs_store *s)
{
    cdbs_key_list fresh;
    cdb_table_cursor cur;
    uint64_t entries[64];
    size_t n = 0;
    size_t i;
    cdb_status st;
    cdbs_status rc = CDBS_OK;

    memset(&fresh, 0, sizeof fresh);
    memset(&cur, 0, sizeof cur);
    st = cdb_tx_begin(&s->db, CDB_DURABILITY_DEFAULT);
    if (st != CDB_OK)
        return map_core_status(st);
    do {
        st = cdb_table_scan(&s->db, s->store_id, CDB_TABLE_NO_INDEX, NULL, 0, NULL, 0, &cur, entries,
                            sizeof entries / sizeof entries[0], &n);
        for (i = 0; st == CDB_OK && rc == CDBS_OK && i < n; i++) {
            cdb_value key, value;
            st = read_row(s, entries[i], &key, &value);
            if (st == CDB_OK)
                rc = key_list_add(&fresh, key.payload, key.payload_len);
        }
    } while (st == CDB_OK && rc == CDBS_OK && n > 0);
    (void)cdb_tx_abort(&s->db); /* it wrote nothing */

    if (st != CDB_OK)
        rc = st == CDB_E_NOT_FOUND ? CDBS_E_INTERNAL : map_core_status(st);
    if (rc != CDBS_OK) {
        key_list_free(&fresh);
        return rc;
    }
    key_list_free(&s->keys);
    s->keys = fresh;
    s->have_keys = 1;
    return CDBS_OK;
}

/* The two enumeration calls take a const handle (ABI 0.2). The snapshot is the
 * handle's own bookkeeping, and every handle is allocated by cdbs_store_open, so
 * casting the const away is defined. */
cdbs_status cdbs_kv_count(const cdbs_store *s, size_t *out_count)
{
    cdbs_status rc;

    if (s == NULL || s->magic != CDBS_STORE_MAGIC_LIVE || out_count == NULL)
        return CDBS_E_INVALID_ARG;
    rc = take_key_list((cdbs_store *)s);
    if (rc == CDBS_OK)
        *out_count = s->keys.count;
    return rc;
}

cdbs_status cdbs_kv_key_at(const cdbs_store *s, size_t i, uint8_t *buf, size_t cap, size_t *out_klen)
{
    size_t start;
    size_t need;

    if (s == NULL || s->magic != CDBS_STORE_MAGIC_LIVE || out_klen == NULL)
        return CDBS_E_INVALID_ARG;
    if (buf == NULL && cap != 0) /* a NULL buffer is only valid as a 0-cap size probe */
        return CDBS_E_INVALID_ARG;

    *out_klen = 0;
    if (!s->have_keys) {
        cdbs_status rc = take_key_list((cdbs_store *)s);
        if (rc != CDBS_OK)
            return rc;
    }
    if (i >= s->keys.count)
        return CDBS_E_NOT_FOUND;

    start = i == 0u ? 0u : s->keys.ends[i - 1u];
    need = s->keys.ends[i] - start;
    *out_klen = need;
    if (need > cap)
        return CDBS_E_BUFFER_TOO_SMALL; /* nothing written past cap */

    memcpy(buf, s->keys.bytes + start, need); /* a key is never empty */
    return CDBS_OK;
}

cdbs_status cdbs_kv_del(cdbs_store *s, const uint8_t *key, size_t klen)
{
    cdbs_write w;

    if (s == NULL || s->magic != CDBS_STORE_MAGIC_LIVE || key == NULL)
        return CDBS_E_INVALID_ARG;
    if (klen == 0)
        return CDBS_E_INVALID_ARG;
    if (klen > CDBS_MAX_KEY_LEN) /* CWE-190: bound before any work */
        return CDBS_E_TOO_LARGE;

    memset(&w, 0, sizeof w);
    w.op = WRITE_DEL;
    w.key = key;
    w.klen = klen;
    return run_write(s, &w);
}

cdbs_status cdbs_kv_cas(cdbs_store *s, const uint8_t *key, size_t klen, const uint8_t *expected,
                        size_t elen, const uint8_t *new_val, size_t nlen)
{
    cdbs_write w;
    cdbs_status rc;

    if (s == NULL || s->magic != CDBS_STORE_MAGIC_LIVE || key == NULL || expected == NULL ||
        new_val == NULL)
        return CDBS_E_INVALID_ARG;
    if (klen == 0)
        return CDBS_E_INVALID_ARG;
    if (klen > CDBS_MAX_KEY_LEN || elen > CDBS_MAX_VAL_LEN || nlen > CDBS_MAX_VAL_LEN)
        return CDBS_E_TOO_LARGE; /* CWE-190: bound before any read/encode */

    memset(&w, 0, sizeof w);
    w.op = WRITE_CAS;
    w.key = key;
    w.klen = klen;
    w.expected = expected;
    w.elen = elen;
    rc = encode_row(s, key, klen, new_val, nlen, &w.row_len);
    return rc != CDBS_OK ? rc : run_write(s, &w);
}

cdbs_status cdbs_store_close(cdbs_store *s)
{
    if (s == NULL || s->magic != CDBS_STORE_MAGIC_LIVE)
        return CDBS_E_INVALID_ARG; /* guarded: NULL / never-opened / already-closed misuse */
    store_free(s);                 /* poisons magic, releases every owned resource, frees handle */
    return CDBS_OK;
}
