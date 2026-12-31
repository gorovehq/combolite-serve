/* combolite-serve: the C ABI (port) for KV over core cdb_doc -- slice B0a.
 *
 * Implements cdbs_abi.h by COMPOSING combolite-core's document store (cdb_doc on
 * cdb_db); the pinned core is never modified (ADR-0006/0012). A KV value is
 * stored as a one-field core document object {1: binary(value)}; the key->entry
 * mapping (core documents are keyed by an allocated uint64_t entry, not by
 * bytes) is an in-handle bounded index. The KV key is also persisted as each
 * document's summary, so the index is rebuilt from disk on reopen
 * (store_rehydrate_index, issue #14) -- a store survives close/reopen. See
 * ADR-0010 (ABI shape) and ADR-0011 (bounded arithmetic / owner-bound RAII).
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

#include <assert.h>
#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>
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
#include "cdb_link.h"
#include "cdb_pager.h"
#include "cdb_table.h"
#include "cdb_ts.h"
#include "cdb_vec.h"

/* Handle validity sentinels: a live handle carries LIVE; close poisons to DEAD.
 * Guards NULL / never-opened / already-closed misuse fail-closed (reading a
 * freed handle is undefined, as with any C pointer -- callers null after close). */
#define CDBS_STORE_MAGIC_LIVE 0x43425341u /* "CBSA" */
#define CDBS_STORE_MAGIC_DEAD 0xDEAD0B0Au

/* The document field ids for a KV pair, and the most keys one store tracks in
 * B0a (bounded; a new key past this is CDBS_E_NOMEM, nothing stored). The value
 * is field 1; the key rides the body as binary field 2 (issue #24) so a key of
 * any bytes is stored verbatim, rather than as the document summary which the
 * core requires to be valid UTF-8. */
#define CDBS_DOC_FIELD_VALUE 1u
#define CDBS_DOC_FIELD_KEY   2u
#define CDBS_MAX_KEYS ((size_t)4096u)

/* Fixed page-size class for the composed core db (4 KiB). */
#define CDBS_PAGE_LOG2 12u
#define CDBS_PAGE ((size_t)1u << CDBS_PAGE_LOG2)

/* One key->entry mapping in the in-handle index. `key` is an owned copy. */
typedef struct cdbs_key_slot {
    uint8_t *key;
    size_t klen;
    uint64_t entry;
} cdbs_key_slot;

/* PRIVATE layout of the opaque handle. All pointers are owner-bound: store_free
 * releases every non-NULL one exactly once. */
struct cdbs_store {
    uint32_t magic;

    /* Core database + its host environment (by value; env points into he). */
    cdb_db db;
    cdb_hostenv he;
    cdb_env env;
    int db_open;       /* 1 once cdb_db_open succeeded (so close calls cdb_db_close) */
    uint64_t store_id; /* the core document pool named by `namespace` */

    /* Master-key provisioning (ABI 0.11): an owned copy of the key reference, so
     * the pointer in cfg outlives the open call. has_mk gates the enclave lane. */
    int has_mk;
    char mk_uri[CDBS_MAX_KEYREF_LEN + 1];

    /* One heap arena backs every fixed-size, handle-lifetime buffer below, the
     * in-handle key-index array, and the namespace string: one malloc, one free.
     * The typed pointers that follow alias into `mem` -- none is freed on its own.
     * (Per-key index[i].key strings are dynamic and NOT in the arena.) */
    uint8_t *mem;

    /* Caller-owned core config buffers, all aliasing `mem`, outliving the db. */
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
    uint8_t *table_buffers; /* lets cdb_table_* run on this db (#19 read API) */
    uint8_t *vec_buffers;   /* three page buffers for cdb_vec_* (#40 vector ABI 0.7) */
    uint8_t *vec_work;      /* scratch for the vector approx/graph path (#40) */
    uint8_t *ts_buffers;    /* three page buffers for cdb_ts_* (#44 time-series ABI 0.8) */
    uint8_t *ts_work;       /* decoded-block scratch for the time-series path (#44) */

    /* Serve work buffers: encode (build the doc body) and decode (cdb_doc_get). */
    uint8_t *enc_buf;
    size_t enc_cap;
    uint8_t *dec_buf;
    size_t dec_cap;

    /* Namespace label (owned copy, NUL-terminated) + the in-handle key index. */
    char *ns;
    size_t ns_len;
    cdbs_key_slot *index;
    size_t index_count;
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

/* Maps a core cdb_status to the ABI's cdbs_status for the composed paths. A
 * core error that B0a does not expect becomes CDBS_E_NOMEM (fail-closed: an
 * internal failure, not a caller contract outcome). */
static cdbs_status map_core_status(cdb_status st)
{
    switch (st) {
    case CDB_OK:
        return CDBS_OK;
    case CDB_E_NOT_FOUND:
        return CDBS_E_NOT_FOUND;
    case CDB_E_BUFFER_TOO_SMALL:
        return CDBS_E_BUFFER_TOO_SMALL;
    case CDB_E_INVALID_ARG:
        return CDBS_E_INVALID_ARG; /* a rejected argument, not an internal failure (issue #24) */
    case CDB_E_STATE:
        return CDBS_E_INVALID_ARG; /* 0.6: rejected in the current state (e.g. cardinality) */
    case CDB_E_EXISTS:
        return CDBS_E_EXISTS; /* 0.6: name/pair already present (e.g. a live link) */
    case CDB_E_SECURITY:
        return CDBS_E_SECURITY; /* 0.5/0.6: confidentiality boundary */
    case CDB_E_UNSUPPORTED:
        return CDBS_E_UNSUPPORTED; /* 0.11: model not wired for this path (e.g. enclave) */
    case CDB_E_SCHEMA:
        return CDBS_E_INVALID_ARG; /* 0.9: wrong-type value / unknown or not-null column */
    case CDB_E_OVERFLOW:
        return CDBS_E_TOO_LARGE; /* 0.9: row or an index key too large */
    default:
        return CDBS_E_NOMEM;
    }
}

/* ------------------------------------------------------------- RAII teardown
 * Releases every resource the handle owns, in reverse acquisition order, then
 * frees the handle itself. Safe on a partially-built handle (every field is
 * NULL/zero until acquired). Does NOT read the magic (callers gate on it). */
/* Debug/runtime leak guard: one counter of live handle arenas (one per open
 * store). atomic so it is TSan-clean across worker threads. ASan+LeakSanitizer is
 * the authoritative leak oracle (serve merge gate); this is the belt-and-suspenders
 * runtime check the arena makes cheap -- a test asserts it returns to 0 after all
 * stores close, and a store_free double-free of the block trips the assert. */
static _Atomic size_t g_live_store_arenas = 0;

size_t cdbs_debug_live_stores(void)
{
    return atomic_load(&g_live_store_arenas);
}

/* Reserve `bytes` in the arena at the next slot aligned to `align` (a power of
 * two). *off advances past the region; *at receives the region's offset. Returns
 * 0 on any overflow (CWE-190), so the whole layout fails closed. */
static int arena_reserve(size_t *off, size_t align, size_t bytes, size_t *at)
{
    size_t a = (*off + (align - 1u)) & ~(align - 1u);
    if (a < *off)
        return 0; /* alignment wrapped */
    if (bytes > SIZE_MAX - a)
        return 0; /* region wrapped */
    *at = a;
    *off = a + bytes;
    return 1;
}

static void store_free(cdbs_store *s)
{
    size_t i;

    if (s == NULL)
        return;

    if (s->db_open)
        (void)cdb_db_close(&s->db); /* best-effort: we are tearing down regardless */

    /* Per-key index strings are dynamic (kv_put); the index array itself lives in
     * the arena, so free only the keys, not the array. */
    if (s->index != NULL) {
        for (i = 0; i < s->index_count; i++)
            free(s->index[i].key);
    }

    /* One arena backs every fixed-size handle buffer + the namespace string: one
     * free. mem is NULL on a partial-alloc failure (never counted). */
    if (s->mem != NULL) {
        size_t prev = atomic_fetch_sub(&g_live_store_arenas, 1u);
        assert(prev > 0u); /* double-free / use-after-free of the arena */
        (void)prev;
        free(s->mem);
    }

    s->magic = CDBS_STORE_MAGIC_DEAD;
    free(s);
}

/* Allocates one arena for every fixed-size handle buffer + the key-index array +
 * the namespace string, carves the aliases into it, and wires cfg. One malloc,
 * one free (store_free), one partial-failure branch. Returns CDBS_OK or
 * CDBS_E_NOMEM (caller tears the handle down on failure). */
static cdbs_status store_alloc_buffers(cdbs_store *s, const char *ns, size_t ns_len)
{
    const size_t align = _Alignof(max_align_t);
    const size_t page = CDBS_PAGE;
    const size_t node_cap = 128u;
    const size_t free_cap = 4096u;
    /* The catalog index needs at least this many work entries for the page size
     * (cdb_index setup rejects a smaller cap, CDB_E_INVALID_ARG). */
    const size_t cat_entries_cap = cdb_index_entries_needed(page);
    /* doc_max: largest document body. A body is {1: binary(value), 2: binary(key)}
     * (issue #24: the key rides the body, not the summary), so it is the value
     * plus the key plus a small, fixed envelope; 1 KiB of headroom covers the
     * object + directory + per-field binary tag/length overhead for a value up to
     * CDBS_MAX_VAL_LEN and a key up to CDBS_MAX_KEY_LEN. */
    const size_t doc_max = CDBS_MAX_VAL_LEN + CDBS_MAX_KEY_LEN + 1024u;
    size_t arena_size;
    size_t record_sz;
    size_t cat_work_sz;
    size_t doc_bufs_sz;
    size_t table_bufs_sz;
    size_t doc_stage_sz = 8u * page;
    size_t nodes_sz, free_sz, cat_entries_sz, index_sz, ns_sz;
    size_t total = 0;
    size_t o_arena, o_nodes, o_free, o_rec, o_catw, o_cate, o_catp, o_doc, o_tab, o_vb, o_vw, o_tsb,
        o_tsw, o_ds, o_enc, o_dec, o_idx, o_ns;
    uint8_t *mem;

    /* All sizes below are built from compile-time constants bounded well under
     * SIZE_MAX; the checked reserve is defense in depth (CWE-190). */
    arena_size = (node_cap * 2u + 2u) * page;
    if (!cdbs_add_size(doc_max, 2u * page, &record_sz))
        return CDBS_E_NOMEM;
    cat_work_sz = cdb_index_work_size(page);
    if (cat_work_sz < 32u * 1024u)
        cat_work_sz = 32u * 1024u;
    doc_bufs_sz = cdb_doc_buffers_size(page, doc_max);
    /* Row-layout relational tables are read through the core table API by the
     * #19 inspection surface; it needs its own bounded scratch (col_work for
     * columnar reads is NOT provisioned here -- columnar is reported
     * CDBS_E_UNSUPPORTED this slice). */
    table_bufs_sz = cdb_table_buffers_size(page, doc_max);
    /* Vector lane (#40): three page buffers + search/graph scratch sized for the
     * worst case the ABI permits (f32, CDBS_MAX_VEC_DIMS), so any collection the
     * caller can create fits. vec_work_size ignores k (records sized for the core
     * CDB_VEC_MAX_K). */
    const size_t vec_bufs_sz = 3u * page;
    const size_t vec_work_sz = cdb_vec_work_size(CDB_VEC_F32, CDBS_MAX_VEC_DIMS, CDBS_MAX_VEC_K);
    /* Time-series lane (#44): three page buffers + decoded-block scratch. */
    const size_t ts_bufs_sz = 3u * page;
    const size_t ts_work_sz = cdb_ts_work_size();
    nodes_sz = node_cap * sizeof(cdb_pager_node);
    free_sz = free_cap * sizeof(cdb_free_extent);
    cat_entries_sz = cat_entries_cap * sizeof(cdb_index_entry);
    index_sz = (size_t)CDBS_MAX_KEYS * sizeof(cdbs_key_slot);
    if (!cdbs_add_size(ns_len, 1u, &ns_sz)) /* +1 for the NUL terminator */
        return CDBS_E_NOMEM;

    /* One contiguous layout: each region aligned to max_align_t so a typed alias
     * (pager nodes, index entries, key slots) is correctly aligned. Any overflow
     * fails the whole layout closed, before the single malloc. */
    if (!arena_reserve(&total, align, arena_size, &o_arena)
        || !arena_reserve(&total, align, nodes_sz, &o_nodes)
        || !arena_reserve(&total, align, free_sz, &o_free)
        || !arena_reserve(&total, align, record_sz, &o_rec)
        || !arena_reserve(&total, align, cat_work_sz, &o_catw)
        || !arena_reserve(&total, align, cat_entries_sz, &o_cate)
        || !arena_reserve(&total, align, page, &o_catp)
        || !arena_reserve(&total, align, doc_bufs_sz, &o_doc)
        || !arena_reserve(&total, align, table_bufs_sz, &o_tab)
        || !arena_reserve(&total, align, vec_bufs_sz, &o_vb)
        || !arena_reserve(&total, align, vec_work_sz, &o_vw)
        || !arena_reserve(&total, align, ts_bufs_sz, &o_tsb)
        || !arena_reserve(&total, align, ts_work_sz, &o_tsw)
        || !arena_reserve(&total, align, doc_stage_sz, &o_ds)
        || !arena_reserve(&total, align, doc_max, &o_enc)
        || !arena_reserve(&total, align, doc_max, &o_dec)
        || !arena_reserve(&total, align, index_sz, &o_idx)
        || !arena_reserve(&total, align, ns_sz, &o_ns))
        return CDBS_E_NOMEM;

    mem = malloc(total);
    if (mem == NULL)
        return CDBS_E_NOMEM;
    memset(mem, 0, total); /* zeroes the former calloc regions (nodes/free/entries/index) */
    s->mem = mem;
    atomic_fetch_add(&g_live_store_arenas, 1u);

    s->arena = mem + o_arena;
    s->nodes = (cdb_pager_node *)(void *)(mem + o_nodes);
    s->free_list = (cdb_free_extent *)(void *)(mem + o_free);
    s->record_buf = mem + o_rec;
    s->cat_work_bytes = mem + o_catw;
    s->cat_entries = (cdb_index_entry *)(void *)(mem + o_cate);
    s->cat_page = mem + o_catp;
    s->doc_buffers = mem + o_doc;
    s->table_buffers = mem + o_tab;
    s->vec_buffers = mem + o_vb;
    s->vec_work = mem + o_vw;
    s->ts_buffers = mem + o_tsb;
    s->ts_work = mem + o_tsw;
    s->doc_stage = mem + o_ds;
    s->enc_buf = mem + o_enc;
    s->enc_cap = doc_max;
    s->dec_buf = mem + o_dec;
    s->dec_cap = doc_max;
    s->index = (cdbs_key_slot *)(void *)(mem + o_idx);

    /* The namespace label lives in the arena too (one free). */
    s->ns = (char *)(mem + o_ns);
    memcpy(s->ns, ns, ns_len);
    s->ns[ns_len] = '\0';
    s->ns_len = ns_len;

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
    s->cfg.table_buffers = s->table_buffers;
    s->cfg.vec_buffers = s->vec_buffers;
    s->cfg.vec_work = s->vec_work;
    s->cfg.vec_work_size = vec_work_sz;
    s->cfg.ts_buffers = s->ts_buffers;
    s->cfg.ts_work = s->ts_work;
    s->cfg.ts_work_size = ts_work_sz;
    s->cfg.doc_max = doc_max;
    s->cfg.doc_stage = s->doc_stage;
    s->cfg.doc_stage_size = doc_stage_sz;
    s->cfg.durability = CDB_DURABILITY_FULL;
    /* Master-key provisioning (ABI 0.11): when a key reference was supplied, resolve
     * the database master key at open and select AES-256-GCM at rest, enabling the
     * enclave lane. mk_uri is an owned copy (outlives the open). */
    if (s->has_mk) {
        s->cfg.master_key_uri = s->mk_uri;
        s->cfg.aead_alg = CDB_AEAD_AES_256_GCM;
    } else {
        s->cfg.master_key_uri = NULL;
        s->cfg.aead_alg = CDB_AEAD_NONE;
    }
    return CDBS_OK;
}

/* Opens the core db at `path` and finds-or-creates the document pool `ns`. */
/* Rebuilds the in-handle key index from the store's persisted documents on open
 * (issue #14). Each live document carries its KV key as binary field 2 of its
 * body (issue #24); a document written before #24 carries the key as its summary
 * instead, so the rebuild reads field 2 when present and falls back to the summary
 * otherwise. Walking the committed live entries in entry order restores the
 * key->entry mapping that put/cas/del maintain on a live handle, so a store
 * written, closed and reopened reads back its committed data instead of empty.
 *
 * Fail-closed: a core read error aborts the open (the handle is torn down); a
 * store holding more keys than the in-handle cap is CDBS_E_NOMEM rather than a
 * silently truncated index. Runs outside any transaction, over committed state.
 * The chaos lever (CDBS_ABI_CHAOS) skips the rebuild so the reopen regression
 * goes RED, proving the gate bites. */
static cdbs_status store_rehydrate_index(cdbs_store *s)
{
    uint64_t after = 0u;
    uint8_t keybuf[CDBS_MAX_KEY_LEN];

#ifdef CDBS_ABI_CHAOS
    return CDBS_OK; /* red->green: no rehydrate -> reopened handle reads empty */
#endif

    for (;;) {
        cdb_status st;
        uint64_t entry = 0u;
        int done = 0;
        size_t klen = 0u;
        size_t blen = 0u;
        uint8_t *key_copy;
        cdb_value doc;
        cdb_value kf;
        int have_kf = 0;
        const uint8_t *keysrc;
        size_t keylen;

        st = cdb_doc_next_live(&s->db, s->store_id, after, &entry, &done);
        if (st != CDB_OK)
            return map_core_status(st);
        if (done)
            break;

        /* Fetch the body (which holds the key as binary field 2, issue #24) and the
         * summary (the pre-#24 key, the fallback). A summary longer than keybuf is a
         * corrupt/foreign store -> CDB_E_BUFFER_TOO_SMALL -> fail closed. The body is
         * otherwise unused here (reads go through cdb_doc_get later). */
        st = cdb_doc_get(&s->db, s->store_id, entry, 0u, s->dec_buf, s->dec_cap, &blen,
                         (char *)keybuf, sizeof keybuf, &klen, NULL);
        if (st != CDB_OK)
            return map_core_status(st);

        if (cdb_value_read(s->dec_buf, blen, CDB_ORDER_LITTLE, &doc) == CDB_OK &&
            doc.type == CDB_TYPE_OBJECT &&
            cdb_value_object_get(&doc, CDB_ORDER_LITTLE, CDBS_DOC_FIELD_KEY, &kf, &have_kf) ==
                CDB_OK &&
            have_kf && kf.type == CDB_TYPE_BINARY) {
            keysrc = kf.payload; /* key from field 2 (points into s->dec_buf) */
            keylen = kf.payload_len;
        } else {
            keysrc = keybuf; /* pre-#24 document: the key is the summary */
            keylen = klen;
        }

        /* A key past the contract bound is a corrupt/foreign store -> fail closed,
         * never an over-long index entry (CWE-190/-125 defense). */
        if (keylen > CDBS_MAX_KEY_LEN)
            return CDBS_E_NOMEM;

        if (s->index_count >= CDBS_MAX_KEYS)
            return CDBS_E_NOMEM; /* fail-closed: never a truncated index */
        key_copy = malloc(keylen != 0u ? keylen : 1u);
        if (key_copy == NULL)
            return CDBS_E_NOMEM;
        memcpy(key_copy, keysrc, keylen);
        s->index[s->index_count].key = key_copy;
        s->index[s->index_count].klen = keylen;
        s->index[s->index_count].entry = entry;
        s->index_count++;

        after = entry;
    }
    return CDBS_OK;
}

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
        return s->has_mk ? map_core_status(st) : CDBS_E_NOMEM; /* surface key errors */
    s->db_open = 1;

    st = cdb_db_find_store(&s->db, s->ns, s->ns_len, &id, &found);
    if (st != CDB_OK)
        return CDBS_E_NOMEM;
    if (!found) {
        st = cdb_db_create_store(&s->db, s->ns, s->ns_len, CDB_MODEL_DOCUMENT, &id);
        if (st != CDB_OK)
            return CDBS_E_NOMEM;
    }
    s->store_id = id;

    /* Reopen durability (issue #14): rebuild the in-handle key index from the
     * persisted documents, so previously-committed data is visible. A fresh store
     * (just created) has no live entries, so this is a no-op there. */
    return store_rehydrate_index(s);
}

/* Shared open: `master_key_uri` NULL for the plain form, else provisions the master
 * key (copied into the handle) enabling the enclave lane. */
static cdbs_status store_open_common(cdbs_store **out, const char *path, const char *namespace,
                                     const char *master_key_uri)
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
    if (master_key_uri != NULL) {
        size_t mklen = strlen(master_key_uri);
        if (mklen == 0)
            return CDBS_E_INVALID_ARG;
        if (mklen > CDBS_MAX_KEYREF_LEN)
            return CDBS_E_TOO_LARGE;
    }

    s = calloc(1, sizeof *s);
    if (s == NULL)
        return CDBS_E_NOMEM;
    s->magic = CDBS_STORE_MAGIC_LIVE;
    if (master_key_uri != NULL) {
        /* Owned copy: cfg.master_key_uri must outlive the open call. Length was
         * bounded to CDBS_MAX_KEYREF_LEN above, so this fits mk_uri. */
        size_t mklen = strlen(master_key_uri);
        memcpy(s->mk_uri, master_key_uri, mklen);
        s->mk_uri[mklen] = '\0';
        s->has_mk = 1;
    }

    /* One arena backs every handle buffer, the key index, and the namespace copy
     * (stored NUL-terminated); ns_len is bounded above. */
    rc = store_alloc_buffers(s, namespace, ns_len);
    if (rc != CDBS_OK) {
        store_free(s); /* releases the arena if it was allocated */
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

cdbs_status cdbs_store_open(cdbs_store **out, const char *path, const char *namespace)
{
    return store_open_common(out, path, namespace, NULL);
}

cdbs_status cdbs_store_open_keyed(cdbs_store **out, const char *path, const char *namespace,
                                  const char *master_key_uri)
{
    if (master_key_uri == NULL)
        return CDBS_E_INVALID_ARG;
    return store_open_common(out, path, namespace, master_key_uri);
}

/* Linear lookup in the in-handle key index. Returns the slot index via *pos and
 * 1 if found, else 0. */
static int index_find(const cdbs_store *s, const uint8_t *key, size_t klen, size_t *pos)
{
    size_t i;
    for (i = 0; i < s->index_count; i++) {
        if (s->index[i].klen == klen && memcmp(s->index[i].key, key, klen) == 0) {
            *pos = i;
            return 1;
        }
    }
    return 0;
}

/* Encodes {1: binary(val[0..vlen)), 2: binary(key[0..klen))} into s->enc_buf and
 * sets *body_len. The KV key rides the body as field 2 (issue #24) so a key of any
 * bytes is stored verbatim; store_rehydrate_index() reads it back on reopen. Field
 * ids are written in strictly increasing order (1 then 2), as the canonical object
 * encoding requires. */
static cdbs_status encode_body(cdbs_store *s, const uint8_t *key, size_t klen, const uint8_t *val,
                               size_t vlen, size_t *body_len)
{
    cdb_value_writer w;
    cdb_value_writer_init(&w, s->enc_buf, s->enc_cap, CDB_ORDER_LITTLE, CDB_DECIMAL_COMPACT);
    cdb_value_begin_object(&w);
    cdb_value_field(&w, CDBS_DOC_FIELD_VALUE);
    cdb_value_write_binary(&w, val, vlen);
    cdb_value_field(&w, CDBS_DOC_FIELD_KEY);
    cdb_value_write_binary(&w, key, klen);
    cdb_value_end_object(&w);
    if (w.error != CDB_OK)
        return CDBS_E_NOMEM; /* enc_buf is sized for value + key; a failure is internal */
    *body_len = cdb_value_writer_len(&w);
    return CDBS_OK;
}

/* Commits a document write (insert or replace) inside its own transaction.
 * For a new key, `entry_in` is ignored and the fresh entry is returned via
 * *entry_out; for an existing key, replaces entry_in.
 *
 * The KV key is NOT stored as the summary: it rides the document body as binary
 * field 2 (encode_body, issue #24), so a key of any bytes survives — the core
 * requires a summary to be valid UTF-8 and rejects a binary one with
 * CDB_E_INVALID_ARG. Both insert and replace therefore pass no summary, and
 * store_rehydrate_index() recovers the key from the body on reopen (with a summary
 * fallback for documents written before #24). */
static cdbs_status commit_doc(cdbs_store *s, int is_new, uint64_t entry_in, const uint8_t *body,
                             size_t body_len, uint64_t *entry_out)
{
    cdb_status st;
    uint64_t entry = entry_in;

    st = cdb_tx_begin(&s->db, CDB_DURABILITY_DEFAULT);
    if (st != CDB_OK)
        return CDBS_E_NOMEM;

    if (is_new)
        st = cdb_doc_insert(&s->db, s->store_id, NULL, 0, body, body_len, &entry);
    else
        st = cdb_doc_replace(&s->db, s->store_id, entry_in, NULL, 0, body, body_len);

    if (st != CDB_OK) {
        (void)cdb_tx_abort(&s->db);
        return map_core_status(st);
    }

    st = cdb_tx_commit(&s->db);
    if (st != CDB_OK)
        return CDBS_E_NOMEM;

    if (is_new)
        *entry_out = entry;
    return CDBS_OK;
}

cdbs_status cdbs_kv_put(cdbs_store *s, const uint8_t *key, size_t klen, const uint8_t *val,
                        size_t vlen)
{
    size_t pos = 0;
    int found;
    size_t body_len = 0;
    cdbs_status rc;
    uint8_t *key_copy = NULL;
    uint64_t entry = 0;

    if (s == NULL || s->magic != CDBS_STORE_MAGIC_LIVE || key == NULL || val == NULL)
        return CDBS_E_INVALID_ARG;
    if (klen == 0)
        return CDBS_E_INVALID_ARG;
#ifndef CDBS_ABI_CHAOS
    /* CWE-190 bound checks: reject before any arithmetic/alloc/memcpy. The chaos
     * build (red->green gate) skips them so the oversize test goes RED. */
    if (klen > CDBS_MAX_KEY_LEN || vlen > CDBS_MAX_VAL_LEN)
        return CDBS_E_TOO_LARGE;
#endif

    found = index_find(s, key, klen, &pos);

    /* New key: reserve capacity + the owned key copy BEFORE touching core, so a
     * failure here never leaves an orphaned document (nothing committed yet). */
    if (!found) {
        if (s->index_count >= CDBS_MAX_KEYS)
            return CDBS_E_NOMEM;
        key_copy = malloc(klen);
        if (key_copy == NULL)
            return CDBS_E_NOMEM;
        memcpy(key_copy, key, klen);
    }

    rc = encode_body(s, key, klen, val, vlen, &body_len);
    if (rc != CDBS_OK) {
        free(key_copy);
        return rc;
    }

    rc = commit_doc(s, !found, found ? s->index[pos].entry : 0u, s->enc_buf, body_len, &entry);
    if (rc != CDBS_OK) {
        free(key_copy);
        return rc;
    }

    if (!found) {
        s->index[s->index_count].key = key_copy;
        s->index[s->index_count].klen = klen;
        s->index[s->index_count].entry = entry;
        s->index_count++;
    }
    return CDBS_OK;
}

cdbs_status cdbs_kv_get(cdbs_store *s, const uint8_t *key, size_t klen, uint8_t *buf, size_t cap,
                        size_t *out_len)
{
    size_t pos = 0;
    cdb_status st;
    cdb_value doc;
    cdb_value field;
    size_t body_len = 0;
    size_t need;
    int found_field = 0;

    if (s == NULL || s->magic != CDBS_STORE_MAGIC_LIVE || key == NULL || out_len == NULL)
        return CDBS_E_INVALID_ARG;
    if (klen == 0)
        return CDBS_E_INVALID_ARG;
    if (buf == NULL && cap != 0) /* a NULL buffer is only valid as a 0-cap size probe */
        return CDBS_E_INVALID_ARG;
    if (klen > CDBS_MAX_KEY_LEN || cap > CDBS_MAX_VAL_LEN)
        return CDBS_E_TOO_LARGE;

    *out_len = 0;

    if (!index_find(s, key, klen, &pos))
        return CDBS_E_NOT_FOUND;

    st = cdb_doc_get(&s->db, s->store_id, s->index[pos].entry, 0u, s->dec_buf, s->dec_cap,
                     &body_len, NULL, 0, NULL, NULL);
    if (st != CDB_OK)
        return map_core_status(st);

    if (cdb_value_read(s->dec_buf, body_len, CDB_ORDER_LITTLE, &doc) != CDB_OK ||
        doc.type != CDB_TYPE_OBJECT)
        return CDBS_E_NOMEM; /* internal: we wrote an object, so this cannot happen */
    if (cdb_value_object_get(&doc, CDB_ORDER_LITTLE, CDBS_DOC_FIELD_VALUE, &field, &found_field) !=
            CDB_OK ||
        !found_field || field.type != CDB_TYPE_BINARY)
        return CDBS_E_NOMEM;

    need = field.payload_len;
    *out_len = need;
    if (need > cap)
        return CDBS_E_BUFFER_TOO_SMALL; /* nothing written past cap */

    if (need > 0)
        memcpy(buf, field.payload, need);
#ifdef CDBS_ABI_CHAOS
    /* red->green: corrupt a returned byte so the byte-exact test goes RED. */
    if (need > 0)
        buf[0] = (uint8_t)(buf[0] ^ 0xFFu);
#endif
    return CDBS_OK;
}

cdbs_status cdbs_kv_count(const cdbs_store *s, size_t *out_count)
{
    if (s == NULL || s->magic != CDBS_STORE_MAGIC_LIVE || out_count == NULL)
        return CDBS_E_INVALID_ARG;
    *out_count = s->index_count;
    return CDBS_OK;
}

cdbs_status cdbs_kv_key_at(const cdbs_store *s, size_t i, uint8_t *buf, size_t cap, size_t *out_klen)
{
    size_t need;

    if (s == NULL || s->magic != CDBS_STORE_MAGIC_LIVE || out_klen == NULL)
        return CDBS_E_INVALID_ARG;
    if (buf == NULL && cap != 0) /* a NULL buffer is only valid as a 0-cap size probe */
        return CDBS_E_INVALID_ARG;

    *out_klen = 0;
    if (i >= s->index_count)
        return CDBS_E_NOT_FOUND;

    need = s->index[i].klen;
    *out_klen = need;
    if (need > cap)
        return CDBS_E_BUFFER_TOO_SMALL; /* nothing written past cap */

    if (need > 0)
        memcpy(buf, s->index[i].key, need);
    return CDBS_OK;
}

cdbs_status cdbs_kv_del(cdbs_store *s, const uint8_t *key, size_t klen)
{
    size_t pos = 0;
    cdb_status st;

    if (s == NULL || s->magic != CDBS_STORE_MAGIC_LIVE || key == NULL)
        return CDBS_E_INVALID_ARG;
    if (klen == 0)
        return CDBS_E_INVALID_ARG;
    if (klen > CDBS_MAX_KEY_LEN) /* CWE-190: bound before any work */
        return CDBS_E_TOO_LARGE;

    if (!index_find(s, key, klen, &pos))
        return CDBS_E_NOT_FOUND;

#ifdef CDBS_ABI_CHAOS
    /* red->green: skip the delete so the "gone after del" assertion goes RED. */
    return CDBS_OK;
#endif

    st = cdb_tx_begin(&s->db, CDB_DURABILITY_DEFAULT);
    if (st != CDB_OK)
        return CDBS_E_NOMEM;
    st = cdb_doc_delete(&s->db, s->store_id, s->index[pos].entry);
    if (st != CDB_OK) {
        (void)cdb_tx_abort(&s->db);
        return map_core_status(st);
    }
    st = cdb_tx_commit(&s->db);
    if (st != CDB_OK)
        return CDBS_E_NOMEM;

    /* Core delete committed: now drop the in-handle slot. Free its key copy and
     * shift the tail down (preserves append order; count <= CDBS_MAX_KEYS). */
    free(s->index[pos].key);
    if (pos + 1u < s->index_count)
        memmove(&s->index[pos], &s->index[pos + 1u],
                (s->index_count - pos - 1u) * sizeof *s->index);
    s->index_count--;
    s->index[s->index_count].key = NULL;
    s->index[s->index_count].klen = 0;
    s->index[s->index_count].entry = 0;
    return CDBS_OK;
}

/* Status mapping for the compare-and-swap: another writer holding or changing
 * the entry is the race the caller retries, not an internal failure. */
static cdbs_status cas_status(cdb_status st)
{
    if (st == CDB_E_COLLISION || st == CDB_E_BUSY || st == CDB_E_TIMEOUT)
        return CDBS_E_AGAIN;
    return map_core_status(st);
}

cdbs_status cdbs_kv_cas(cdbs_store *s, const uint8_t *key, size_t klen, const uint8_t *expected,
                        size_t elen, const uint8_t *new_val, size_t nlen)
{
    size_t pos = 0;
    cdb_status st;
    cdb_value doc;
    cdb_value field;
    size_t cur_len = 0;
    size_t body_len = 0;
    int found_field = 0;
    cdbs_status rc;

    if (s == NULL || s->magic != CDBS_STORE_MAGIC_LIVE || key == NULL || expected == NULL ||
        new_val == NULL)
        return CDBS_E_INVALID_ARG;
    if (klen == 0)
        return CDBS_E_INVALID_ARG;
    if (klen > CDBS_MAX_KEY_LEN || elen > CDBS_MAX_VAL_LEN || nlen > CDBS_MAX_VAL_LEN)
        return CDBS_E_TOO_LARGE; /* CWE-190: bound before any read/encode */

    if (!index_find(s, key, klen, &pos))
        return CDBS_E_NOT_FOUND;

    /* Encode first: it needs no transaction, and dec_buf (current) and enc_buf
     * (new) are distinct. The body carries the key as field 2 (issue #24), so the
     * swapped-in body re-stores it verbatim. */
    rc = encode_body(s, key, klen, new_val, nlen, &body_len);
    if (rc != CDBS_OK)
        return rc;

    /* Compare and swap inside ONE transaction. The begin moves this handle to the
     * newest archive state, and the engine refuses the commit if another writer
     * changed the entry after that. A compare made before the begin would miss a
     * write that landed in between, and then overwrite it. */
    st = cdb_tx_begin(&s->db, CDB_DURABILITY_DEFAULT);
    if (st != CDB_OK)
        return cas_status(st);

    st = cdb_doc_get(&s->db, s->store_id, s->index[pos].entry, 0u, s->dec_buf, s->dec_cap, &cur_len,
                     NULL, 0, NULL, NULL);
    if (st != CDB_OK) {
        rc = cas_status(st);
        goto abort_tx;
    }
    if (cdb_value_read(s->dec_buf, cur_len, CDB_ORDER_LITTLE, &doc) != CDB_OK ||
        doc.type != CDB_TYPE_OBJECT ||
        cdb_value_object_get(&doc, CDB_ORDER_LITTLE, CDBS_DOC_FIELD_VALUE, &field, &found_field) !=
            CDB_OK ||
        !found_field || field.type != CDB_TYPE_BINARY) {
        rc = CDBS_E_NOMEM; /* internal: we wrote an object, so this cannot happen */
        goto abort_tx;
    }
    if (field.payload_len != elen || (elen > 0 && memcmp(field.payload, expected, elen) != 0)) {
        rc = CDBS_E_AGAIN; /* current != expected: caller lost the race, re-read and retry */
        goto abort_tx;
    }

#ifdef CDBS_ABI_CHAOS
    /* red->green: skip the swap so the "new value after CAS" assertion goes RED. */
    rc = CDBS_OK;
    goto abort_tx;
#endif

    /* Replace passes no summary; the key rides the new body as field 2 (issue #24). */
    st = cdb_doc_replace(&s->db, s->store_id, s->index[pos].entry, NULL, 0, s->enc_buf, body_len);
    if (st != CDB_OK) {
        rc = cas_status(st);
        goto abort_tx;
    }
    /* A commit ends the transaction whether or not it succeeds. */
    st = cdb_tx_commit(&s->db);
    if (st == CDB_E_COLLISION) {
        /* The winning write may still be only in the other process's journal,
         * where this handle can't read it: merge the journals, so the caller's
         * re-read finds the new value instead of losing the same race again.
         * Does not wait: if another process holds the archive, it is asked to
         * merge, and a later retry sees the result. */
        (void)cdb_db_reconcile_request(&s->db);
    }
    return cas_status(st);

abort_tx:
    (void)cdb_tx_abort(&s->db);
    return rc;
}

cdbs_status cdbs_store_close(cdbs_store *s)
{
    if (s == NULL || s->magic != CDBS_STORE_MAGIC_LIVE)
        return CDBS_E_INVALID_ARG; /* guarded: NULL / never-opened / already-closed misuse */
    store_free(s);                 /* poisons magic, releases every owned resource, frees handle */
    return CDBS_OK;
}

/* ------------------------------------------------- read-only inspection (0.5)
 * Issue #19: a bounded, read-only view of the database's native models for a
 * consumer that explores an existing store. Both calls take cdb_db_lock for a
 * consistent snapshot (the core reads re-enter the re-entrant lock); neither
 * writes, opens a transaction, or touches the in-handle KV index. Enclave
 * (domain != 0) and dropped stores are never exposed (fail-closed). */

cdbs_status cdbs_catalog_next(cdbs_store *s, uint64_t after_store_id, cdbs_collection *out,
                              int *done)
{
    uint64_t id;
    uint64_t next_id;

    if (s == NULL || s->magic != CDBS_STORE_MAGIC_LIVE || out == NULL || done == NULL)
        return CDBS_E_INVALID_ARG;

    *done = 1;

    cdb_db_lock(&s->db);
    next_id = cdb_catalog_next_store_id(&s->db.catalog);
    /* after_store_id >= next_id (incl. a garbage-large cursor) leaves nothing to
     * report and avoids the id+1 overflow case. */
    if (after_store_id < next_id) {
        for (id = after_store_id + 1u; id < next_id; id++) {
            cdb_store_info info;
            cdb_status st = cdb_catalog_get_store(&s->db.catalog, id, &info);
            if (st == CDB_E_NOT_FOUND)
                continue; /* a gap: an enclave id, or an id never assigned to a store */
            if (st != CDB_OK) {
                cdb_db_unlock(&s->db);
                return map_core_status(st);
            }
            if ((info.flags & CDB_STORE_DROPPED) != 0u)
                continue; /* dropped: logically absent */
            if (info.domain_id != 0u)
                continue; /* enclave store: never exposed */

            {
                /* name_len is bounded by CDB_CATALOG_NAME_MAX (== the public cap);
                 * clamp defensively so no over-long foreign record overruns `name`. */
                size_t n = info.name_len;
                if (n > CDBS_MAX_COLLECTION_NAME_LEN)
                    n = CDBS_MAX_COLLECTION_NAME_LEN;
                memcpy(out->name, info.name, n);
                out->name[n] = '\0';
                out->name_len = n;
            }
            out->model = info.model;
            out->store_id = id;
            out->full_text = (info.full_text_len != 0u) ? 1 : 0;
            *done = 0;
            cdb_db_unlock(&s->db);
            return CDBS_OK;
        }
    }
    cdb_db_unlock(&s->db);
    return CDBS_OK; /* *done == 1: no store after after_store_id */
}

/* SET_LAYOUT field of the store settings object (combolite spec 14.10.1):
 * 0 = row, 1 = column. Read straight from the catalog record's settings blob
 * (cdb_store_info.vector) so a columnar table is rejected WITHOUT opening its
 * table slot. Opening a columnar slot needs the col_work scratch this handle
 * does not carry, and finalizing one on close fails (CDB_E_UNSUPPORTED) and
 * leaks the db -- so cdb_table_is_column (which opens the slot) must not be used
 * here. A row table is then read through the table API, whose row-layout slot
 * closes cleanly. An unreadable/absent setting is treated as row: the row read
 * path itself fails closed if that guess is ever wrong. */
#define CDBS_SETTINGS_LAYOUT_FIELD 2u

static int store_is_columnar(const cdbs_store *s, const cdb_store_info *info)
{
    cdb_value obj, fld;
    int found = 0;

    if (info->vector_len == 0u)
        return 0;
    if (cdb_value_read(info->vector, info->vector_len, s->db.pager.order, &obj) != CDB_OK ||
        obj.type != CDB_TYPE_OBJECT)
        return 0;
    if (cdb_value_object_get(&obj, s->db.pager.order, CDBS_SETTINGS_LAYOUT_FIELD, &fld, &found) !=
            CDB_OK ||
        !found || fld.type != CDB_TYPE_INT)
        return 0;
    return fld.as.i64 == (int64_t)CDB_TABLE_LAYOUT_COLUMN;
}

cdbs_status cdbs_row_scan_next(cdbs_store *s, uint64_t store_id, uint64_t after_entry,
                               uint64_t *entry_id, uint8_t *buf, size_t cap, size_t *len, int *done)
{
    cdb_store_info info;
    cdb_status st;
    uint64_t entry = 0u;
    int dn = 0;
    size_t blen = 0u;

    if (s == NULL || s->magic != CDBS_STORE_MAGIC_LIVE || entry_id == NULL || len == NULL ||
        done == NULL)
        return CDBS_E_INVALID_ARG;
    if (buf == NULL && cap != 0u) /* NULL buffer only valid as a 0-cap size probe */
        return CDBS_E_INVALID_ARG;
    if (cap > CDBS_MAX_ROW_LEN) /* CWE-190: bound before any read */
        return CDBS_E_TOO_LARGE;

    *len = 0;
    *done = 0;

    cdb_db_lock(&s->db);

    st = cdb_catalog_get_store(&s->db.catalog, store_id, &info);
    if (st != CDB_OK) {
        cdb_db_unlock(&s->db);
        return (st == CDB_E_NOT_FOUND) ? CDBS_E_NOT_FOUND : map_core_status(st);
    }
    if ((info.flags & CDB_STORE_DROPPED) != 0u) {
        cdb_db_unlock(&s->db);
        return CDBS_E_NOT_FOUND; /* dropped: logically absent */
    }
    if (info.domain_id != 0u) {
        cdb_db_unlock(&s->db);
        return CDBS_E_SECURITY; /* enclave store: never exposed */
    }

    /* Row-shaped read, by model. A document iterates its own live-entry index; a
     * relational table is read through the table API (its rows are not plain
     * documents -- the document iterator rejects a table store). The vector /
     * time-series / graph models have no row shape in this slice, and a columnar
     * relational table needs the col_work scratch this handle does not carry --
     * both are reported CDBS_E_UNSUPPORTED (never silently empty). */
    if (info.model == CDB_MODEL_DOCUMENT) {
        st = cdb_doc_next_live(&s->db, store_id, after_entry, &entry, &dn);
        if (st != CDB_OK) {
            cdb_db_unlock(&s->db);
            return map_core_status(st);
        }
        if (dn) {
            *done = 1;
            cdb_db_unlock(&s->db);
            return CDBS_OK; /* no row after after_entry */
        }
        /* The row is the whole committed body (a cdb_value object); return its
         * raw canonical bytes, the caller decodes. Larger than cap reports the
         * needed size via *len and copies nothing (cdb_doc_get contract). */
        st = cdb_doc_get(&s->db, store_id, entry, 0u, buf, cap, &blen, NULL, 0, NULL, NULL);
    } else if (info.model == CDB_MODEL_RELATIONAL) {
        cdb_table_cursor cur;
        uint64_t batch[32];
        size_t got = 0u, i;
        int have = 0;

        if (store_is_columnar(s, &info)) {
            cdb_db_unlock(&s->db);
            return CDBS_E_UNSUPPORTED; /* columnar read needs col_work (deferred) */
        }
        /* Entry-order scan (CDB_TABLE_NO_INDEX) for the first live entry strictly
         * after after_entry. Stateless like the document path: a fresh cursor each
         * call, which re-reads up to after_entry -- acceptable for an inspection
         * surface over modest stores; entry order is ascending so the first entry
         * past after_entry is the next one. */
        memset(&cur, 0, sizeof cur);
        for (;;) {
            st = cdb_table_scan(&s->db, store_id, CDB_TABLE_NO_INDEX, NULL, 0, NULL, 0, &cur, batch,
                                sizeof batch / sizeof batch[0], &got);
            if (st != CDB_OK) {
                cdb_db_unlock(&s->db);
                return map_core_status(st);
            }
            if (got == 0u)
                break; /* end of table */
            for (i = 0; i < got; i++) {
                if (batch[i] > after_entry) {
                    entry = batch[i];
                    have = 1;
                    break;
                }
            }
            if (have)
                break;
        }
        if (!have) {
            *done = 1;
            cdb_db_unlock(&s->db);
            return CDBS_OK; /* no row after after_entry */
        }
        st = cdb_table_get(&s->db, store_id, entry, buf, cap, &blen);
    } else {
        cdb_db_unlock(&s->db);
        return CDBS_E_UNSUPPORTED; /* vector / time-series / graph: no row shape */
    }

    if (st != CDB_OK) {
        *len = blen; /* BUFFER_TOO_SMALL reports the needed size */
        cdb_db_unlock(&s->db);
        return map_core_status(st);
    }
    *entry_id = entry;
    *len = blen;
    *done = 0;
    cdb_db_unlock(&s->db);
    return CDBS_OK;
}

/* ===================================================================== graph
 * Graph / link model over the port (ABI 0.6, issue #38): typed, directed,
 * weighted edges between entries. Read AND write -- the first writable
 * non-document model. Writes are transactional (atomic: a failure commits
 * nothing); the db lock is held for every call (re-entrant, so tx_begin nesting
 * is safe) so a worker-pool task never overlaps another's link mutation. Enclave
 * endpoints are refused on a confidentiality boundary, mirroring the 0.5 read
 * surface (a link must never become a side channel into an enclave store). */

/* An endpoint store must be a public, live store. Returns CDBS_OK if so,
 * CDBS_E_SECURITY if it is an enclave store, CDBS_E_NOT_FOUND if absent/dropped.
 * The db lock must already be held. */
static cdbs_status endpoint_public(cdbs_store *s, uint64_t store_id)
{
    cdb_store_info info;
    cdb_status st = cdb_catalog_get_store(&s->db.catalog, store_id, &info);
    if (st != CDB_OK)
        return (st == CDB_E_NOT_FOUND) ? CDBS_E_NOT_FOUND : map_core_status(st);
    if ((info.flags & CDB_STORE_DROPPED) != 0u)
        return CDBS_E_NOT_FOUND;
    if (info.domain_id != 0u)
        return CDBS_E_SECURITY; /* enclave endpoint: never linkable over the port */
    return CDBS_OK;
}

/* Project a core cdb_link into the ABI-facing cdbs_link (entry refs only). */
static void fill_cdbs_link(const cdb_link *in, cdbs_link *out)
{
    out->type = in->type;
    out->src_store = in->source.store;
    out->src_entry = in->source.entry;
    out->tgt_store = in->target.store;
    out->tgt_entry = in->target.entry;
    out->weight = in->weight;
    out->flags = in->flags;
}

/* Build a core cdb_link paging cursor from an ABI cursor (key fields only). */
static cdb_link cursor_from_cdbs(const cdbs_link *a)
{
    cdb_link c;
    memset(&c, 0, sizeof c);
    c.type = a->type;
    c.source = cdb_ref_entry(a->src_store, a->src_entry);
    c.target = cdb_ref_entry(a->tgt_store, a->tgt_entry);
    return c;
}

cdbs_status cdbs_link_define_type(cdbs_store *s, const char *name, size_t nlen, uint32_t cardinality,
                                  int enforced, uint32_t on_delete, uint64_t *out_type)
{
    cdb_status st;
    uint64_t type = 0;

    if (s == NULL || s->magic != CDBS_STORE_MAGIC_LIVE || name == NULL || out_type == NULL)
        return CDBS_E_INVALID_ARG;
    if (nlen == 0u)
        return CDBS_E_INVALID_ARG;
    if (nlen > CDBS_MAX_LINK_TYPE_NAME_LEN) /* CWE-190: bound before any core work */
        return CDBS_E_TOO_LARGE;

    cdb_db_lock(&s->db);
    /* Self-committing catalog change (not inside a transaction). */
    st = cdb_link_define_type(&s->db, name, nlen, (unsigned)cardinality, enforced,
                              (unsigned)on_delete, &type);
    cdb_db_unlock(&s->db);
    if (st != CDB_OK)
        return map_core_status(st);

    *out_type = type;
    return CDBS_OK;
}

cdbs_status cdbs_link_find_type(cdbs_store *s, const char *name, size_t nlen, uint64_t *out_type,
                                int *found)
{
    cdb_status st;
    uint64_t type = 0;
    int f = 0;

    if (s == NULL || s->magic != CDBS_STORE_MAGIC_LIVE || name == NULL || out_type == NULL ||
        found == NULL)
        return CDBS_E_INVALID_ARG;
    if (nlen == 0u)
        return CDBS_E_INVALID_ARG;
    if (nlen > CDBS_MAX_LINK_TYPE_NAME_LEN)
        return CDBS_E_TOO_LARGE;

    *found = 0;
    cdb_db_lock(&s->db);
    st = cdb_link_find_type(&s->db, name, nlen, &type, &f);
    cdb_db_unlock(&s->db);
    if (st != CDB_OK)
        return map_core_status(st);

    if (f) {
        *out_type = type;
        *found = 1;
    }
    return CDBS_OK;
}

/* Shared body for add/remove: lock, check both endpoints public, run the op
 * inside a transaction, commit or abort. `removing` picks cdb_link_remove. */
static cdbs_status link_mutate(cdbs_store *s, int removing, uint64_t type, uint64_t src_store,
                              uint64_t src_entry, uint64_t tgt_store, uint64_t tgt_entry,
                              float weight)
{
    cdb_status st;
    cdbs_status rc;
    cdb_ref src;
    cdb_ref tgt;

    if (s == NULL || s->magic != CDBS_STORE_MAGIC_LIVE)
        return CDBS_E_INVALID_ARG;

    cdb_db_lock(&s->db);

    rc = endpoint_public(s, src_store);
    if (rc != CDBS_OK) {
        cdb_db_unlock(&s->db);
        return rc;
    }
    rc = endpoint_public(s, tgt_store);
    if (rc != CDBS_OK) {
        cdb_db_unlock(&s->db);
        return rc;
    }

    src = cdb_ref_entry(src_store, src_entry);
    tgt = cdb_ref_entry(tgt_store, tgt_entry);

    st = cdb_tx_begin(&s->db, CDB_DURABILITY_DEFAULT);
    if (st != CDB_OK) {
        cdb_db_unlock(&s->db);
        return CDBS_E_NOMEM;
    }
    if (removing)
        st = cdb_link_remove(&s->db, type, src, tgt);
    else
        st = cdb_link_add(&s->db, type, src, tgt, weight, 0);
    if (st != CDB_OK) {
        (void)cdb_tx_abort(&s->db);
        cdb_db_unlock(&s->db);
        return map_core_status(st);
    }
    st = cdb_tx_commit(&s->db);
    cdb_db_unlock(&s->db);
    if (st != CDB_OK)
        return CDBS_E_NOMEM;
    return CDBS_OK;
}

cdbs_status cdbs_link_add(cdbs_store *s, uint64_t type, uint64_t src_store, uint64_t src_entry,
                          uint64_t tgt_store, uint64_t tgt_entry, float weight)
{
    return link_mutate(s, 0, type, src_store, src_entry, tgt_store, tgt_entry, weight);
}

cdbs_status cdbs_link_remove(cdbs_store *s, uint64_t type, uint64_t src_store, uint64_t src_entry,
                             uint64_t tgt_store, uint64_t tgt_entry)
{
    return link_mutate(s, 1, type, src_store, src_entry, tgt_store, tgt_entry, 0.0f);
}

cdbs_status cdbs_link_list_next(cdbs_store *s, uint64_t entry_store, uint64_t entry_id,
                                int direction, uint64_t type, const cdbs_link *after,
                                cdbs_link *out, int *done)
{
    cdb_status st;
    cdbs_status rc;
    cdb_ref entry;
    cdb_link one;
    cdb_link cur;
    size_t n = 0;

    if (s == NULL || s->magic != CDBS_STORE_MAGIC_LIVE || out == NULL || done == NULL)
        return CDBS_E_INVALID_ARG;
    if (direction != CDBS_LINK_OUT && direction != CDBS_LINK_IN)
        return CDBS_E_INVALID_ARG;

    *done = 0;
    cdb_db_lock(&s->db);

    rc = endpoint_public(s, entry_store);
    if (rc != CDBS_OK) {
        cdb_db_unlock(&s->db);
        /* A not-found endpoint simply has no links: report done, not an error. */
        if (rc == CDBS_E_NOT_FOUND) {
            *done = 1;
            return CDBS_OK;
        }
        return rc;
    }

    entry = cdb_ref_entry(entry_store, entry_id);
    if (after != NULL)
        cur = cursor_from_cdbs(after);
    st = cdb_link_list(&s->db, entry, direction, type, after ? &cur : NULL, &one, 1u, &n);
    cdb_db_unlock(&s->db);
    if (st != CDB_OK)
        return map_core_status(st);

    if (n == 0u) {
        *done = 1;
        return CDBS_OK;
    }
    fill_cdbs_link(&one, out);
    return CDBS_OK;
}

cdbs_status cdbs_link_scan_next(cdbs_store *s, const cdbs_link *after, cdbs_link *out, int *done)
{
    cdb_status st;
    cdb_link one;
    cdb_link cur;
    size_t n = 0;

    if (s == NULL || s->magic != CDBS_STORE_MAGIC_LIVE || out == NULL || done == NULL)
        return CDBS_E_INVALID_ARG;

    *done = 0;
    if (after != NULL)
        cur = cursor_from_cdbs(after);

    cdb_db_lock(&s->db);
    st = cdb_link_scan(&s->db, after ? &cur : NULL, &one, 1u, &n);
    cdb_db_unlock(&s->db);
    if (st != CDB_OK)
        return map_core_status(st);

    if (n == 0u) {
        *done = 1;
        return CDBS_OK;
    }
    fill_cdbs_link(&one, out);
    return CDBS_OK;
}

/* ==================================================================== vector
 * Vector model over the port (ABI 0.7, issue #40): create an f32 collection,
 * insert/delete vectors, read by k-NN search or live scan. Vectors cross the ABI
 * as host-order float arrays and are encoded to the core canonical vector value
 * here (little-endian, matching the store). Writes are transactional; the db lock
 * is held for every call; enclave collections are refused (endpoint_public). */

/* Encode `dims` host-order floats into a canonical f32 vector value in `buf`.
 * Returns the encoded length via *out_len. buf must hold dims*4 + a small header;
 * callers size it from the CDBS_MAX_VEC_DIMS bound. */
static cdbs_status encode_vec_f32(const float *vec, uint32_t dims, uint8_t *buf, size_t cap,
                                 size_t *out_len)
{
    cdb_value_writer w;
    cdb_value_writer_init(&w, buf, cap, CDB_ORDER_LITTLE, CDB_DECIMAL_COMPACT);
    if (cdb_value_write_vector(&w, CDB_VEC_F32, (uint64_t)dims, vec) != CDB_OK)
        return CDBS_E_INVALID_ARG;
    *out_len = cdb_value_writer_len(&w);
    return CDBS_OK;
}

/* Map a CDBS_VEC_ELEM_* to the core cdb_vector_elem; 0 for an unknown value. */
static int vec_elem_to_core(uint32_t e, cdb_vector_elem *out)
{
    switch (e) {
    case CDBS_VEC_ELEM_F32:
        *out = CDB_VEC_F32;
        return 1;
    case CDBS_VEC_ELEM_F16:
        *out = CDB_VEC_F16;
        return 1;
    case CDBS_VEC_ELEM_BF16:
        *out = CDB_VEC_BF16;
        return 1;
    case CDBS_VEC_ELEM_I8:
        *out = CDB_VEC_I8;
        return 1;
    default:
        return 0;
    }
}

cdbs_status cdbs_vec_create_typed(cdbs_store *s, const char *name, size_t nlen, uint32_t dims,
                                  uint32_t elem, uint32_t measure, const char *model,
                                  size_t model_len, const char *model_version,
                                  size_t model_version_len, uint64_t *out_store)
{
    cdb_vec_config cfg;
    cdb_vector_elem ce;
    cdb_status st;
    uint64_t id = 0;

    if (s == NULL || s->magic != CDBS_STORE_MAGIC_LIVE || name == NULL || out_store == NULL)
        return CDBS_E_INVALID_ARG;
    if (model == NULL || model_version == NULL)
        return CDBS_E_INVALID_ARG;
    if (nlen == 0u || dims == 0u || model_len == 0u || model_version_len == 0u)
        return CDBS_E_INVALID_ARG;
    if (!vec_elem_to_core(elem, &ce))
        return CDBS_E_INVALID_ARG;
    if (measure != CDBS_VEC_MEASURE_COSINE && measure != CDBS_VEC_MEASURE_DOT)
        return CDBS_E_INVALID_ARG;
    if (nlen > CDBS_MAX_COLLECTION_NAME_LEN || dims > CDBS_MAX_VEC_DIMS /* CWE-190 */
        || model_len > CDBS_MAX_VEC_MODEL_LEN || model_version_len > CDBS_MAX_VEC_MODEL_LEN)
        return CDBS_E_TOO_LARGE;

    memset(&cfg, 0, sizeof cfg);
    cfg.elem = ce;
    cfg.dims = dims;
    cfg.measure = measure;
    cfg.model = model;
    cfg.model_len = model_len;
    cfg.model_version = model_version;
    cfg.model_version_len = model_version_len;

    cdb_db_lock(&s->db);
    st = cdb_vec_create(&s->db, name, nlen, &cfg, &id); /* self-committing */
    cdb_db_unlock(&s->db);
    if (st != CDB_OK)
        return map_core_status(st);

    *out_store = id;
    return CDBS_OK;
}

cdbs_status cdbs_vec_create(cdbs_store *s, const char *name, size_t nlen, uint32_t dims,
                            uint32_t measure, const char *model, size_t model_len,
                            const char *model_version, size_t model_version_len,
                            uint64_t *out_store)
{
    /* The f32 convenience form of cdbs_vec_create_typed. */
    return cdbs_vec_create_typed(s, name, nlen, dims, CDBS_VEC_ELEM_F32, measure, model, model_len,
                                 model_version, model_version_len, out_store);
}

/* Reads a collection's element type and dimensions (caller holds the db lock).
 * Returns a mapped status; the model buffers are required by cdb_vec_describe. */
static cdbs_status vec_describe_locked(cdbs_store *s, uint64_t vec_store, cdb_vector_elem *elem,
                                       uint32_t *dims)
{
    cdb_vec_config cfg;
    char model[CDB_VEC_MODEL_MAX];
    char mv[CDB_VEC_MODEL_MAX];
    cdb_status st;
    memset(&cfg, 0, sizeof cfg);
    st = cdb_vec_describe(&s->db, vec_store, &cfg, model, mv);
    if (st != CDB_OK)
        return map_core_status(st);
    *elem = cfg.elem;
    *dims = cfg.dims;
    return CDBS_OK;
}

/* Shared body for the raw (any-element-type) insert/search: discover the
 * collection's element type, check the shape, encode `elems` (dims of that type)
 * into `buf`. Caller holds the db lock and has run endpoint_public. */
static cdbs_status encode_vec_raw(cdbs_store *s, uint64_t vec_store, const void *elems, uint32_t dims,
                                  uint8_t *buf, size_t cap, size_t *out_len)
{
    cdb_vector_elem elem;
    uint32_t cdims = 0;
    cdbs_status rc = vec_describe_locked(s, vec_store, &elem, &cdims);
    cdb_value_writer w;
    if (rc != CDBS_OK)
        return rc;
    if (dims != cdims)
        return CDBS_E_INVALID_ARG; /* shape mismatch */
    cdb_value_writer_init(&w, buf, cap, CDB_ORDER_LITTLE, CDB_DECIMAL_COMPACT);
    if (cdb_value_write_vector(&w, elem, (uint64_t)dims, elems) != CDB_OK)
        return CDBS_E_INVALID_ARG;
    *out_len = cdb_value_writer_len(&w);
    return CDBS_OK;
}

cdbs_status cdbs_vec_insert_raw(cdbs_store *s, uint64_t vec_store, const void *elems, uint32_t dims,
                                uint64_t *out_entry)
{
    uint8_t buf[CDBS_MAX_VEC_DIMS * 4u + 64u];
    size_t len = 0;
    cdb_status st;
    cdbs_status rc;
    uint64_t entry = 0;

    if (s == NULL || s->magic != CDBS_STORE_MAGIC_LIVE || elems == NULL || out_entry == NULL)
        return CDBS_E_INVALID_ARG;
    if (dims == 0u)
        return CDBS_E_INVALID_ARG;
    if (dims > CDBS_MAX_VEC_DIMS)
        return CDBS_E_TOO_LARGE;

    cdb_db_lock(&s->db);
    rc = endpoint_public(s, vec_store);
    if (rc != CDBS_OK) {
        cdb_db_unlock(&s->db);
        return rc;
    }
    rc = encode_vec_raw(s, vec_store, elems, dims, buf, sizeof buf, &len);
    if (rc != CDBS_OK) {
        cdb_db_unlock(&s->db);
        return rc;
    }
    st = cdb_tx_begin(&s->db, CDB_DURABILITY_DEFAULT);
    if (st != CDB_OK) {
        cdb_db_unlock(&s->db);
        return CDBS_E_NOMEM;
    }
    st = cdb_vec_insert(&s->db, vec_store, buf, len, 0u, 0u, &entry);
    if (st != CDB_OK) {
        (void)cdb_tx_abort(&s->db);
        cdb_db_unlock(&s->db);
        return map_core_status(st);
    }
    st = cdb_tx_commit(&s->db);
    cdb_db_unlock(&s->db);
    if (st != CDB_OK)
        return CDBS_E_NOMEM;
    *out_entry = entry;
    return CDBS_OK;
}

cdbs_status cdbs_vec_search_raw(cdbs_store *s, uint64_t vec_store, const void *query, uint32_t dims,
                                uint32_t k, cdbs_vec_hit *hits, uint32_t *n)
{
    uint8_t buf[CDBS_MAX_VEC_DIMS * 4u + 64u];
    cdb_vec_hit core_hits[CDBS_MAX_VEC_K];
    size_t len = 0;
    size_t got = 0;
    size_t i;
    cdb_status st;
    cdbs_status rc;

    if (s == NULL || s->magic != CDBS_STORE_MAGIC_LIVE || query == NULL || hits == NULL || n == NULL)
        return CDBS_E_INVALID_ARG;
    if (dims == 0u || k == 0u)
        return CDBS_E_INVALID_ARG;
    if (dims > CDBS_MAX_VEC_DIMS || k > CDBS_MAX_VEC_K)
        return CDBS_E_TOO_LARGE;

    *n = 0;
    cdb_db_lock(&s->db);
    rc = endpoint_public(s, vec_store);
    if (rc != CDBS_OK) {
        cdb_db_unlock(&s->db);
        return rc;
    }
    rc = encode_vec_raw(s, vec_store, query, dims, buf, sizeof buf, &len);
    if (rc != CDBS_OK) {
        cdb_db_unlock(&s->db);
        return rc;
    }
    st = cdb_vec_search(&s->db, vec_store, buf, len, CDB_VEC_BASE, core_hits, (size_t)k, &got);
    cdb_db_unlock(&s->db);
    if (st != CDB_OK)
        return map_core_status(st);

    for (i = 0; i < got && i < (size_t)k; i++) {
        hits[i].entry = core_hits[i].entry;
        hits[i].distance = core_hits[i].distance;
        hits[i].source_store = core_hits[i].source_store;
        hits[i].source_entry = core_hits[i].source_entry;
        hits[i].source_state = (uint32_t)core_hits[i].source_state;
    }
    *n = (uint32_t)(got < (size_t)k ? got : (size_t)k);
    return CDBS_OK;
}

cdbs_status cdbs_vec_insert(cdbs_store *s, uint64_t vec_store, const float *vec, uint32_t dims,
                            uint64_t *out_entry)
{
    uint8_t buf[CDBS_MAX_VEC_DIMS * 4u + 64u];
    size_t len = 0;
    cdb_status st;
    cdbs_status rc;
    uint64_t entry = 0;

    if (s == NULL || s->magic != CDBS_STORE_MAGIC_LIVE || vec == NULL || out_entry == NULL)
        return CDBS_E_INVALID_ARG;
    if (dims == 0u)
        return CDBS_E_INVALID_ARG;
    if (dims > CDBS_MAX_VEC_DIMS)
        return CDBS_E_TOO_LARGE;

    cdb_db_lock(&s->db);
    rc = endpoint_public(s, vec_store);
    if (rc != CDBS_OK) {
        cdb_db_unlock(&s->db);
        return rc;
    }
    rc = encode_vec_f32(vec, dims, buf, sizeof buf, &len);
    if (rc != CDBS_OK) {
        cdb_db_unlock(&s->db);
        return rc;
    }
    st = cdb_tx_begin(&s->db, CDB_DURABILITY_DEFAULT);
    if (st != CDB_OK) {
        cdb_db_unlock(&s->db);
        return CDBS_E_NOMEM;
    }
    st = cdb_vec_insert(&s->db, vec_store, buf, len, 0u, 0u, &entry);
    if (st != CDB_OK) {
        (void)cdb_tx_abort(&s->db);
        cdb_db_unlock(&s->db);
        return map_core_status(st);
    }
    st = cdb_tx_commit(&s->db);
    cdb_db_unlock(&s->db);
    if (st != CDB_OK)
        return CDBS_E_NOMEM;
    *out_entry = entry;
    return CDBS_OK;
}

cdbs_status cdbs_vec_delete(cdbs_store *s, uint64_t vec_store, uint64_t entry)
{
    cdb_status st;
    cdbs_status rc;

    if (s == NULL || s->magic != CDBS_STORE_MAGIC_LIVE)
        return CDBS_E_INVALID_ARG;

    cdb_db_lock(&s->db);
    rc = endpoint_public(s, vec_store);
    if (rc != CDBS_OK) {
        cdb_db_unlock(&s->db);
        return rc;
    }
    st = cdb_tx_begin(&s->db, CDB_DURABILITY_DEFAULT);
    if (st != CDB_OK) {
        cdb_db_unlock(&s->db);
        return CDBS_E_NOMEM;
    }
    st = cdb_vec_delete(&s->db, vec_store, entry);
    if (st != CDB_OK) {
        (void)cdb_tx_abort(&s->db);
        cdb_db_unlock(&s->db);
        return map_core_status(st);
    }
    st = cdb_tx_commit(&s->db);
    cdb_db_unlock(&s->db);
    if (st != CDB_OK)
        return CDBS_E_NOMEM;
    return CDBS_OK;
}

cdbs_status cdbs_vec_search(cdbs_store *s, uint64_t vec_store, const float *query, uint32_t dims,
                            uint32_t k, cdbs_vec_hit *hits, uint32_t *n)
{
    uint8_t buf[CDBS_MAX_VEC_DIMS * 4u + 64u];
    cdb_vec_hit core_hits[CDBS_MAX_VEC_K];
    size_t len = 0;
    size_t got = 0;
    size_t i;
    cdb_status st;
    cdbs_status rc;

    if (s == NULL || s->magic != CDBS_STORE_MAGIC_LIVE || query == NULL || hits == NULL || n == NULL)
        return CDBS_E_INVALID_ARG;
    if (dims == 0u || k == 0u)
        return CDBS_E_INVALID_ARG;
    if (dims > CDBS_MAX_VEC_DIMS || k > CDBS_MAX_VEC_K) /* CWE-190 */
        return CDBS_E_TOO_LARGE;

    *n = 0;
    cdb_db_lock(&s->db);
    rc = endpoint_public(s, vec_store);
    if (rc != CDBS_OK) {
        cdb_db_unlock(&s->db);
        return rc;
    }
    rc = encode_vec_f32(query, dims, buf, sizeof buf, &len);
    if (rc != CDBS_OK) {
        cdb_db_unlock(&s->db);
        return rc;
    }
    st = cdb_vec_search(&s->db, vec_store, buf, len, CDB_VEC_BASE, core_hits, (size_t)k, &got);
    cdb_db_unlock(&s->db);
    if (st != CDB_OK)
        return map_core_status(st);

    for (i = 0; i < got && i < (size_t)k; i++) {
        hits[i].entry = core_hits[i].entry;
        hits[i].distance = core_hits[i].distance;
        hits[i].source_store = core_hits[i].source_store;
        hits[i].source_entry = core_hits[i].source_entry;
        hits[i].source_state = (uint32_t)core_hits[i].source_state;
    }
    *n = (uint32_t)(got < (size_t)k ? got : (size_t)k);
    return CDBS_OK;
}

cdbs_status cdbs_vec_scan_next(cdbs_store *s, uint64_t vec_store, uint64_t after,
                               uint64_t *out_entry, int *done)
{
    cdb_status st;
    cdbs_status rc;
    uint64_t entry = 0;
    int d = 0;

    if (s == NULL || s->magic != CDBS_STORE_MAGIC_LIVE || out_entry == NULL || done == NULL)
        return CDBS_E_INVALID_ARG;

    *done = 0;
    cdb_db_lock(&s->db);
    rc = endpoint_public(s, vec_store);
    if (rc != CDBS_OK) {
        cdb_db_unlock(&s->db);
        return rc;
    }
    st = cdb_vec_next_live(&s->db, vec_store, after, &entry, &d);
    cdb_db_unlock(&s->db);
    if (st != CDB_OK)
        return map_core_status(st);

    if (d)
        *done = 1;
    else
        *out_entry = entry;
    return CDBS_OK;
}

/* =============================================================== time-series
 * Time-series metric lane over the port (ABI 0.8, issue #44): a store holds
 * series; each series here carries one f64 field (id 1). Points cross the ABI as
 * parallel int64 ts + double value arrays and are encoded to / decoded from the
 * core canonical point object {1: f64}. Writes are transactional; the db lock is
 * held for every call; enclave stores are refused (endpoint_public). */

/* Encode one metric value as the canonical point object {1: f64(v)}. */
static cdbs_status encode_ts_f64(double v, uint8_t *buf, size_t cap, size_t *out_len)
{
    cdb_value_writer w;
    cdb_value_writer_init(&w, buf, cap, CDB_ORDER_LITTLE, CDB_DECIMAL_COMPACT);
    if (cdb_value_begin_object(&w) != CDB_OK || cdb_value_field(&w, 1u) != CDB_OK
        || cdb_value_write_f64(&w, v) != CDB_OK || cdb_value_end_object(&w) != CDB_OK)
        return CDBS_E_INVALID_ARG;
    *out_len = cdb_value_writer_len(&w);
    return CDBS_OK;
}

/* Decode field 1 of a point object as f64; a missing/other-typed field is 0.0
 * (int is read tolerantly). `buf`+`off`, `len` bytes is one encoded point. */
static double decode_ts_f64(const uint8_t *buf, size_t off, size_t len)
{
    cdb_value obj, fld;
    int found = 0;
    if (cdb_value_read(buf + off, len, CDB_ORDER_LITTLE, &obj) != CDB_OK)
        return 0.0;
    if (cdb_value_object_get(&obj, CDB_ORDER_LITTLE, 1u, &fld, &found) != CDB_OK || !found)
        return 0.0;
    if (fld.type == CDB_TYPE_F64)
        return fld.as.f64;
    if (fld.type == CDB_TYPE_INT)
        return (double)fld.as.i64;
    return 0.0;
}

cdbs_status cdbs_ts_create(cdbs_store *s, const char *name, size_t nlen, uint64_t *out_store)
{
    cdb_status st;
    uint64_t id = 0;

    if (s == NULL || s->magic != CDBS_STORE_MAGIC_LIVE || name == NULL || out_store == NULL)
        return CDBS_E_INVALID_ARG;
    if (nlen == 0u)
        return CDBS_E_INVALID_ARG;
    if (nlen > CDBS_MAX_COLLECTION_NAME_LEN)
        return CDBS_E_TOO_LARGE;

    cdb_db_lock(&s->db);
    st = cdb_ts_create(&s->db, name, nlen, CDB_TS_LATE_ACCEPT, 0, &id); /* self-committing */
    cdb_db_unlock(&s->db);
    if (st != CDB_OK)
        return map_core_status(st);

    *out_store = id;
    return CDBS_OK;
}

cdbs_status cdbs_ts_series(cdbs_store *s, uint64_t ts_store, const char *name, size_t nlen,
                           uint32_t precision, int create, uint64_t *out_series, int *created)
{
    cdb_ts_def def;
    cdb_status st;
    cdbs_status rc;
    uint64_t series = 0;
    int made = 0;

    if (s == NULL || s->magic != CDBS_STORE_MAGIC_LIVE || name == NULL || out_series == NULL)
        return CDBS_E_INVALID_ARG;
    if (nlen == 0u || precision > CDBS_TS_NANOS)
        return CDBS_E_INVALID_ARG;
    if (nlen > CDBS_MAX_COLLECTION_NAME_LEN)
        return CDBS_E_TOO_LARGE;

    memset(&def, 0, sizeof def);
    def.precision = (uint8_t)precision;
    def.window = 0;          /* 0 = one hour (the core default) */
    def.change_of_value = 0; /* store every point */
    def.nfields = 1u;
    def.fields[0].id = 1u;
    def.fields[0].type = (uint8_t)CDB_TYPE_F64;

    cdb_db_lock(&s->db);
    rc = endpoint_public(s, ts_store);
    if (rc != CDBS_OK) {
        cdb_db_unlock(&s->db);
        return rc;
    }
    if (create) {
        st = cdb_tx_begin(&s->db, CDB_DURABILITY_DEFAULT);
        if (st != CDB_OK) {
            cdb_db_unlock(&s->db);
            return CDBS_E_NOMEM;
        }
        st = cdb_ts_series(&s->db, ts_store, name, nlen, NULL, 0, &def, &series, &made);
        if (st != CDB_OK) {
            (void)cdb_tx_abort(&s->db);
            cdb_db_unlock(&s->db);
            return map_core_status(st);
        }
        st = cdb_tx_commit(&s->db);
        cdb_db_unlock(&s->db);
        if (st != CDB_OK)
            return CDBS_E_NOMEM;
    } else {
        /* Read-only lookup: no def, no transaction; missing is CDBS_E_NOT_FOUND. */
        st = cdb_ts_series(&s->db, ts_store, name, nlen, NULL, 0, NULL, &series, &made);
        cdb_db_unlock(&s->db);
        if (st != CDB_OK)
            return map_core_status(st);
    }

    *out_series = series;
    if (created != NULL)
        *created = made;
    return CDBS_OK;
}

cdbs_status cdbs_ts_append(cdbs_store *s, uint64_t ts_store, uint64_t series, const int64_t *ts,
                           const double *vals, uint32_t n)
{
    cdb_status st;
    cdbs_status rc;
    uint32_t i;

    if (s == NULL || s->magic != CDBS_STORE_MAGIC_LIVE || ts == NULL || vals == NULL)
        return CDBS_E_INVALID_ARG;
    if (n == 0u)
        return CDBS_E_INVALID_ARG;
    if (n > CDBS_MAX_TS_BATCH)
        return CDBS_E_TOO_LARGE;

    cdb_db_lock(&s->db);
    rc = endpoint_public(s, ts_store);
    if (rc != CDBS_OK) {
        cdb_db_unlock(&s->db);
        return rc;
    }
    st = cdb_tx_begin(&s->db, CDB_DURABILITY_DEFAULT);
    if (st != CDB_OK) {
        cdb_db_unlock(&s->db);
        return CDBS_E_NOMEM;
    }
    /* One point at a time into a small reused buffer: O(1) scratch, all in one
     * transaction so the batch is atomic (any refusal aborts the whole append). */
    for (i = 0; i < n; i++) {
        uint8_t pbuf[64];
        size_t plen = 0;
        cdb_ts_in in;
        rc = encode_ts_f64(vals[i], pbuf, sizeof pbuf, &plen);
        if (rc != CDBS_OK) {
            (void)cdb_tx_abort(&s->db);
            cdb_db_unlock(&s->db);
            return rc;
        }
        in.ts = ts[i];
        in.use_clock = 0;
        in.values = pbuf;
        in.len = plen;
        st = cdb_ts_append(&s->db, ts_store, series, &in, 1u);
        if (st != CDB_OK) {
            (void)cdb_tx_abort(&s->db);
            cdb_db_unlock(&s->db);
            return map_core_status(st);
        }
    }
    st = cdb_tx_commit(&s->db);
    cdb_db_unlock(&s->db);
    if (st != CDB_OK)
        return CDBS_E_NOMEM;
    return CDBS_OK;
}

cdbs_status cdbs_ts_range(cdbs_store *s, uint64_t ts_store, uint64_t series, int64_t from,
                          int64_t to, int64_t *out_ts, double *out_val, uint32_t max, uint32_t *n,
                          int64_t *next)
{
    enum { CHUNK = 128 };
    uint8_t buf[CHUNK * 64];
    cdb_ts_row rows[CHUNK];
    cdb_status st;
    cdbs_status rc;
    uint32_t total = 0;
    int64_t cur = from;
    int64_t nxt = to;

    if (s == NULL || s->magic != CDBS_STORE_MAGIC_LIVE || out_ts == NULL || out_val == NULL
        || n == NULL)
        return CDBS_E_INVALID_ARG;
    if (max == 0u)
        return CDBS_E_INVALID_ARG;
    if (max > CDBS_MAX_TS_BATCH)
        return CDBS_E_TOO_LARGE;

    *n = 0;
    cdb_db_lock(&s->db);
    rc = endpoint_public(s, ts_store);
    if (rc != CDBS_OK) {
        cdb_db_unlock(&s->db);
        return rc;
    }
    /* Fill the caller's arrays in bounded internal chunks (O(1) stack). */
    while (total < max) {
        size_t want = (size_t)(max - total);
        size_t got = 0;
        size_t j;
        int64_t step = to;
        if (want > (size_t)CHUNK)
            want = (size_t)CHUNK;
        st = cdb_ts_range(&s->db, ts_store, series, cur, to, buf, sizeof buf, rows, want, &got,
                          &step);
        if (st != CDB_OK) {
            cdb_db_unlock(&s->db);
            return map_core_status(st);
        }
        for (j = 0; j < got; j++) {
            out_ts[total] = rows[j].ts;
            out_val[total] = decode_ts_f64(buf, rows[j].off, rows[j].len);
            total++;
        }
        nxt = step;
        if (got == 0u || step >= to)
            break;
        cur = step;
    }
    cdb_db_unlock(&s->db);

    *n = total;
    if (next != NULL)
        *next = nxt;
    return CDBS_OK;
}

/* ================================================================ relational
 * Table lane over the port (ABI 0.9, issue #46): create a typed row-layout table
 * and insert typed rows. Rows are read back through the 0.5 inspection surface
 * (cdbs_row_scan_next). Values cross the ABI as a tagged cdbs_value; a row is a set
 * of (field id, value) pairs the wrapper encodes to the core canonical row object.
 * Writes are transactional under the db lock; enclave tables are refused. */

/* Map a CDBS_VAL_* column/value type to the core cdb_value_type. Returns 0 for a
 * value that is not a legal column type (NULL or unknown). */
static int cdbs_type_to_core(uint32_t t, cdb_value_type *out)
{
    switch (t) {
    case CDBS_VAL_INT:
        *out = CDB_TYPE_INT;
        return 1;
    case CDBS_VAL_F64:
        *out = CDB_TYPE_F64;
        return 1;
    case CDBS_VAL_BOOL:
        *out = CDB_TYPE_BOOL;
        return 1;
    case CDBS_VAL_STRING:
        *out = CDB_TYPE_STRING;
        return 1;
    case CDBS_VAL_BINARY:
        *out = CDB_TYPE_BINARY;
        return 1;
    default:
        return 0;
    }
}

/* Write one tagged value into the row writer. */
static cdbs_status write_cell(cdb_value_writer *w, const cdbs_value *v)
{
    cdb_status st;
    switch (v->type) {
    case CDBS_VAL_NULL:
        st = cdb_value_write_null(w);
        break;
    case CDBS_VAL_INT:
        st = cdb_value_write_int(w, v->i64);
        break;
    case CDBS_VAL_F64:
        st = cdb_value_write_f64(w, v->f64);
        break;
    case CDBS_VAL_BOOL:
        st = cdb_value_write_bool(w, v->boolean ? 1 : 0);
        break;
    case CDBS_VAL_STRING:
        if (v->ptr == NULL)
            return CDBS_E_INVALID_ARG;
        st = cdb_value_write_string(w, (const char *)v->ptr, v->len);
        break;
    case CDBS_VAL_BINARY:
        if (v->ptr == NULL)
            return CDBS_E_INVALID_ARG;
        st = cdb_value_write_binary(w, v->ptr, v->len);
        break;
    default:
        return CDBS_E_INVALID_ARG;
    }
    return st == CDB_OK ? CDBS_OK : map_core_status(st);
}

cdbs_status cdbs_table_create(cdbs_store *s, const char *name, size_t nlen, const cdbs_column *cols,
                              uint32_t ncols, uint64_t *out_store, uint64_t *out_field_ids)
{
    cdb_table_column core_cols[CDBS_MAX_TABLE_COLUMNS];
    cdb_table_def def;
    cdb_status st;
    uint64_t id = 0;
    uint32_t i;

    if (s == NULL || s->magic != CDBS_STORE_MAGIC_LIVE || name == NULL || cols == NULL
        || out_store == NULL)
        return CDBS_E_INVALID_ARG;
    if (nlen == 0u || ncols == 0u)
        return CDBS_E_INVALID_ARG;
    if (nlen > CDBS_MAX_COLLECTION_NAME_LEN || ncols > CDBS_MAX_TABLE_COLUMNS) /* CWE-190 */
        return CDBS_E_TOO_LARGE;

    memset(core_cols, 0, sizeof core_cols);
    for (i = 0; i < ncols; i++) {
        cdb_value_type ct;
        if (cols[i].name == NULL || cols[i].name_len == 0u)
            return CDBS_E_INVALID_ARG;
        if (cols[i].name_len > CDBS_MAX_COLLECTION_NAME_LEN)
            return CDBS_E_TOO_LARGE;
        if (!cdbs_type_to_core(cols[i].type, &ct))
            return CDBS_E_INVALID_ARG;
        core_cols[i].name = cols[i].name;
        core_cols[i].name_len = cols[i].name_len;
        core_cols[i].type = ct;
        core_cols[i].not_null = cols[i].not_null ? 1 : 0;
        core_cols[i].default_value = NULL;
        core_cols[i].default_len = 0;
    }

    memset(&def, 0, sizeof def);
    def.columns = core_cols;
    def.ncolumns = ncols;
    def.primary_key = NULL;
    def.npk = 0;
    def.keep = 0;
    def.layout = CDB_TABLE_LAYOUT_ROW;

    cdb_db_lock(&s->db);
    st = cdb_table_create(&s->db, name, nlen, &def, &id); /* self-committing */
    if (st != CDB_OK) {
        cdb_db_unlock(&s->db);
        return map_core_status(st);
    }
    if (out_field_ids != NULL) {
        for (i = 0; i < ncols; i++) {
            st = cdb_table_column_id(&s->db, id, cols[i].name, cols[i].name_len, &out_field_ids[i]);
            if (st != CDB_OK) {
                cdb_db_unlock(&s->db);
                return map_core_status(st);
            }
        }
    }
    cdb_db_unlock(&s->db);

    *out_store = id;
    return CDBS_OK;
}

cdbs_status cdbs_table_insert(cdbs_store *s, uint64_t table_store, const cdbs_field_value *fields,
                              uint32_t nfields, uint64_t *out_entry)
{
    cdbs_field_value sorted[CDBS_MAX_TABLE_COLUMNS];
    cdb_value_writer w;
    cdb_status st;
    cdbs_status rc;
    uint64_t entry = 0;
    size_t len;
    uint32_t i, j;

    if (s == NULL || s->magic != CDBS_STORE_MAGIC_LIVE || fields == NULL || out_entry == NULL)
        return CDBS_E_INVALID_ARG;
    if (nfields == 0u)
        return CDBS_E_INVALID_ARG;
    if (nfields > CDBS_MAX_TABLE_COLUMNS)
        return CDBS_E_TOO_LARGE;

    /* The canonical object directory is ordered by field id; sort the caller's
     * pairs so order of presentation does not matter (insertion sort, n <= 64). */
    for (i = 0; i < nfields; i++)
        sorted[i] = fields[i];
    for (i = 1; i < nfields; i++) {
        cdbs_field_value key = sorted[i];
        j = i;
        while (j > 0u && sorted[j - 1u].field_id > key.field_id) {
            sorted[j] = sorted[j - 1u];
            j--;
        }
        sorted[j] = key;
    }

    cdb_db_lock(&s->db);
    rc = endpoint_public(s, table_store);
    if (rc != CDBS_OK) {
        cdb_db_unlock(&s->db);
        return rc;
    }

    cdb_value_writer_init(&w, s->enc_buf, s->enc_cap, CDB_ORDER_LITTLE, CDB_DECIMAL_COMPACT);
    if (cdb_value_begin_object(&w) != CDB_OK) {
        cdb_db_unlock(&s->db);
        return CDBS_E_TOO_LARGE;
    }
    for (i = 0; i < nfields; i++) {
        if (cdb_value_field(&w, sorted[i].field_id) != CDB_OK) {
            cdb_db_unlock(&s->db);
            return CDBS_E_INVALID_ARG; /* duplicate or non-increasing field id */
        }
        rc = write_cell(&w, &sorted[i].value);
        if (rc != CDBS_OK) {
            cdb_db_unlock(&s->db);
            return rc;
        }
    }
    if (cdb_value_end_object(&w) != CDB_OK) {
        cdb_db_unlock(&s->db);
        return CDBS_E_TOO_LARGE;
    }
    len = cdb_value_writer_len(&w);

    st = cdb_tx_begin(&s->db, CDB_DURABILITY_DEFAULT);
    if (st != CDB_OK) {
        cdb_db_unlock(&s->db);
        return CDBS_E_NOMEM;
    }
    st = cdb_table_insert(&s->db, table_store, s->enc_buf, len, &entry);
    if (st != CDB_OK) {
        (void)cdb_tx_abort(&s->db);
        cdb_db_unlock(&s->db);
        return map_core_status(st);
    }
    st = cdb_tx_commit(&s->db);
    cdb_db_unlock(&s->db);
    if (st != CDB_OK)
        return CDBS_E_NOMEM;

    *out_entry = entry;
    return CDBS_OK;
}

/* ---- enclave lane (ABI 0.11, issue #50) ------------------------------------
 *
 * Confidential document stores: a thin, lock-held wrapper over the core enclave
 * primitives (cdb_db_create_enclave / _open_enclave / _create_store_in_enclave,
 * src/cdb_db.h). All enclave semantics -- key wrapping, domain stamping, at-rest
 * encryption -- stay in core. The handle must carry a master key (opened with
 * cdbs_store_open_keyed); without one the core fails these closed (CDB_E_SECURITY).
 * The public read/write surface still refuses enclave stores via endpoint_public,
 * so an enclave's rows are reachable ONLY here, and only while its enclave is open.
 */

cdbs_status cdbs_enclave_create(cdbs_store *s, const char *key_ref, size_t key_ref_len,
                                uint64_t *out_enclave)
{
    cdb_status st;
    uint64_t id = 0;
    char ref[CDBS_MAX_KEYREF_LEN + 1];

    if (s == NULL || s->magic != CDBS_STORE_MAGIC_LIVE || key_ref == NULL || out_enclave == NULL)
        return CDBS_E_INVALID_ARG;
    if (key_ref_len == 0u)
        return CDBS_E_INVALID_ARG;
    if (key_ref_len > CDBS_MAX_KEYREF_LEN) /* CWE-190 */
        return CDBS_E_TOO_LARGE;
    /* The core takes a NUL-terminated key reference; copy into a bounded buffer. */
    memcpy(ref, key_ref, key_ref_len);
    ref[key_ref_len] = '\0';

    cdb_db_lock(&s->db);
    st = cdb_db_create_enclave(&s->db, ref, 0u, 0u, &id); /* self-committing; opens it */
    cdb_db_unlock(&s->db);
    if (st != CDB_OK)
        return map_core_status(st);

    *out_enclave = id;
    return CDBS_OK;
}

cdbs_status cdbs_enclave_open(cdbs_store *s, uint64_t enclave_id)
{
    cdb_status st;

    if (s == NULL || s->magic != CDBS_STORE_MAGIC_LIVE)
        return CDBS_E_INVALID_ARG;

    cdb_db_lock(&s->db);
    st = cdb_db_open_enclave(&s->db, enclave_id);
    cdb_db_unlock(&s->db);
    return st == CDB_OK ? CDBS_OK : map_core_status(st);
}

cdbs_status cdbs_enclave_create_doc_store(cdbs_store *s, const char *name, size_t nlen,
                                          uint64_t enclave_id, uint64_t *out_store)
{
    cdb_status st;
    uint64_t id = 0;

    if (s == NULL || s->magic != CDBS_STORE_MAGIC_LIVE || name == NULL || out_store == NULL)
        return CDBS_E_INVALID_ARG;
    if (nlen == 0u)
        return CDBS_E_INVALID_ARG;
    if (nlen > CDBS_MAX_COLLECTION_NAME_LEN) /* CWE-190 */
        return CDBS_E_TOO_LARGE;

    cdb_db_lock(&s->db);
    st = cdb_db_create_store_in_enclave(&s->db, name, nlen, CDB_MODEL_DOCUMENT, enclave_id, &id);
    cdb_db_unlock(&s->db);
    if (st != CDB_OK)
        return map_core_status(st);

    *out_store = id;
    return CDBS_OK;
}

/* True if `store` is a known enclave (domain != 0) store. A public store (domain 0)
 * is refused on the enclave path so a confidential body is never written in the
 * clear; an unknown store also reads back domain 0 and is likewise refused. */
static int store_is_enclave(cdbs_store *s, uint64_t store)
{
    return cdb_db_store_domain(&s->db, store) != 0u;
}

cdbs_status cdbs_enclave_doc_put(cdbs_store *s, uint64_t enc_store, const uint8_t *body,
                                 size_t body_len, uint64_t *out_entry)
{
    cdb_status st;
    uint64_t entry = 0;

    if (s == NULL || s->magic != CDBS_STORE_MAGIC_LIVE || body == NULL || out_entry == NULL)
        return CDBS_E_INVALID_ARG;
    if (body_len == 0u)
        return CDBS_E_INVALID_ARG;
    if (body_len > CDBS_MAX_VAL_LEN) /* CWE-190 */
        return CDBS_E_TOO_LARGE;

    cdb_db_lock(&s->db);
    if (!store_is_enclave(s, enc_store)) { /* fail-closed: never plaintext into a public store */
        cdb_db_unlock(&s->db);
        return CDBS_E_INVALID_ARG;
    }
    /* Wrap the opaque body as a canonical document {1: binary(body)} (cdb_doc_insert
     * takes a canonical cdb_value, as the KV path does); cdbs_enclave_doc_get
     * decodes field 1 back to the caller's bytes. */
    {
        cdb_value_writer w;
        size_t enc_len;
        cdb_value_writer_init(&w, s->enc_buf, s->enc_cap, CDB_ORDER_LITTLE, CDB_DECIMAL_COMPACT);
        cdb_value_begin_object(&w);
        cdb_value_field(&w, CDBS_DOC_FIELD_VALUE);
        cdb_value_write_binary(&w, body, body_len);
        cdb_value_end_object(&w);
        enc_len = cdb_value_writer_len(&w);
        if (enc_len == 0u) { /* writer overflow */
            cdb_db_unlock(&s->db);
            return CDBS_E_TOO_LARGE;
        }
        st = cdb_tx_begin(&s->db, CDB_DURABILITY_DEFAULT);
        if (st != CDB_OK) {
            cdb_db_unlock(&s->db);
            return CDBS_E_NOMEM;
        }
        st = cdb_doc_insert(&s->db, enc_store, NULL, 0, s->enc_buf, enc_len, &entry);
    }
    if (st != CDB_OK) {
        (void)cdb_tx_abort(&s->db);
        cdb_db_unlock(&s->db);
        return map_core_status(st); /* CDB_E_SECURITY if the enclave is not open */
    }
    st = cdb_tx_commit(&s->db);
    cdb_db_unlock(&s->db);
    if (st != CDB_OK)
        return CDBS_E_NOMEM;

    *out_entry = entry;
    return CDBS_OK;
}

cdbs_status cdbs_enclave_doc_get(cdbs_store *s, uint64_t enc_store, uint64_t entry, uint8_t *buf,
                                 size_t cap, size_t *out_len)
{
    cdb_status st;
    size_t blen = 0;

    if (s == NULL || s->magic != CDBS_STORE_MAGIC_LIVE || out_len == NULL)
        return CDBS_E_INVALID_ARG;
    if (buf == NULL && cap != 0u)
        return CDBS_E_INVALID_ARG;

    cdb_db_lock(&s->db);
    if (!store_is_enclave(s, enc_store)) {
        cdb_db_unlock(&s->db);
        return CDBS_E_INVALID_ARG;
    }
    /* Read the canonical document into the decode scratch, then return field 1
     * (the opaque body stored by cdbs_enclave_doc_put). */
    st = cdb_doc_get(&s->db, enc_store, entry, 0u, s->dec_buf, s->dec_cap, &blen, NULL, 0, NULL,
                     NULL);
    if (st != CDB_OK) {
        cdb_db_unlock(&s->db);
        return map_core_status(st); /* CDB_E_SECURITY if the enclave is not open */
    }
    {
        cdb_value obj, f;
        int found = 0;
        if (cdb_value_read(s->dec_buf, blen, CDB_ORDER_LITTLE, &obj) != CDB_OK ||
            cdb_value_object_get(&obj, CDB_ORDER_LITTLE, CDBS_DOC_FIELD_VALUE, &f, &found) !=
                CDB_OK ||
            !found || f.type != CDB_TYPE_BINARY) {
            cdb_db_unlock(&s->db);
            return CDBS_E_NOT_FOUND; /* corrupt/foreign body shape */
        }
        if (f.payload_len > cap) {
            *out_len = f.payload_len; /* report needed size; nothing copied */
            cdb_db_unlock(&s->db);
            return CDBS_E_BUFFER_TOO_SMALL;
        }
        if (f.payload_len > 0u)
            memcpy(buf, f.payload, f.payload_len);
        blen = f.payload_len;
    }
    cdb_db_unlock(&s->db);
    *out_len = blen;
    return CDBS_OK;
}
