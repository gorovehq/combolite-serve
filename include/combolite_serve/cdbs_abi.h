/* combolite-serve: the C ABI (port) for KV over core cdb_doc -- slice B0a.
 *
 * ADR-0010 (shape + stability contract) / ADR-0011 (bounded arithmetic + RAII).
 * ADR-0009 split the JEV DataStorePort binding into a stable C ABI (THIS file --
 * the *port*) and a thin Python cffi adapter over it (the *adapter*, slice B0b).
 *
 * THIS IS THE VERSIONED, STABLE PORT SURFACE external consumers bind to.
 * Its contract (do not break without bumping CDBS_ABI_VERSION):
 *   - Opaque handle. cdbs_store is incomplete here: NO core cdb_db / cdb_doc
 *     pointer or internal field ever crosses this boundary. Callers hold only a
 *     cdbs_store *.
 *   - Caller-owned buffers. Every key/value/output buffer is owned and sized by
 *     the caller; the library copies into them and never retains a caller
 *     pointer past the call. cdbs_kv_get reports the needed size via *out_len.
 *   - Typed status. Every call returns a cdbs_status (cdbs_status.h); *out
 *     parameters are meaningful only on CDBS_OK unless documented otherwise
 *     (cdbs_kv_get sets *out_len on CDBS_E_BUFFER_TOO_SMALL too).
 *   - Fail-closed. Any NULL required argument or out-of-contract input returns a
 *     typed error with NO state mutation and NO read/write past any buffer.
 *   - Bounded (CWE-190). klen/vlen/cap are validated against the CDBS_MAX_*
 *     constants up front; no size/index/allocation arithmetic is performed on an
 *     unchecked length. Oversize input is rejected (CDBS_E_TOO_LARGE), nothing
 *     stored.
 *   - extern "C", sync only.
 *
 * SEAM (deferred, do NOT rely on it as a security boundary in B0a): `namespace`
 * is an UNAUTHENTICATED caller label that names the underlying core document
 * pool. Server-side derivation of the namespace from an authenticated principal
 * (and cross-namespace access control / multi-tenant isolation) is slice B3/M4;
 * this port shape is chosen so it does not foreclose that -- the label simply
 * becomes principal-derived there. Treat every key/value length as hostile.
 *
 * Trust boundary: an untrusted caller (ultimately Python, via B0b) -> this ABI.
 * All validation is server-side-of-the-boundary, every call, fail-closed.
 */
#ifndef COMBOLITE_SERVE_CDBS_ABI_H
#define COMBOLITE_SERVE_CDBS_ABI_H

#include <stddef.h>
#include <stdint.h>

#include "combolite_serve/cdbs_status.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Monotonic version of this port surface. Additive changes (new symbols) bump
 * the MINOR; a breaking change to an existing symbol bumps the MAJOR. B0b pins
 * the MAJOR it binds against. */
#define CDBS_ABI_VERSION_MAJOR 0u
#define CDBS_ABI_VERSION_MINOR 11u
#define CDBS_ABI_VERSION ((CDBS_ABI_VERSION_MAJOR << 16) | CDBS_ABI_VERSION_MINOR)

/* Explicit upper bounds on every untrusted length (CWE-190 / ADR-0011). A length
 * strictly greater than its bound is rejected with CDBS_E_TOO_LARGE before any
 * arithmetic, allocation, or memcpy touches it. These are deliberately modest
 * server-side caps, well below the core's own limits; they can be raised in a
 * later slice (additive -- raising a cap never breaks a bound caller).
 *   - key:   up to 512 bytes.
 *   - value: up to 64 KiB.
 *   - namespace label: up to 128 bytes (names the core document pool). */
#define CDBS_MAX_KEY_LEN ((size_t)512u)
#define CDBS_MAX_VAL_LEN ((size_t)(64u * 1024u))
#define CDBS_MAX_NAMESPACE_LEN ((size_t)128u)
/* A scanned row's raw cdb_value bytes fit within this bound; a larger row is
 * reported as CDBS_E_BUFFER_TOO_SMALL with the needed size (ABI 0.5, issue #19). */
#define CDBS_MAX_ROW_LEN ((size_t)(64u * 1024u))
/* Longest store (collection) name the catalog holds, in bytes of UTF-8. */
#define CDBS_MAX_COLLECTION_NAME_LEN ((size_t)64u)

/* The data model of a store, as the read-only catalog surface reports it (ABI
 * 0.5, issue #19). The numeric values mirror the core `CDB_MODEL_*` constants and
 * are a stable part of the ABI. A value outside this set is possible if a future
 * core adds a model; a consumer treats an unknown value as "other". */
typedef enum cdbs_model {
    CDBS_MODEL_RELATIONAL = 1,
    CDBS_MODEL_DOCUMENT = 2,
    CDBS_MODEL_VECTOR = 3,
    CDBS_MODEL_TIME_SERIES = 4,
    CDBS_MODEL_GRAPH = 5
} cdbs_model;

/* One enumerable store, as reported by cdbs_catalog_next (ABI 0.5, issue #19).
 * Caller-owned (stack) output; the name is a NUL-terminated copy. `full_text` is
 * 1 when the store carries full-text settings (a searchable document store).
 * Enclave (domain != 0) and dropped stores are never reported, so every row here
 * names a public, live store. */
typedef struct cdbs_collection {
    char name[CDBS_MAX_COLLECTION_NAME_LEN + 1]; /* NUL-terminated store name */
    size_t name_len;                             /* bytes in `name`, excluding the NUL */
    uint32_t model;                              /* a cdbs_model value */
    uint64_t store_id;                           /* core object id; stable, never reused */
    int full_text;                               /* 1 if the store has full-text settings */
} cdbs_collection;

/* ---- graph / link model (ABI 0.6, issue #38) --------------------------------
 * The graph lane: a typed, directed, weighted edge between two entries. Read AND
 * write (the first writable non-document model over the port). A link type is a
 * catalog object (define once, immediate commit); a link is a tombstone-aware
 * edge committed inside a transaction. Enclave ends are refused on a
 * confidentiality boundary (CDBS_E_SECURITY), mirroring the 0.5 read surface. */

/* Link direction for a per-entry traversal; mirrors the core CDB_LINK_* values
 * and is a stable part of the ABI. */
#define CDBS_LINK_OUT 0 /* edges where the entry is the source */
#define CDBS_LINK_IN 1  /* edges where the entry is the target */

/* Link-type cardinality; mirrors the core CDB_CARD_* values and is a stable part
 * of the ABI. One of these must be passed to cdbs_link_define_type (there is no
 * "unbounded" zero -- N_M is the many-to-many / general-graph choice). */
#define CDBS_LINK_CARD_1_1 1u /* at most one target per source and vice versa */
#define CDBS_LINK_CARD_1_N 2u /* one source, many targets */
#define CDBS_LINK_CARD_N_M 3u /* many-to-many (general graph) */

/* What happens to a link when an endpoint entry is deleted; mirrors the core
 * CDB_LINK_ON_DELETE_* values. */
#define CDBS_LINK_ON_DELETE_TOMBSTONE 0u /* the link is tombstoned, kept dead */
#define CDBS_LINK_ON_DELETE_CASCADE 1u   /* deleting the entry removes the link */
#define CDBS_LINK_ON_DELETE_REFUSE 2u    /* a live link refuses the entry's delete */

/* Longest link-type name the catalog holds, in bytes of UTF-8 (shares the
 * collection-name bound). */
#define CDBS_MAX_LINK_TYPE_NAME_LEN CDBS_MAX_COLLECTION_NAME_LEN

/* One directed edge, as read back by cdbs_link_list_next / cdbs_link_scan_next
 * and as the paging cursor (`after`) for both. Caller-owned (stack) output; the
 * endpoints are (store, entry) references into core objects. `weight` and `flags`
 * are not part of the enumeration key, so an `after` cursor needs only the type
 * and the two endpoints set. `flags` carries the core CDB_LINK_* state bits
 * (0 for a plain live edge); reads enumerate LIVE links only, so a returned row
 * is live. */
typedef struct cdbs_link {
    uint64_t type;      /* link-type id (from cdbs_link_define_type / _find_type) */
    uint64_t src_store; /* source endpoint: core store id */
    uint64_t src_entry; /* source endpoint: entry id */
    uint64_t tgt_store; /* target endpoint: core store id */
    uint64_t tgt_entry; /* target endpoint: entry id */
    float weight;       /* edge weight (reinforcement/traversal cost) */
    uint8_t flags;      /* core CDB_LINK_* state bits; 0 for a plain live edge */
} cdbs_link;

/* ---- vector model (ABI 0.7, issue #40) --------------------------------------
 * The vector lane: create a collection, insert/delete f32 vectors, and read by
 * k-nearest-neighbour search or a full live scan. Read AND write. Vectors cross
 * the ABI as plain host-order float arrays; the wrapper encodes them to the core
 * canonical vector value. Element type is fixed to f32 here (the common case);
 * f16/bf16/i8/binary are a later slice. Enclave collections are refused on a
 * confidentiality boundary (CDBS_E_SECURITY), as elsewhere. */

/* Vector element type; mirrors the core cdb_vector_elem values. f32 is the default
 * (cdbs_vec_create); f16/bf16 (uint16 bit patterns) and i8 use cdbs_vec_create_typed
 * and the raw insert/search (binary/bit-packed vectors are a later slice). */
#define CDBS_VEC_ELEM_F32 0u
#define CDBS_VEC_ELEM_F16 1u
#define CDBS_VEC_ELEM_BF16 2u
#define CDBS_VEC_ELEM_I8 3u

/* Base distance measure for a collection; mirrors the core CDB_VEC_* values.
 * One of these must be passed to cdbs_vec_create (there is no query-only BASE
 * here -- a collection needs a concrete measure). */
#define CDBS_VEC_MEASURE_COSINE 1u /* 1 - cosine similarity */
#define CDBS_VEC_MEASURE_DOT 2u    /* -dot product */

/* Bounds on the untrusted shape parameters (CWE-190): a value strictly greater
 * is rejected with CDBS_E_TOO_LARGE / CDBS_E_INVALID_ARG before any work. */
#define CDBS_MAX_VEC_DIMS ((uint32_t)4096u)
#define CDBS_MAX_VEC_K ((uint32_t)256u)
/* Embedding-model name + version are REQUIRED on a collection (spec 7.3, core
 * CDB_VEC_MODEL_MAX): a vector is only meaningful paired with the model that made
 * it. Each is 1..CDBS_MAX_VEC_MODEL_LEN bytes. */
#define CDBS_MAX_VEC_MODEL_LEN ((size_t)64u)

/* The source state of a search hit; mirrors the core CDB_VEC_SOURCE_* values. */
#define CDBS_VEC_SOURCE_NONE 0u
#define CDBS_VEC_SOURCE_CURRENT 1u
#define CDBS_VEC_SOURCE_OUTDATED 2u
#define CDBS_VEC_SOURCE_DELETED 3u
#define CDBS_VEC_SOURCE_UNCHECKED 4u

/* One k-NN search result. Caller-owned (stack/array) output. `distance` is under
 * the collection's base measure, smaller = closer. The source fields describe the
 * document a vector was embedded from (all 0 / NONE when the vector has none). */
typedef struct cdbs_vec_hit {
    uint64_t entry;        /* the vector's entry id */
    double distance;       /* distance under the base measure; smaller is closer */
    uint64_t source_store; /* embedded-from store id (0 if none) */
    uint64_t source_entry; /* embedded-from entry id (0 if none) */
    uint32_t source_state; /* a CDBS_VEC_SOURCE_* value */
} cdbs_vec_hit;

/* ---- time-series model (ABI 0.8, issue #44) ---------------------------------
 * The metric lane: a time-series store holds series; each series here carries one
 * f64 field (the common "metric" case). Write = create store, create/find a series,
 * append (timestamp, value) points. Read = range over a time window. Points cross
 * the ABI as parallel int64 timestamp + double value arrays; the wrapper encodes
 * each to the core canonical point object {field 1: f64} and decodes it back. Multi-
 * field series, tags, and series enumeration are a later slice. Enclave stores are
 * refused on the confidentiality boundary (CDBS_E_SECURITY). */

/* Timestamp precision of a series; mirrors the core cdb_ts_precision. A series'
 * timestamps are integer ticks of this unit. */
#define CDBS_TS_SECONDS 0u
#define CDBS_TS_MILLIS 1u
#define CDBS_TS_MICROS 2u
#define CDBS_TS_NANOS 3u

/* Max points per append / range batch (CWE-190 bound; a larger count is rejected
 * with CDBS_E_TOO_LARGE before any work). */
#define CDBS_MAX_TS_BATCH ((uint32_t)1024u)

/* ---- relational model (ABI 0.9, issue #46) ----------------------------------
 * The table lane: create a typed table and insert typed rows (write). Rows are
 * read back through the 0.5 inspection surface (cdbs_row_scan_next). A column has a
 * name + a value type; a row is a set of (column field id, typed value) pairs the
 * wrapper encodes to the core canonical row object. Field ids are catalog-assigned,
 * so cdbs_table_create returns them. Enclave tables are refused (CDBS_E_SECURITY).
 * Schema evolution, indexes, replace/update/delete are a later slice. */

/* Value/column scalar types crossing the ABI; a subset of the core cdb_value_type.
 * CDBS_VAL_NULL is only a row value (an absent/null column), never a column type. */
#define CDBS_VAL_NULL 0u
#define CDBS_VAL_INT 1u    /* int64 */
#define CDBS_VAL_F64 2u    /* double */
#define CDBS_VAL_BOOL 3u   /* int (0/1) */
#define CDBS_VAL_STRING 4u /* UTF-8 bytes */
#define CDBS_VAL_BINARY 5u /* opaque bytes */

#define CDBS_MAX_TABLE_COLUMNS ((uint32_t)64u) /* mirrors CDB_TABLE_MAX_COLUMNS */

/* Largest key-reference string for the master key and an enclave key (ABI 0.11);
 * mirrors CDB_ENCLAVE_KEYREF_MAX. A key reference is a URI like "env://VAR", never
 * an inlined key (SECURITY: keep real keys out of argv/env dumps/logs). */
#define CDBS_MAX_KEYREF_LEN ((size_t)256u)

/* A column in a CREATE: name + value type (CDBS_VAL_* except NULL) + not-null flag. */
typedef struct cdbs_column {
    const char *name;
    size_t name_len;
    uint32_t type; /* a CDBS_VAL_* value, not CDBS_VAL_NULL */
    int not_null;
} cdbs_column;

/* One typed value in a row. For STRING/BINARY, ptr+len hold the bytes (not owned;
 * copied during encode). i64/f64/boolean are used per `type`; CDBS_VAL_NULL sets
 * the column null. */
typedef struct cdbs_value {
    uint32_t type; /* a CDBS_VAL_* value */
    int64_t i64;
    double f64;
    int boolean;
    const void *ptr;
    size_t len;
} cdbs_value;

/* One (column, value) pair in a row insert, by the column's field id (as returned
 * from cdbs_table_create). */
typedef struct cdbs_field_value {
    uint64_t field_id;
    cdbs_value value;
} cdbs_field_value;

/* The opaque store handle. Wraps a core cdb_db + a namespace label + an
 * in-handle key->entry index; its layout is PRIVATE to cdbs_abi.c. */
typedef struct cdbs_store cdbs_store;

/* Opens (creating if absent) a KV store at `path` under the caller label
 * `namespace`, yielding an opaque handle via *out.
 *
 * `path` is a filesystem base path owned by the core host environment; its
 * parent directory must exist. `namespace` names the underlying core document
 * pool (1..CDBS_MAX_NAMESPACE_LEN bytes; see the SEAM note above).
 *
 * Returns CDBS_OK and sets *out to a non-NULL handle on success. On ANY error
 * *out is set to NULL and nothing is leaked (owner-bound RAII, ADR-0011):
 *   CDBS_E_INVALID_ARG   out / path / namespace NULL, or namespace empty.
 *   CDBS_E_TOO_LARGE     strlen(namespace) > CDBS_MAX_NAMESPACE_LEN.
 *   CDBS_E_NOMEM         an allocation or the core open failed (partial-open
 *                        acquisitions are released before returning). */
cdbs_status cdbs_store_open(cdbs_store **out, const char *path, const char *namespace);

/* As cdbs_store_open, but provisions the database master key from `master_key_uri`
 * (ABI 0.11, issue #50), enabling the enclave lane below. The URI is a key
 * reference resolved at open -- the built-in provider is "env://VAR" (VAR holds a
 * 64-hex-char / 32-byte key); AES-256-GCM is selected at rest. The string is
 * copied (the caller need not keep it). cdbs_store_open is the no-master-key form;
 * without a master key every enclave call fails CDBS_E_SECURITY. Same errors as
 * cdbs_store_open, plus CDBS_E_TOO_LARGE if the URI exceeds CDBS_MAX_KEYREF_LEN and
 * CDBS_E_NOMEM / CDBS_E_SECURITY if the key cannot be resolved/authenticated.
 * SECURITY: pass a URI that references a secret, never an inlined key. */
cdbs_status cdbs_store_open_keyed(cdbs_store **out, const char *path, const char *namespace,
                                  const char *master_key_uri);

/* ---- enclave lane: confidential document stores (ABI 0.11, issue #50) --------
 *
 * An enclave is an encryption domain with its own key; a document store created
 * inside it is encrypted at rest under that key. The handle must have been opened
 * with cdbs_store_open_keyed (a master key), or every call here fails closed
 * (CDBS_E_SECURITY). Enclave stores are NOT reachable through the public read/
 * write surface (cdbs_row_scan_next, cdbs_kv_*, the per-model lanes all refuse a
 * domain != 0 store with CDBS_E_SECURITY) -- only through these calls, and a
 * store's rows decrypt only while its enclave is open in the session. */

/* Creates an enclave (and opens it in this session), returning its id via
 * *out_enclave. `key_ref` is a key reference (e.g. "env://VAR", <= CDBS_MAX_KEYREF_LEN
 * bytes) recorded so the enclave reopens later via cdbs_enclave_open. Self-committing
 * (a catalog change). Returns CDBS_OK; CDBS_E_INVALID_ARG (NULL/zero/over-long
 * key_ref, NULL out), CDBS_E_SECURITY (no master key provisioned), CDBS_E_NOMEM. */
cdbs_status cdbs_enclave_create(cdbs_store *s, const char *key_ref, size_t key_ref_len,
                                uint64_t *out_enclave);

/* Opens an existing enclave (by id) in this session so its stores decrypt. The
 * recorded key reference is resolved and authenticated. Returns CDBS_OK;
 * CDBS_E_INVALID_ARG (NULL s), CDBS_E_SECURITY (no master key, or the key does not
 * authenticate), CDBS_E_NOT_FOUND (not an enclave, or a dropped one). */
cdbs_status cdbs_enclave_open(cdbs_store *s, uint64_t enclave_id);

/* Creates a DOCUMENT store inside the open enclave `enclave_id`, returning its id
 * via *out_store. The enclave must be open (its key encrypts the store's pages).
 * Returns CDBS_OK; CDBS_E_INVALID_ARG (NULL/empty/over-long name, NULL out),
 * CDBS_E_TOO_LARGE (name over CDBS_MAX_COLLECTION_NAME_LEN), CDBS_E_SECURITY (the
 * enclave is not open), CDBS_E_NOMEM. */
cdbs_status cdbs_enclave_create_doc_store(cdbs_store *s, const char *name, size_t nlen,
                                          uint64_t enclave_id, uint64_t *out_store);

/* Inserts a document `body` (body_len opaque bytes) into the enclave document store
 * `enc_store`, returning its entry id via *out_entry. The store must belong to an
 * enclave that is open; the bytes are encrypted at rest. Returns CDBS_OK;
 * CDBS_E_INVALID_ARG (NULL/zero body, NULL out, or `enc_store` is a public store --
 * use cdbs_kv_put), CDBS_E_TOO_LARGE (body over the document bound),
 * CDBS_E_NOT_FOUND (no such store), CDBS_E_SECURITY (enclave not open), CDBS_E_NOMEM. */
cdbs_status cdbs_enclave_doc_put(cdbs_store *s, uint64_t enc_store, const uint8_t *body,
                                 size_t body_len, uint64_t *out_entry);

/* Copies the document `entry` of the enclave store `enc_store` into `buf` (cap
 * bytes), its length via *out_len. The enclave must be open (else CDBS_E_SECURITY).
 * Returns CDBS_OK; CDBS_E_INVALID_ARG (NULL s/out_len, or a public store),
 * CDBS_E_BUFFER_TOO_SMALL (*out_len = needed, nothing copied; buf may be NULL when
 * cap == 0 as a size probe), CDBS_E_NOT_FOUND (no such store/entry),
 * CDBS_E_SECURITY (enclave not open). */
cdbs_status cdbs_enclave_doc_get(cdbs_store *s, uint64_t enc_store, uint64_t entry, uint8_t *buf,
                                 size_t cap, size_t *out_len);

/* Stores `val` (vlen bytes) under `key` (klen bytes); a second put on the same
 * key replaces the prior value (upsert). key/val are copied; neither pointer is
 * retained. A key may hold any bytes, including NUL and non-UTF-8 sequences
 * (issue #24). Returns:
 *   CDBS_OK              stored.
 *   CDBS_E_INVALID_ARG   s / key / val NULL, or klen == 0.
 *   CDBS_E_TOO_LARGE     klen > CDBS_MAX_KEY_LEN or vlen > CDBS_MAX_VAL_LEN
 *                        (nothing stored).
 *   CDBS_E_NOMEM         a key-index slot / allocation / core write failed
 *                        (nothing committed).
 * A zero-length value (vlen == 0, val non-NULL) is permitted and round-trips as
 * an empty value. */
cdbs_status cdbs_kv_put(cdbs_store *s, const uint8_t *key, size_t klen, const uint8_t *val,
                        size_t vlen);

/* Copies the value stored under `key` into the caller-owned buffer `buf` (cap
 * bytes) and reports its length via *out_len. Returns:
 *   CDBS_OK                 copied vlen bytes; *out_len == vlen.
 *   CDBS_E_INVALID_ARG      s / key / buf / out_len NULL, or klen == 0. (buf may
 *                           be NULL only if cap == 0, used as a size probe;
 *                           then a found key returns CDBS_E_BUFFER_TOO_SMALL
 *                           with *out_len = needed and nothing written.)
 *   CDBS_E_TOO_LARGE        klen > CDBS_MAX_KEY_LEN or cap > CDBS_MAX_VAL_LEN.
 *   CDBS_E_NOT_FOUND        no value is stored under key; *out_len = 0.
 *   CDBS_E_BUFFER_TOO_SMALL cap < stored length; *out_len = needed length,
 *                           NO byte written to buf.
 * out_len is set on CDBS_OK, CDBS_E_NOT_FOUND, and CDBS_E_BUFFER_TOO_SMALL. */
cdbs_status cdbs_kv_get(cdbs_store *s, const uint8_t *key, size_t klen, uint8_t *buf, size_t cap,
                        size_t *out_len);

/* Reports via *out_count how many keys the store currently holds (the enumerable
 * count for cdbs_kv_key_at). Returns:
 *   CDBS_OK              *out_count set.
 *   CDBS_E_INVALID_ARG   s / out_count NULL (or a dead handle).
 * The count is a snapshot: a concurrent put/delete changes it, so an enumeration
 * (count + key_at) is consistent only under external serialization of the
 * handle. Added in ABI 0.2 (scan support; gorovehq/combolite-serve#10). */
cdbs_status cdbs_kv_count(const cdbs_store *s, size_t *out_count);

/* Copies the key at enumeration index `i` (0 <= i < count) into `buf` (cap
 * bytes) and reports its length via *out_klen -- the enumeration primitive the
 * DocStorePort query path needs (there is no byte-ordering guarantee across
 * keys; callers filter/sort). Mirrors cdbs_kv_get's buffer protocol. Returns:
 *   CDBS_OK                 copied *out_klen bytes.
 *   CDBS_E_INVALID_ARG      s / out_klen NULL, or buf NULL with cap != 0 (a
 *                           0-cap size probe is allowed).
 *   CDBS_E_NOT_FOUND        i >= count; *out_klen = 0.
 *   CDBS_E_BUFFER_TOO_SMALL cap < the key length; *out_klen = needed, nothing
 *                           written.
 * *out_klen is set on CDBS_OK, CDBS_E_NOT_FOUND, and CDBS_E_BUFFER_TOO_SMALL.
 * Enumeration order is the store's internal order and is only a stable snapshot
 * under external serialization (as for cdbs_kv_count). Added in ABI 0.2
 * (gorovehq/combolite-serve#10). */
cdbs_status cdbs_kv_key_at(const cdbs_store *s, size_t i, uint8_t *buf, size_t cap,
                           size_t *out_klen);

/* Deletes the value stored under `key` -- the DocStorePort delete primitive. The
 * core delete + commit happen first; only on success is the in-handle key index
 * updated (fail-closed: a core/commit failure leaves the key enumerable and
 * readable). Returns:
 *   CDBS_OK              deleted; the key no longer enumerates or gets.
 *   CDBS_E_INVALID_ARG   s / key NULL, or klen == 0 (or a dead handle).
 *   CDBS_E_TOO_LARGE     klen > CDBS_MAX_KEY_LEN (nothing deleted).
 *   CDBS_E_NOT_FOUND     no value is stored under key (nothing deleted).
 *   CDBS_E_NOMEM         a core transaction/commit failed (nothing committed).
 * NOT_FOUND is reported faithfully at the ABI; a caller wanting an idempotent
 * delete treats NOT_FOUND as "already absent" (the Python Store.delete does).
 * Added in ABI 0.3 (gorovehq/combolite-serve#10). */
cdbs_status cdbs_kv_del(cdbs_store *s, const uint8_t *key, size_t klen);

/* Atomic compare-and-swap -- the no-lost-update primitive. Replaces the value
 * stored under `key` with `new_val` (nlen bytes) ONLY if the current value equals
 * `expected` (elen bytes) byte-for-byte; the read-compare-replace is one
 * transaction, so two writers cannot clobber each other, in this process or
 * another. Returns:
 *   CDBS_OK              current == expected; replaced with new_val.
 *   CDBS_E_INVALID_ARG   s / key / expected / new_val NULL, or klen == 0.
 *   CDBS_E_TOO_LARGE     klen > CDBS_MAX_KEY_LEN, or elen/nlen > CDBS_MAX_VAL_LEN.
 *   CDBS_E_NOT_FOUND     no value is stored under key (nothing swapped).
 *   CDBS_E_AGAIN         current != expected, or another writer holds or just
 *                        changed the entry -- the caller lost the race; it
 *                        should re-read and retry (nothing swapped).
 *   CDBS_E_NOMEM         a core read/encode/commit failed (nothing committed).
 * A zero-length expected (elen == 0, non-NULL) matches a stored empty value.
 * Added in ABI 0.4 (gorovehq/combolite-serve#10). */
cdbs_status cdbs_kv_cas(cdbs_store *s, const uint8_t *key, size_t klen, const uint8_t *expected,
                        size_t elen, const uint8_t *new_val, size_t nlen);

/* Closes `s`, releasing every owned resource exactly once. Returns CDBS_OK on a
 * live handle. CDBS_E_INVALID_ARG on NULL (the guarded misuse path): after a
 * successful close the handle is invalid and the caller MUST NOT reuse it --
 * null the pointer, as with free(). */
cdbs_status cdbs_store_close(cdbs_store *s);

/* Number of store handles whose single backing arena is currently live (opened,
 * not yet closed). Each cdbs_store_open adds one, each cdbs_store_close removes
 * one; it is 0 when every handle has been closed. A leak guard for tests and
 * diagnostics -- ASan+LeakSanitizer remains the authoritative leak gate. The
 * counter is atomic (safe to read from any thread). */
size_t cdbs_debug_live_stores(void);

/* ------------------------------------------------- read-only inspection (0.5)
 * A bounded, read-only view of the store's native models for a consumer that
 * explores an existing database (issue #19). Neither call writes, opens a
 * transaction, or mutates the in-handle KV index; both take the database lock for
 * a consistent snapshot. Enclave (domain != 0) stores are never exposed.
 *
 * Store names and row bytes are returned byte-exact and UNTRUSTED: the store
 * never mutates them, so a consumer that DISPLAYS them must sanitize dangerous
 * Unicode on its own (bidi overrides, zero-width/invisible chars, homoglyphs --
 * "Trojan Source"). See gorovehq/combolite-core#187 for the layered policy
 * (identifier validation at the write boundary + sanitize-on-display here). */

/* Enumerates the database's stores (collections) in ascending store-id order.
 * Pass `after_store_id` = 0 to start; on each call *out is filled with the next
 * public, live store whose id is greater than `after_store_id`, and *done is 0;
 * when none remains *done is 1 and *out is untouched. Iterate by passing the
 * returned out->store_id as the next `after_store_id`. Enclave and dropped stores
 * are skipped. The set is small; a consumer that wants another order sorts the
 * materialized list itself. Returns:
 *   CDBS_OK              *done / *out set as above.
 *   CDBS_E_INVALID_ARG   s / out / done NULL, or s not a live handle. */
cdbs_status cdbs_catalog_next(cdbs_store *s, uint64_t after_store_id, cdbs_collection *out,
                              int *done);

/* Reads the next live row of store `store_id` after entry `after_entry`, as the
 * row's raw canonical cdb_value bytes copied into `buf` (cap bytes). Pass
 * `after_entry` = 0 to start; *entry_id receives the row's entry id (pass it as
 * the next `after_entry`), *len its byte length, and *done is 1 when no more rows
 * remain (then *entry_id / buf are untouched). Document stores and row-layout
 * relational stores only. Returns:
 *   CDBS_OK                 a row was read; *entry_id / *len set, *done 0.
 *   CDBS_OK (*done=1)       no row after `after_entry`.
 *   CDBS_E_INVALID_ARG      s / entry_id / len / done NULL, s not live, or
 *                           (buf NULL with cap != 0).
 *   CDBS_E_NOT_FOUND        store_id is not a live store.
 *   CDBS_E_TOO_LARGE        cap > CDBS_MAX_ROW_LEN.
 *   CDBS_E_BUFFER_TOO_SMALL the row needs more than cap bytes; *len = the need.
 *   CDBS_E_SECURITY         store_id names an enclave store (not exposed).
 *   CDBS_E_UNSUPPORTED      the store's model has no row shape here (a columnar
 *                           table, or a vector / time-series / graph store). */
cdbs_status cdbs_row_scan_next(cdbs_store *s, uint64_t store_id, uint64_t after_entry,
                               uint64_t *entry_id, uint8_t *buf, size_t cap, size_t *len, int *done);

/* ---- graph / link write + read (ABI 0.6, issue #38) ------------------------ */

/* Defines a link type (creating the link store the first time); commits
 * immediately, so NOT inside a transaction. `name` is 1..CDBS_MAX_LINK_TYPE_NAME_LEN
 * bytes. `cardinality` is a CDBS_LINK_CARD_* value (N_M for a general graph).
 * `enforced`
 * non-zero rejects an add that would break cardinality. `on_delete` is a
 * CDBS_LINK_ON_DELETE_* value. The assigned type id is returned via *out_type;
 * re-defining an existing name returns its id (idempotent). Returns:
 *   CDBS_OK              defined (or already defined); *out_type set.
 *   CDBS_E_INVALID_ARG   s / name / out_type NULL, name empty, or s not live.
 *   CDBS_E_TOO_LARGE     name longer than CDBS_MAX_LINK_TYPE_NAME_LEN.
 *   CDBS_E_SECURITY      refused on a confidentiality boundary.
 *   CDBS_E_NOMEM         the core define/commit failed. */
cdbs_status cdbs_link_define_type(cdbs_store *s, const char *name, size_t nlen, uint32_t cardinality,
                                  int enforced, uint32_t on_delete, uint64_t *out_type);

/* Looks up a link type by name without defining it, so a later connection can
 * recover the type id for reads/writes. *found is 0 when no such type exists
 * (then *out_type is untouched), 1 with *out_type set otherwise. Returns
 * CDBS_E_INVALID_ARG on NULL/empty/not-live, CDBS_E_TOO_LARGE on an over-long
 * name, else CDBS_OK (including the not-found case). */
cdbs_status cdbs_link_find_type(cdbs_store *s, const char *name, size_t nlen, uint64_t *out_type,
                                int *found);

/* Adds a directed, weighted edge of `type` from (src_store, src_entry) to
 * (tgt_store, tgt_entry), inside a transaction (atomic: a failure commits
 * nothing). Returns:
 *   CDBS_OK              the edge was added (or a removed edge revived).
 *   CDBS_E_INVALID_ARG   s NULL or not live.
 *   CDBS_E_NOT_FOUND     an endpoint entry or the type does not exist.
 *   CDBS_E_EXISTS        the pair is already linked live under this type.
 *   CDBS_E_SECURITY      an endpoint is on a confidentiality boundary.
 *   CDBS_E_NOMEM         the core add/commit failed (nothing committed). */
cdbs_status cdbs_link_add(cdbs_store *s, uint64_t type, uint64_t src_store, uint64_t src_entry,
                          uint64_t tgt_store, uint64_t tgt_entry, float weight);

/* Removes (tombstones) the live edge of `type` between the two endpoints, inside
 * a transaction. Returns CDBS_OK on removal, CDBS_E_NOT_FOUND if no live such
 * edge exists, CDBS_E_INVALID_ARG on NULL/not-live, CDBS_E_SECURITY on a
 * confidentiality boundary, CDBS_E_NOMEM on a core failure (nothing committed). */
cdbs_status cdbs_link_remove(cdbs_store *s, uint64_t type, uint64_t src_store, uint64_t src_entry,
                             uint64_t tgt_store, uint64_t tgt_entry);

/* Reads the next LIVE edge of (entry_store, entry_id) in `direction`
 * (CDBS_LINK_OUT / _IN), of one `type` (0 = any type), after the `after` cursor
 * (NULL to start; otherwise pass the previously returned *out). *out receives the
 * edge and *done is 1 when none remain (then *out is untouched). A tombstoned or
 * dead-end edge is skipped. Returns:
 *   CDBS_OK                 an edge was read (*done 0), or none remain (*done 1).
 *   CDBS_E_INVALID_ARG      s / out / done NULL, s not live, or bad direction.
 *   CDBS_E_SECURITY         entry_store is a confidentiality boundary.
 *   CDBS_E_NOMEM            the core read failed. */
cdbs_status cdbs_link_list_next(cdbs_store *s, uint64_t entry_store, uint64_t entry_id,
                                int direction, uint64_t type, const cdbs_link *after,
                                cdbs_link *out, int *done);

/* Reads the next LIVE edge in the whole link store, in forward-index key order,
 * after the `after` cursor (NULL to start; otherwise the previously returned
 * *out). *out receives the edge and *done is 1 when none remain. The full-store
 * graph scan (no per-entry direction). Returns CDBS_OK (with *done),
 * CDBS_E_INVALID_ARG on NULL/not-live, or CDBS_E_NOMEM on a core failure. */
cdbs_status cdbs_link_scan_next(cdbs_store *s, const cdbs_link *after, cdbs_link *out, int *done);

/* ---- vector write + read (ABI 0.7, issue #40) ------------------------------ */

/* Creates an f32 vector collection named `name` (1..CDBS_MAX_COLLECTION_NAME_LEN
 * bytes) with `dims` dimensions (1..CDBS_MAX_VEC_DIMS) and base `measure`
 * (CDBS_VEC_MEASURE_*). The embedding `model` name and `model_version` are REQUIRED
 * (spec 7.3): a vector is only meaningful paired with the model that produced it;
 * each is 1..CDBS_MAX_VEC_MODEL_LEN bytes. Commits immediately (not inside a
 * transaction). The new collection's store id is returned via *out_store (pass it
 * to insert/search/scan). Returns CDBS_OK; CDBS_E_INVALID_ARG (NULL/empty/not-live/
 * bad measure/zero dims/NULL/empty model or version), CDBS_E_TOO_LARGE (name, dims,
 * model or version over bound), CDBS_E_EXISTS (name taken), or CDBS_E_NOMEM. */
cdbs_status cdbs_vec_create(cdbs_store *s, const char *name, size_t nlen, uint32_t dims,
                            uint32_t measure, const char *model, size_t model_len,
                            const char *model_version, size_t model_version_len,
                            uint64_t *out_store);

/* Inserts the `dims`-dimensional f32 `vec` into collection `vec_store` (inside a
 * transaction; atomic). The new entry id is returned via *out_entry. The vector
 * is encoded to the core canonical form; `dims` must match the collection. Returns
 * CDBS_OK; CDBS_E_INVALID_ARG (NULL/not-live/zero dims/shape mismatch),
 * CDBS_E_TOO_LARGE (dims over bound), CDBS_E_NOT_FOUND (no such collection),
 * CDBS_E_SECURITY (enclave collection), or CDBS_E_NOMEM. */
cdbs_status cdbs_vec_insert(cdbs_store *s, uint64_t vec_store, const float *vec, uint32_t dims,
                            uint64_t *out_entry);

/* Deletes vector `entry` from `vec_store` (inside a transaction). Returns CDBS_OK,
 * CDBS_E_NOT_FOUND (not a live entry), CDBS_E_INVALID_ARG (NULL/not-live),
 * CDBS_E_SECURITY (enclave), or CDBS_E_NOMEM. */
cdbs_status cdbs_vec_delete(cdbs_store *s, uint64_t vec_store, uint64_t entry);

/* The `k` nearest committed vectors to `query` (`dims` f32, matching the
 * collection) in `vec_store`, under the collection's base measure, nearest first.
 * Writes up to k hits into the caller's `hits` array and the count into *n. k is
 * 1..CDBS_MAX_VEC_K. Returns CDBS_OK; CDBS_E_INVALID_ARG (NULL/not-live/zero
 * dims/zero k), CDBS_E_TOO_LARGE (dims or k over bound), CDBS_E_NOT_FOUND (no such
 * collection), CDBS_E_SECURITY (enclave), or CDBS_E_NOMEM. */
cdbs_status cdbs_vec_search(cdbs_store *s, uint64_t vec_store, const float *query, uint32_t dims,
                            uint32_t k, cdbs_vec_hit *hits, uint32_t *n);

/* Reads the next live vector entry id of `vec_store` after `after` (0 to start),
 * ascending. *out_entry receives the id, *done is 1 when none remain (then
 * *out_entry is untouched). The entry's vector value is read by similarity via
 * cdbs_vec_search (a by-id vector read is a later slice). Returns CDBS_OK (with
 * *done), CDBS_E_INVALID_ARG (NULL/not-live), CDBS_E_NOT_FOUND (no such
 * collection), CDBS_E_SECURITY (enclave), or CDBS_E_NOMEM. */
cdbs_status cdbs_vec_scan_next(cdbs_store *s, uint64_t vec_store, uint64_t after,
                               uint64_t *out_entry, int *done);

/* ---- vector element types beyond f32 (ABI 0.10, issue #48) ------------------ */

/* As cdbs_vec_create, but with an explicit element type `elem` (CDBS_VEC_ELEM_*).
 * cdbs_vec_create is the f32 convenience form of this. Same arguments/errors as
 * cdbs_vec_create otherwise; CDBS_E_INVALID_ARG for an unknown elem. */
cdbs_status cdbs_vec_create_typed(cdbs_store *s, const char *name, size_t nlen, uint32_t dims,
                                  uint32_t elem, uint32_t measure, const char *model,
                                  size_t model_len, const char *model_version,
                                  size_t model_version_len, uint64_t *out_store);

/* Inserts a vector given as `dims` host-order elements of the collection's element
 * type (`elems`): float for f32, uint16 bit patterns for f16/bf16, int8 for i8. The
 * element type is read from the collection; `dims` must match. For an f32 collection
 * this is equivalent to cdbs_vec_insert. Returns CDBS_OK; CDBS_E_INVALID_ARG
 * (NULL/not-live/zero dims/shape or type mismatch), CDBS_E_TOO_LARGE (dims over
 * bound), CDBS_E_NOT_FOUND (no such collection), CDBS_E_SECURITY (enclave), CDBS_E_NOMEM. */
cdbs_status cdbs_vec_insert_raw(cdbs_store *s, uint64_t vec_store, const void *elems, uint32_t dims,
                                uint64_t *out_entry);

/* k-NN search with a query given as `dims` host-order elements of the collection's
 * element type (as cdbs_vec_insert_raw). For an f32 collection this is equivalent to
 * cdbs_vec_search. Same results/errors as cdbs_vec_search. */
cdbs_status cdbs_vec_search_raw(cdbs_store *s, uint64_t vec_store, const void *query, uint32_t dims,
                                uint32_t k, cdbs_vec_hit *hits, uint32_t *n);

/* ---- time-series write + read (ABI 0.8, issue #44) ------------------------- */

/* Creates a time-series store named `name` (1..CDBS_MAX_COLLECTION_NAME_LEN bytes).
 * Late points are accepted (CDB_TS_LATE_ACCEPT). Commits immediately (not in a
 * transaction). The store id is returned via *out_store. Returns CDBS_OK;
 * CDBS_E_INVALID_ARG (NULL/empty/not-live), CDBS_E_TOO_LARGE (name over bound),
 * CDBS_E_EXISTS (name taken), or CDBS_E_NOMEM. */
cdbs_status cdbs_ts_create(cdbs_store *s, const char *name, size_t nlen, uint64_t *out_store);

/* Resolves the series named `name` (1..CDBS_MAX_COLLECTION_NAME_LEN bytes) in
 * `ts_store`, with no tags and a single f64 field (id 1) at timestamp `precision`
 * (CDBS_TS_*). If `create` is non-zero, creates it when missing (inside a
 * transaction) and *created reports whether it did; if 0, an absent series is
 * CDBS_E_NOT_FOUND (read-only lookup). The series id is returned via *out_series;
 * *created may be NULL. Returns CDBS_OK; CDBS_E_INVALID_ARG (NULL/empty/not-live/
 * bad precision), CDBS_E_TOO_LARGE (name over bound), CDBS_E_NOT_FOUND (no such
 * store, or missing series without create), CDBS_E_SECURITY (enclave), CDBS_E_NOMEM. */
cdbs_status cdbs_ts_series(cdbs_store *s, uint64_t ts_store, const char *name, size_t nlen,
                           uint32_t precision, int create, uint64_t *out_series, int *created);

/* Appends `n` points (1..CDBS_MAX_TS_BATCH) to `series` in `ts_store`: point i is
 * (ts[i], vals[i]) encoded as the canonical object {1: f64(vals[i])}. Inside a
 * transaction; atomic -- nothing is written if any point is refused. Returns
 * CDBS_OK; CDBS_E_INVALID_ARG (NULL/zero n/not-live), CDBS_E_TOO_LARGE (n over
 * bound), CDBS_E_NOT_FOUND (no such store/series), CDBS_E_STATE (a point too late
 * under the store's mode), CDBS_E_SECURITY (enclave), or CDBS_E_NOMEM. */
cdbs_status cdbs_ts_append(cdbs_store *s, uint64_t ts_store, uint64_t series, const int64_t *ts,
                           const double *vals, uint32_t n);

/* Reads committed points of `series` with from <= ts < to, oldest first: up to
 * `max` (1..CDBS_MAX_TS_BATCH) into the caller's out_ts[]/out_val[] arrays, the
 * count into *n, and the continuation timestamp into *next (== to when drained).
 * Each point's f64 field 1 is decoded; a point missing it yields 0.0. Returns
 * CDBS_OK; CDBS_E_INVALID_ARG (NULL/zero max/not-live), CDBS_E_TOO_LARGE (max over
 * bound), CDBS_E_NOT_FOUND (no such store/series), CDBS_E_SECURITY (enclave),
 * CDBS_E_NOMEM. */
cdbs_status cdbs_ts_range(cdbs_store *s, uint64_t ts_store, uint64_t series, int64_t from,
                          int64_t to, int64_t *out_ts, double *out_val, uint32_t max, uint32_t *n,
                          int64_t *next);

/* ---- relational write (ABI 0.9, issue #46) --------------------------------- */

/* Creates a row-layout table named `name` (1..CDBS_MAX_COLLECTION_NAME_LEN bytes)
 * with `ncols` columns (1..CDBS_MAX_TABLE_COLUMNS), no primary key. Commits
 * immediately (not in a transaction). The store id is returned via *out_store; if
 * out_field_ids is non-NULL it receives the catalog-assigned field id of each
 * column, in order (pass them to cdbs_table_insert). Returns CDBS_OK;
 * CDBS_E_INVALID_ARG (NULL/empty/not-live/zero ncols/bad or NULL column type/empty
 * column name), CDBS_E_TOO_LARGE (name or ncols over bound, or a column name over
 * bound), CDBS_E_EXISTS (name taken), or CDBS_E_NOMEM. */
cdbs_status cdbs_table_create(cdbs_store *s, const char *name, size_t nlen,
                              const cdbs_column *cols, uint32_t ncols, uint64_t *out_store,
                              uint64_t *out_field_ids);

/* Inserts one row into `table_store`: `nfields` (1..CDBS_MAX_TABLE_COLUMNS)
 * (field_id, value) pairs encoded as the canonical row object. Columns left out get
 * their defaults (null if none). Inside a transaction; atomic. The new entry id is
 * returned via *out_entry. Returns CDBS_OK; CDBS_E_INVALID_ARG (NULL/zero nfields/
 * not-live/bad value type/NULL string-or-binary ptr), CDBS_E_TOO_LARGE (nfields over
 * bound), CDBS_E_NOT_FOUND (no such table), CDBS_E_SECURITY (enclave), or
 * CDBS_E_NOMEM. A wrong-type value or unknown/not-null-violating column surfaces the
 * engine's CDBS_E_INVALID_ARG. */
cdbs_status cdbs_table_insert(cdbs_store *s, uint64_t table_store, const cdbs_field_value *fields,
                              uint32_t nfields, uint64_t *out_entry);

#ifdef __cplusplus
}
#endif

#endif /* COMBOLITE_SERVE_CDBS_ABI_H */
