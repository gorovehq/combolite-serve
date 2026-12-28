/* combolite-serve: the C ABI (port) for KV over a core table -- slice B0a.
 *
 * ADR-0010 (shape + stability contract) / ADR-0011 (bounded arithmetic + RAII).
 * ADR-0009 split the JEV DataStorePort binding into a stable C ABI (THIS file --
 * the *port*) and a thin Python cffi adapter over it (the *adapter*, slice B0b).
 *
 * THIS IS THE VERSIONED, STABLE PORT SURFACE external consumers bind to.
 * Its contract (do not break without bumping CDBS_ABI_VERSION):
 *   - Opaque handle. cdbs_store is incomplete here: NO core cdb_db / cdb_table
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
 * SHARING A STORE. Several handles, in one process or several, may have one store
 * open; use each handle from one thread at a time. (ABI 0.5, serve#25)
 *   - WRITES are always checked against every other handle's committed writes. A
 *     key exists at most once. When two handles put the same key, the later put
 *     wins, whether or not the key existed.
 *   - READS (get, count, key_at) can lag. They show this handle's own writes, and
 *     other handles' writes once those are merged into the archive. There is NO
 *     upper limit on that delay for a handle that only reads. Call
 *     cdbs_store_refresh to catch up. To change a value only if it is still the
 *     one that was read, use cdbs_kv_cas.
 *
 * SEAM (deferred, do NOT rely on it as a security boundary in B0a): `namespace`
 * is an UNAUTHENTICATED caller label that names the underlying core
 * table. Server-side derivation of the namespace from an authenticated principal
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
#define CDBS_ABI_VERSION_MINOR 5u
#define CDBS_ABI_VERSION ((CDBS_ABI_VERSION_MAJOR << 16) | CDBS_ABI_VERSION_MINOR)

/* Explicit upper bounds on every untrusted length (CWE-190 / ADR-0011). A length
 * strictly greater than its bound is rejected with CDBS_E_TOO_LARGE before any
 * arithmetic, allocation, or memcpy touches it. These are deliberately modest
 * server-side caps, well below the core's own limits; they can be raised in a
 * later slice (additive -- raising a cap never breaks a bound caller).
 *   - key:   up to 512 bytes, of any value (ABI 0.5, serve#24). UTF-8 is easier to
 *            read in tools, but is not required, checked or converted.
 *   - value: up to 64 KiB.
 *   - namespace label: up to 128 bytes (names the core table). */
#define CDBS_MAX_KEY_LEN ((size_t)512u)
#define CDBS_MAX_VAL_LEN ((size_t)(64u * 1024u))
#define CDBS_MAX_NAMESPACE_LEN ((size_t)128u)

/* The opaque store handle. Wraps a core cdb_db + a namespace label; its
 * layout is PRIVATE to cdbs_abi.c. */
typedef struct cdbs_store cdbs_store;

/* Opens (creating if absent) a KV store at `path` under the caller label
 * `namespace`, yielding an opaque handle via *out.
 *
 * `path` is a filesystem base path owned by the core host environment; its
 * parent directory must exist. `namespace` names the underlying core
 * table (1..CDBS_MAX_NAMESPACE_LEN bytes; see the SEAM note above).
 *
 * Returns CDBS_OK and sets *out to a non-NULL handle on success. On ANY error
 * *out is set to NULL and nothing is leaked (owner-bound RAII, ADR-0011):
 *   CDBS_E_INVALID_ARG   out / path / namespace NULL, or namespace empty.
 *   CDBS_E_TOO_LARGE     strlen(namespace) > CDBS_MAX_NAMESPACE_LEN.
 *                        Also: the namespace names a store that is not a
 *                        key-value store.
 *   CDBS_E_OLD_LAYOUT    the store was written by ABI 0.4 or earlier. Nothing was
 *                        read or changed; copy it with cdbs_store_migrate first.
 *   CDBS_E_AGAIN         other processes kept the database busy; try again.
 *   CDBS_E_NOMEM         an allocation failed.
 *   CDBS_E_INTERNAL      the core open failed (such as a missing directory). */
cdbs_status cdbs_store_open(cdbs_store **out, const char *path, const char *namespace);

/* Stores `val` (vlen bytes) under `key` (klen bytes); a second put on the same
 * key replaces the prior value (upsert). key/val are copied; neither pointer is
 * retained. Returns:
 *   CDBS_OK              stored.
 *   CDBS_E_INVALID_ARG   s / key / val NULL, or klen == 0.
 *   CDBS_E_TOO_LARGE     klen > CDBS_MAX_KEY_LEN or vlen > CDBS_MAX_VAL_LEN
 *                        (nothing stored).
 *   CDBS_E_AGAIN         kept losing to other writers for several seconds;
 *                        nothing stored, and the put may be repeated.
 *   CDBS_E_INTERNAL      the core write failed. If the failure came during the
 *                        commit, the value may still have been stored.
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
 *   CDBS_E_INTERNAL         the core read failed, or the stored row is damaged.
 * out_len is set on CDBS_OK, CDBS_E_NOT_FOUND, and CDBS_E_BUFFER_TOO_SMALL.
 * The result can lag behind other handles' writes: see SHARING A STORE. */
cdbs_status cdbs_kv_get(cdbs_store *s, const uint8_t *key, size_t klen, uint8_t *buf, size_t cap,
                        size_t *out_len);

/* Reports via *out_count how many keys the store currently holds (the enumerable
 * count for cdbs_kv_key_at). Returns:
 *   CDBS_OK              *out_count set.
 *   CDBS_E_INVALID_ARG   s / out_count NULL (or a dead handle).
 *   CDBS_E_AGAIN         other processes kept the database busy; try again.
 *   CDBS_E_NOMEM         no memory for the list of keys.
 *   CDBS_E_INTERNAL      the core read failed.
 * This takes a snapshot of the keys, which cdbs_kv_key_at then reads, so later
 * puts and deletes don't shift an enumeration. It reads the whole store and keeps
 * a copy of every key until the next count or the close (ABI 0.5). Added in ABI 0.2 (scan support; gorovehq/combolite-serve#10). */
cdbs_status cdbs_kv_count(const cdbs_store *s, size_t *out_count);

/* Copies the key at enumeration index `i` (0 <= i < count) into `buf` (cap
 * bytes) and reports its length via *out_klen -- the enumeration primitive the
 * DocStorePort query path needs (there is no byte-ordering guarantee across
 * keys; callers filter/sort). Mirrors cdbs_kv_get's buffer protocol. Returns:
 *   CDBS_OK                 copied *out_klen bytes.
 *   CDBS_E_INVALID_ARG      s / out_klen NULL, or buf NULL with cap != 0 (a
 *                           0-cap size probe is allowed).
 *   CDBS_E_NOT_FOUND        i >= the snapshot's count; *out_klen = 0.
 *   CDBS_E_BUFFER_TOO_SMALL cap < the key length; *out_klen = needed, nothing
 *                           written.
 * *out_klen is set on CDBS_OK, CDBS_E_NOT_FOUND, and CDBS_E_BUFFER_TOO_SMALL.
 * Reads the snapshot of the last cdbs_kv_count, or takes one (with its errors) if
 * there is none. The order is unspecified. A listed key may have been deleted
 * since. Added in ABI 0.2
 * (gorovehq/combolite-serve#10). */
cdbs_status cdbs_kv_key_at(const cdbs_store *s, size_t i, uint8_t *buf, size_t cap,
                           size_t *out_klen);

/* Deletes the value stored under `key` -- the DocStorePort delete primitive.
 * Returns:
 *   CDBS_OK              deleted; the key no longer enumerates or gets.
 *   CDBS_E_INVALID_ARG   s / key NULL, or klen == 0 (or a dead handle).
 *   CDBS_E_TOO_LARGE     klen > CDBS_MAX_KEY_LEN (nothing deleted).
 *   CDBS_E_NOT_FOUND     no value is stored under key (nothing deleted).
 *   CDBS_E_AGAIN         kept losing to other writers for several seconds;
 *                        nothing deleted, and the call may be repeated.
 *   CDBS_E_INTERNAL      the core delete failed. If the failure came during the
 *                        commit, the key may still have been deleted.
 * Before reporting NOT_FOUND, it merges other open handles' writes and looks
 * again, so deleting an absent key is slower while others have the store open.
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
 *   CDBS_E_INTERNAL      a core read or write failed. If the failure came during
 *                        the commit, the swap may still have happened.
 * A zero-length expected (elen == 0, non-NULL) matches a stored empty value.
 * Added in ABI 0.4 (gorovehq/combolite-serve#10). */
cdbs_status cdbs_kv_cas(cdbs_store *s, const uint8_t *key, size_t klen, const uint8_t *expected,
                        size_t elen, const uint8_t *new_val, size_t nlen);

/* Brings this handle up to date: after CDBS_OK, its reads show every write that
 * any handle, in any process, had committed before this call began. Writes made
 * later can again be missed. It does not change a snapshot already taken by
 * cdbs_kv_count; count again for a new one. Returns:
 *   CDBS_OK              up to date.
 *   CDBS_E_INVALID_ARG   s NULL (or a dead handle).
 *   CDBS_E_AGAIN         other processes kept the database busy; reads may still
 *                        lag, and the call may be repeated.
 *   CDBS_E_INTERNAL      the core failed to merge the changes.
 * It merges the other handles' writes into the archive, so it writes to disk and
 * can wait for other processes, for seconds at worst. Call it when current data
 * matters, not before every read. Added in ABI 0.5 (serve#25). */
cdbs_status cdbs_store_refresh(cdbs_store *s);

/* ------------------------------------------------- migration from ABI 0.4 */

/* cdbs_store_migrate option: when a key is stored more than once, copy the value
 * that ABI 0.4 returns for it after a reopen, instead of stopping. */
#define CDBS_MIGRATE_KEEP_READABLE 0x1u

#define CDBS_NOTE_DUPLICATE 1   /* one value of a key that is stored more than once */
#define CDBS_NOTE_OTHER_STORE 2 /* another store in the source file; it is not copied */

/* What a migration has to tell its caller. Valid only during the callback. */
typedef struct cdbs_migrate_note {
    int kind;                 /* CDBS_NOTE_* */
    const uint8_t *name;      /* the key, or the other store's name */
    size_t name_len;
    size_t value_len;         /* duplicates: the value's length ... */
    uint8_t value_sha256[32]; /* ... and SHA-256 */
    int readable;             /* duplicates: 1 for the value ABI 0.4 returns */
} cdbs_migrate_note;

typedef void (*cdbs_migrate_note_fn)(void *ctx, const cdbs_migrate_note *note);

/* Copies the key-value store `namespace` that ABI 0.4 or earlier wrote at
 * `src_path` into a new store at `dst_path`, in the current layout. Both are base
 * paths as for cdbs_store_open. Close every handle on the source first, in every
 * process: ABI 0.4 programs must not write to it any more.
 *
 * The copy is made in a temporary folder `<dst_path>.migrating-XXXXXX`, reopened,
 * and compared with the source, every key and every value. Only then does it
 * appear at `dst_path`, in one step. After a failure `dst_path` does not exist;
 * after a crash the temporary folder may be left, and can be deleted.
 *
 * The source's data is never changed, so it can be kept as a backup, and ABI 0.4
 * can still open it. Opening it does the core's usual bookkeeping (and recovery,
 * after a crash), so the file's bytes do change. Only current values are copied:
 * old revisions and the audit log stay in the source.
 *
 * `flags` is 0 or CDBS_MIGRATE_*. `note` may be NULL; otherwise it is called,
 * before anything is written, for each other store in the source file and for each
 * value of each duplicate key (a key's values follow each other, the readable one
 * first). `out_copied` may be NULL; otherwise it receives the number of keys copied
 * (0 on any error). Returns:
 *   CDBS_OK                the copy is complete, checked and in place.
 *   CDBS_E_INVALID_ARG     a NULL path or namespace, an empty namespace, or an
 *                          unknown flag. Also: the source store is not one that
 *                          ABI 0.4 wrote (it may have been migrated already).
 *   CDBS_E_TOO_LARGE       the namespace or `dst_path` is too long.
 *   CDBS_E_NOT_FOUND       there is no source file, or no such namespace in it.
 *   CDBS_E_EXISTS          something exists at `dst_path`; it is left alone.
 *   CDBS_E_DUPLICATE_KEYS  a key is stored more than once, and `flags` doesn't say
 *                          to keep the readable value. Every such key was noted.
 *   CDBS_E_AGAIN           the source is open elsewhere, or changed meanwhile.
 *   CDBS_E_NOMEM           an allocation failed.
 *   CDBS_E_INTERNAL        a read, write or comparison failed.
 * Added in ABI 0.5 (serve#24, serve#25). */
cdbs_status cdbs_store_migrate(const char *src_path, const char *dst_path, const char *namespace,
                               unsigned flags, cdbs_migrate_note_fn note, void *ctx,
                               size_t *out_copied);

/* Closes `s`, releasing every owned resource exactly once. Returns CDBS_OK on a
 * live handle. CDBS_E_INVALID_ARG on NULL (the guarded misuse path): after a
 * successful close the handle is invalid and the caller MUST NOT reuse it --
 * null the pointer, as with free(). */
cdbs_status cdbs_store_close(cdbs_store *s);

#ifdef __cplusplus
}
#endif

#endif /* COMBOLITE_SERVE_CDBS_ABI_H */
