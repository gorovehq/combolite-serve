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
#define CDBS_ABI_VERSION_MINOR 4u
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

#ifdef __cplusplus
}
#endif

#endif /* COMBOLITE_SERVE_CDBS_ABI_H */
