/* combolite-serve: shared status codes (ADR-0010 slice SV2).
 *
 * Extracted from cdbs_pool.h so that both cdbs_pool.h and cdbs_future.h can share
 * one definition without a header cycle (the pool references futures, the future
 * references this status). Values are byte-for-byte the SV1 values -- nothing was
 * renumbered or added for SV2: a bounded-wait TIMEOUT is reported via an out-param,
 * not a status code (see cdbs_future_wait), reserving these codes for genuine misuse.
 */
#ifndef COMBOLITE_SERVE_CDBS_STATUS_H
#define COMBOLITE_SERVE_CDBS_STATUS_H

#ifdef __cplusplus
extern "C" {
#endif

/* Status codes. 0 is success; errors are negative, like combolite-core.
 *
 * B0a (ADR-0010) extends this enum ADDITIVELY: the SV1/SV2 values below
 * (-1..-4) are byte-for-byte unchanged -- nothing is renumbered -- and the C
 * ABI port adds three new negative codes (-5..-7) the adapter must branch on
 * (not-found -> None, buffer-too-small -> grow-and-retry, too-large -> reject).
 * Collapsing them into CDBS_E_INVALID_ARG would lose contractually distinct
 * outcomes, so each gets its own stable value. */
typedef enum cdbs_status {
    CDBS_OK = 0,
    CDBS_E_INVALID_ARG = -1,      /* NULL arg, zero workers/cap, misuse (e.g. double release) */
    CDBS_E_NOMEM = -2,            /* allocation or thread-primitive creation failed */
    CDBS_E_SHUTDOWN = -3,         /* submit after shutdown began; queued-async fail-close */
    CDBS_E_AGAIN = -4,            /* non-blocking submit found the bounded queue full; KV: lost to another writer */
    CDBS_E_NOT_FOUND = -5,        /* B0a: a get on a key never put / a deleted key */
    CDBS_E_BUFFER_TOO_SMALL = -6, /* B0a: get buf < stored value; *out_len = needed, nothing copied */
    CDBS_E_TOO_LARGE = -7,        /* B0a: a length exceeds its CDBS_MAX_* bound; nothing stored */
    CDBS_E_OLD_LAYOUT = -8,       /* ABI 0.5: the store was written by ABI 0.4 or earlier */
    CDBS_E_INTERNAL = -9,         /* ABI 0.5: an unexpected core failure (I/O, damage, ...) */
    CDBS_E_DUPLICATE_KEYS = -10,  /* ABI 0.5: the store to migrate holds a key more than once */
    CDBS_E_EXISTS = -11           /* ABI 0.5: the destination of a migration already exists */
} cdbs_status;

#ifdef __cplusplus
}
#endif

#endif /* COMBOLITE_SERVE_CDBS_STATUS_H */
