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

/* Status codes. 0 is success; errors are negative, like combolite-core. */
typedef enum cdbs_status {
    CDBS_OK = 0,
    CDBS_E_INVALID_ARG = -1, /* NULL arg, zero workers/cap, misuse (e.g. double release) */
    CDBS_E_NOMEM = -2,       /* allocation or thread-primitive creation failed */
    CDBS_E_SHUTDOWN = -3,    /* submit after shutdown began; queued-async fail-close */
    CDBS_E_AGAIN = -4        /* non-blocking submit found the bounded queue full */
} cdbs_status;

#ifdef __cplusplus
}
#endif

#endif /* COMBOLITE_SERVE_CDBS_STATUS_H */
