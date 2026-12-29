/* Adversarial C unit test for the B0a C ABI (cdbs_abi.h) -- ctest, ASan+UBSan.
 *
 * This is the first external consumer of the untrusted FFI boundary, so the
 * suite is adversarial: round-trip + upsert, every fail-closed / bounds branch
 * (NULL args, oversize, overflow probes near SIZE_MAX, buffer-too-small,
 * missing key), leak/ownership (open+close, forced partial-open failure,
 * guarded double-close), and a red->green chaos lever.
 *
 * House style (matches tests/test_core_link.c): plain C, no framework
 * (Efficiency tenet -- serve stays dependency-free), deterministic + hermetic
 * (a private per-run temp dir, fixed literals, no network/clock/shared state),
 * caller-owned bounded buffers, fail-closed (any unexpected status aborts the
 * run rather than asserting success on garbage). The temp dir is removed on exit.
 *
 * red->green (ADR-0011 gate): build with -DCDBS_ABI_CHAOS=ON and the ABI either
 * corrupts a returned byte or skips a bound check, so test_put_get_byte_exact
 * and/or test_oversize_length_rejected FAIL -- proving those assertions bite.
 * OFF (default) = green. The lever is serve-local (the pinned core is untouched).
 */
#define _XOPEN_SOURCE 700

#include <ftw.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "combolite_serve/cdbs_abi.h"

static int g_failures = 0;

static void check(int cond, const char *what)
{
    if (!cond) {
        fprintf(stderr, "test_abi: FAIL: %s\n", what);
        g_failures++;
    }
}

#if defined(__SANITIZE_THREAD__)
/* The two-process tests open a store, which starts a thread, after fork();
 * ThreadSanitizer ends such a child unless told not to. */
const char *__tsan_default_options(void);
const char *__tsan_default_options(void) { return "die_after_fork=0"; }
#endif

/* ---------------------------------------------------------- temp-dir harness */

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
        fprintf(stderr, "test_abi: warning: could not fully remove %s\n", dir);
}

/* Opens a fresh store under a private temp dir; aborts the run if setup fails
 * (a setup failure is not what we are testing). *dir_out holds the temp dir to
 * remove; *base_out holds the store base path. */
static cdbs_store *open_fresh(char *dir_out, size_t dir_cap, char *base_out, size_t base_cap)
{
    const char *tmp = getenv("TMPDIR");
    char tmpl[256];
    char *dir;
    cdbs_store *s = NULL;

    if (tmp == NULL || tmp[0] == '\0')
        tmp = "/tmp";
    (void)snprintf(tmpl, sizeof tmpl, "%s/cdbs_abi_XXXXXX", tmp);
    dir = mkdtemp(tmpl);
    if (dir == NULL) {
        fprintf(stderr, "test_abi: FATAL: mkdtemp failed\n");
        exit(2);
    }
    (void)snprintf(dir_out, dir_cap, "%s", dir);
    (void)snprintf(base_out, base_cap, "%s/db", dir);

    if (cdbs_store_open(&s, base_out, "tenant_a") != CDBS_OK || s == NULL) {
        fprintf(stderr, "test_abi: FATAL: cdbs_store_open failed in setup\n");
        rmtree(dir);
        exit(2);
    }
    return s;
}

/* ------------------------------------------------------------------- AC1/AC10 */

static void test_open_close_roundtrip(void)
{
    char dir[300];
    char base[320];
    cdbs_store *s = open_fresh(dir, sizeof dir, base, sizeof base);

    check(s != NULL, "open returns a non-NULL opaque handle");
    check(cdbs_store_close(s) == CDBS_OK, "close of a live handle is CDBS_OK");
    rmtree(dir);
}

static void test_double_close_guarded(void)
{
    char dir[300];
    char base[320];
    cdbs_store *s = open_fresh(dir, sizeof dir, base, sizeof base);

    check(cdbs_store_close(s) == CDBS_OK, "first close OK");
    s = NULL; /* contract: null after close */
    check(cdbs_store_close(s) == CDBS_E_INVALID_ARG, "second (NULL) close is guarded misuse");
    rmtree(dir);
}

/* --------------------------------------------------------------------- AC2/AC3 */

static void test_put_get_byte_exact(void)
{
    char dir[300];
    char base[320];
    cdbs_store *s = open_fresh(dir, sizeof dir, base, sizeof base);
    const uint8_t key[] = {'k', '1'};
    const uint8_t val[] = {0x00, 0xDE, 0xAD, 0xBE, 0xEF, 0x7F, 0x80, 0xFF};
    uint8_t buf[64];
    size_t out_len = 0;

    check(cdbs_kv_put(s, key, sizeof key, val, sizeof val) == CDBS_OK, "put OK");
    memset(buf, 0xAA, sizeof buf);
    check(cdbs_kv_get(s, key, sizeof key, buf, sizeof buf, &out_len) == CDBS_OK, "get OK");
    check(out_len == sizeof val, "get out_len == vlen");
    check(memcmp(buf, val, sizeof val) == 0, "get bytes byte-exact (RED under CDBS_ABI_CHAOS)");

    cdbs_store_close(s);
    rmtree(dir);
}

static void test_put_replaces_upsert(void)
{
    char dir[300];
    char base[320];
    cdbs_store *s = open_fresh(dir, sizeof dir, base, sizeof base);
    const uint8_t key[] = {'u', 'p'};
    const uint8_t v1[] = {1, 2, 3};
    const uint8_t v2[] = {9, 9, 9, 9, 9};
    uint8_t buf[32];
    size_t out_len = 0;

    check(cdbs_kv_put(s, key, sizeof key, v1, sizeof v1) == CDBS_OK, "first put OK");
    check(cdbs_kv_put(s, key, sizeof key, v2, sizeof v2) == CDBS_OK, "second put OK (upsert)");
    check(cdbs_kv_get(s, key, sizeof key, buf, sizeof buf, &out_len) == CDBS_OK, "get OK");
    check(out_len == sizeof v2, "upsert out_len == second value len");
    check(memcmp(buf, v2, sizeof v2) == 0, "upsert returns the second value, not the first");

    /* A zero-length value is permitted and round-trips as empty. */
    check(cdbs_kv_put(s, key, sizeof key, v2, 0) == CDBS_OK, "put empty value OK");
    out_len = 123;
    check(cdbs_kv_get(s, key, sizeof key, buf, sizeof buf, &out_len) == CDBS_OK, "get empty OK");
    check(out_len == 0, "empty value out_len == 0");

    cdbs_store_close(s);
    rmtree(dir);
}

/* ----------------------------------------------------------------------- AC4 */

static void test_get_missing_key_not_found(void)
{
    char dir[300];
    char base[320];
    cdbs_store *s = open_fresh(dir, sizeof dir, base, sizeof base);
    const uint8_t key[] = {'n', 'o'};
    uint8_t buf[16];
    size_t out_len = 777;

    memset(buf, 0x5A, sizeof buf);
    check(cdbs_kv_get(s, key, sizeof key, buf, sizeof buf, &out_len) == CDBS_E_NOT_FOUND,
          "get on a never-put key is NOT_FOUND");
    check(out_len == 0, "NOT_FOUND sets out_len = 0");
    check(buf[0] == 0x5A, "NOT_FOUND writes nothing to the caller buffer");

    cdbs_store_close(s);
    rmtree(dir);
}

/* ----------------------------------------------------------------------- AC5 */

static void test_null_args_rejected(void)
{
    char dir[300];
    char base[320];
    cdbs_store *s = open_fresh(dir, sizeof dir, base, sizeof base);
    const uint8_t k[] = {'x'};
    const uint8_t v[] = {'y'};
    uint8_t buf[8];
    size_t out_len = 0;
    cdbs_store *h = NULL;

    /* open */
    check(cdbs_store_open(NULL, base, "n") == CDBS_E_INVALID_ARG, "open NULL out rejected");
    check(cdbs_store_open(&h, NULL, "n") == CDBS_E_INVALID_ARG, "open NULL path rejected");
    check(h == NULL, "open leaves *out NULL on bad path arg");
    check(cdbs_store_open(&h, base, NULL) == CDBS_E_INVALID_ARG, "open NULL namespace rejected");
    check(h == NULL, "open leaves *out NULL on bad namespace arg");
    check(cdbs_store_open(&h, base, "") == CDBS_E_INVALID_ARG, "open empty namespace rejected");

    /* put */
    check(cdbs_kv_put(NULL, k, 1, v, 1) == CDBS_E_INVALID_ARG, "put NULL store rejected");
    check(cdbs_kv_put(s, NULL, 1, v, 1) == CDBS_E_INVALID_ARG, "put NULL key rejected");
    check(cdbs_kv_put(s, k, 1, NULL, 1) == CDBS_E_INVALID_ARG, "put NULL val rejected");
    check(cdbs_kv_put(s, k, 0, v, 1) == CDBS_E_INVALID_ARG, "put klen == 0 rejected");

    /* get */
    check(cdbs_kv_get(NULL, k, 1, buf, sizeof buf, &out_len) == CDBS_E_INVALID_ARG,
          "get NULL store rejected");
    check(cdbs_kv_get(s, NULL, 1, buf, sizeof buf, &out_len) == CDBS_E_INVALID_ARG,
          "get NULL key rejected");
    check(cdbs_kv_get(s, k, 1, buf, sizeof buf, NULL) == CDBS_E_INVALID_ARG,
          "get NULL out_len rejected");
    check(cdbs_kv_get(s, k, 0, buf, sizeof buf, &out_len) == CDBS_E_INVALID_ARG,
          "get klen == 0 rejected");
    check(cdbs_kv_get(s, k, 1, NULL, sizeof buf, &out_len) == CDBS_E_INVALID_ARG,
          "get NULL buf with cap > 0 rejected");

    cdbs_store_close(s);
    rmtree(dir);
}

/* ------------------------------------------------------------------- AC6/AC7 */

static void test_oversize_length_rejected(void)
{
    char dir[300];
    char base[320];
    cdbs_store *s = open_fresh(dir, sizeof dir, base, sizeof base);
    const uint8_t k[] = {'o', 'k'};
    uint8_t smallval[4] = {1, 1, 1, 1};
    uint8_t buf[16];
    size_t out_len = 0;
    /* A heap value one byte over the value bound (avoids a huge stack array). */
    size_t big_vlen = CDBS_MAX_VAL_LEN + 1u;
    uint8_t *bigval = calloc(1, big_vlen);
    uint8_t bigkey[CDBS_MAX_KEY_LEN + 1u];

    if (bigval == NULL) {
        fprintf(stderr, "test_abi: FATAL: alloc for oversize probe failed\n");
        exit(2);
    }
    memset(bigkey, 'K', sizeof bigkey);

    /* klen over bound -> TOO_LARGE, nothing stored. (RED under CDBS_ABI_CHAOS.) */
    check(cdbs_kv_put(s, bigkey, sizeof bigkey, smallval, sizeof smallval) == CDBS_E_TOO_LARGE,
          "put klen > MAX rejected TOO_LARGE");
    /* vlen over bound -> TOO_LARGE, nothing stored. (RED under CDBS_ABI_CHAOS.) */
    check(cdbs_kv_put(s, k, sizeof k, bigval, big_vlen) == CDBS_E_TOO_LARGE,
          "put vlen > MAX rejected TOO_LARGE");
    /* nothing was stored under the valid key by the rejected oversize put. */
    check(cdbs_kv_get(s, k, sizeof k, buf, sizeof buf, &out_len) == CDBS_E_NOT_FOUND,
          "oversize put stored nothing (get still NOT_FOUND)");

    /* get: klen over bound and cap over bound -> TOO_LARGE. */
    check(cdbs_kv_get(s, bigkey, sizeof bigkey, buf, sizeof buf, &out_len) == CDBS_E_TOO_LARGE,
          "get klen > MAX rejected TOO_LARGE");
    check(cdbs_kv_get(s, k, sizeof k, bigval, big_vlen, &out_len) == CDBS_E_TOO_LARGE,
          "get cap > MAX rejected TOO_LARGE");

    free(bigval);
    cdbs_store_close(s);
    rmtree(dir);
}

static void test_overflow_probes_rejected(void)
{
    char dir[300];
    char base[320];
    cdbs_store *s = open_fresh(dir, sizeof dir, base, sizeof base);
    const uint8_t k[] = {'p'};
    const uint8_t v[] = {'q'};
    uint8_t buf[8];
    size_t out_len = 0;

    /* Lengths near SIZE_MAX are rejected by the bound check BEFORE any
     * arithmetic / alloc / memcpy -- no wild allocation, no UB (ASan/UBSan). */
    check(cdbs_kv_put(s, k, SIZE_MAX, v, 1) == CDBS_E_TOO_LARGE, "put klen SIZE_MAX rejected");
    check(cdbs_kv_put(s, k, 1, v, SIZE_MAX) == CDBS_E_TOO_LARGE, "put vlen SIZE_MAX rejected");
    check(cdbs_kv_get(s, k, SIZE_MAX, buf, sizeof buf, &out_len) == CDBS_E_TOO_LARGE,
          "get klen SIZE_MAX rejected");
    check(cdbs_kv_get(s, k, 1, buf, SIZE_MAX, &out_len) == CDBS_E_TOO_LARGE,
          "get cap SIZE_MAX rejected");

    cdbs_store_close(s);
    rmtree(dir);
}

/* ----------------------------------------------------------------------- AC8 */

static void test_get_buffer_too_small(void)
{
    char dir[300];
    char base[320];
    cdbs_store *s = open_fresh(dir, sizeof dir, base, sizeof base);
    const uint8_t key[] = {'b', 't', 's'};
    const uint8_t val[] = {10, 20, 30, 40, 50, 60};
    uint8_t small[3];
    size_t out_len = 0;

    check(cdbs_kv_put(s, key, sizeof key, val, sizeof val) == CDBS_OK, "put OK");

    memset(small, 0xC3, sizeof small);
    check(cdbs_kv_get(s, key, sizeof key, small, sizeof small, &out_len) == CDBS_E_BUFFER_TOO_SMALL,
          "get with cap < value is BUFFER_TOO_SMALL");
    check(out_len == sizeof val, "BUFFER_TOO_SMALL sets out_len to the needed size");
    check(small[0] == 0xC3 && small[1] == 0xC3 && small[2] == 0xC3,
          "BUFFER_TOO_SMALL writes no byte to the undersized buffer");

    /* 0-cap NULL-buf size probe: a found key reports the needed size. */
    out_len = 0;
    check(cdbs_kv_get(s, key, sizeof key, NULL, 0, &out_len) == CDBS_E_BUFFER_TOO_SMALL,
          "0-cap size probe is BUFFER_TOO_SMALL");
    check(out_len == sizeof val, "size probe reports needed size");

    cdbs_store_close(s);
    rmtree(dir);
}

/* ----------------------------------------------------------------------- AC9 */

static void test_partial_open_failure_no_leak(void)
{
    cdbs_store *s = (cdbs_store *)0x1; /* poison: must be set NULL on every failure */
    char longns[CDBS_MAX_NAMESPACE_LEN + 2u];

    /* Core open fails: a path under a directory that does not exist. Every buffer
     * + the namespace copy already acquired is freed; *out stays NULL; no half-
     * built handle escapes (ASan reports zero leaks). */
    s = (cdbs_store *)0x1;
    check(cdbs_store_open(&s, "/no/such/dir/cdbs_abi_db", "tenant_x") != CDBS_OK,
          "open under a nonexistent dir fails");
    check(s == NULL, "failed open leaves *out NULL (no half-built handle escapes, no leak)");

    /* Oversize namespace: rejected before any core open. */
    memset(longns, 'N', sizeof longns);
    longns[sizeof longns - 1u] = '\0';
    s = (cdbs_store *)0x1;
    check(cdbs_store_open(&s, "/tmp/unused", longns) == CDBS_E_TOO_LARGE,
          "oversize namespace rejected TOO_LARGE");
    check(s == NULL, "oversize-namespace failure leaves *out NULL");
}

/* ABI 0.2 scan support (#10): count + key_at enumerate the stored keys. */
static void test_scan_count_and_key_at(void)
{
    char dir[256];
    char base[256];
    cdbs_store *s = open_fresh(dir, sizeof dir, base, sizeof base);
    size_t count = 123u;
    uint8_t k0[] = {'a', 'l', 'p', 'h', 'a'};
    uint8_t k1[] = {'b', 'e', 't', 'a'};
    uint8_t k2[] = {'g'};
    uint8_t v[] = {0x01};
    uint8_t buf[CDBS_MAX_KEY_LEN];
    size_t klen = 0;
    size_t i;
    int seen0 = 0, seen1 = 0, seen2 = 0;

    check(cdbs_kv_count(s, &count) == CDBS_OK && count == 0u, "fresh store count is 0");

    check(cdbs_kv_put(s, k0, sizeof k0, v, sizeof v) == CDBS_OK, "put k0");
    check(cdbs_kv_put(s, k1, sizeof k1, v, sizeof v) == CDBS_OK, "put k1");
    check(cdbs_kv_put(s, k2, sizeof k2, v, sizeof v) == CDBS_OK, "put k2");

    check(cdbs_kv_count(s, &count) == CDBS_OK && count == 3u, "count is 3 after 3 distinct puts");

    /* Enumeration yields exactly the three keys (internal order -> match the set). */
    for (i = 0; i < 3u; i++) {
        check(cdbs_kv_key_at(s, i, buf, sizeof buf, &klen) == CDBS_OK, "key_at in range OK");
        if (klen == sizeof k0 && memcmp(buf, k0, klen) == 0)
            seen0 = 1;
        else if (klen == sizeof k1 && memcmp(buf, k1, klen) == 0)
            seen1 = 1;
        else if (klen == sizeof k2 && memcmp(buf, k2, klen) == 0)
            seen2 = 1;
    }
    check(seen0 && seen1 && seen2, "enumeration yields all three keys");

    /* A re-put of an existing key is an upsert, not a new slot: count is unchanged. */
    check(cdbs_kv_put(s, k0, sizeof k0, v, sizeof v) == CDBS_OK, "re-put k0 (upsert)");
    check(cdbs_kv_count(s, &count) == CDBS_OK && count == 3u, "upsert keeps count at 3");

    /* i >= count is NOT_FOUND with out_klen zeroed. */
    klen = 7u;
    check(cdbs_kv_key_at(s, 3u, buf, sizeof buf, &klen) == CDBS_E_NOT_FOUND && klen == 0u,
          "key_at past the end is NOT_FOUND, out_klen 0");

    /* Slot 0 is the first-put key (append order), 5 bytes: a 1-cap read is too small and
     * reports the needed length, writing nothing; a 0-cap NULL-buf size probe behaves the same. */
    check(cdbs_kv_key_at(s, 0u, buf, 1u, &klen) == CDBS_E_BUFFER_TOO_SMALL && klen == sizeof k0,
          "key_at buffer-too-small reports needed length");
    check(cdbs_kv_key_at(s, 0u, NULL, 0u, &klen) == CDBS_E_BUFFER_TOO_SMALL && klen == sizeof k0,
          "key_at 0-cap probe returns needed length");

    /* NULL/misuse args are rejected (fail-closed). */
    check(cdbs_kv_count(s, NULL) == CDBS_E_INVALID_ARG, "count NULL out_count rejected");
    check(cdbs_kv_count(NULL, &count) == CDBS_E_INVALID_ARG, "count NULL store rejected");
    check(cdbs_kv_key_at(s, 0u, buf, sizeof buf, NULL) == CDBS_E_INVALID_ARG,
          "key_at NULL out_klen rejected");
    check(cdbs_kv_key_at(s, 0u, NULL, 4u, &klen) == CDBS_E_INVALID_ARG,
          "key_at NULL buf with nonzero cap rejected");

    cdbs_store_close(s);
}

/* ABI 0.3 delete (#10): cdbs_kv_del removes a key from core + the in-handle index. */
static void test_delete_removes_key(void)
{
    char dir[256];
    char base[256];
    cdbs_store *s = open_fresh(dir, sizeof dir, base, sizeof base);
    uint8_t k0[] = {'a', 'l', 'p', 'h', 'a'};
    uint8_t k1[] = {'b', 'e', 't', 'a'};
    uint8_t v[] = {0x07};
    uint8_t buf[CDBS_MAX_VAL_LEN];
    size_t out_len = 0;
    size_t count = 0;

    check(cdbs_kv_put(s, k0, sizeof k0, v, sizeof v) == CDBS_OK, "put k0");
    check(cdbs_kv_put(s, k1, sizeof k1, v, sizeof v) == CDBS_OK, "put k1");

    /* delete k0: OK, then gone from get and count (RED under CDBS_ABI_CHAOS). */
    check(cdbs_kv_del(s, k0, sizeof k0) == CDBS_OK, "del k0 OK");
    check(cdbs_kv_get(s, k0, sizeof k0, buf, sizeof buf, &out_len) == CDBS_E_NOT_FOUND,
          "k0 gone from get after del (RED under CDBS_ABI_CHAOS)");
    check(cdbs_kv_count(s, &count) == CDBS_OK && count == 1u, "count drops to 1 after del");

    /* the survivor is still readable (the tail shift kept it intact). */
    check(cdbs_kv_get(s, k1, sizeof k1, buf, sizeof buf, &out_len) == CDBS_OK &&
              out_len == sizeof v,
          "survivor k1 still readable after deleting k0");

    /* a second delete of the same key, and of a never-put key, is NOT_FOUND. */
    check(cdbs_kv_del(s, k0, sizeof k0) == CDBS_E_NOT_FOUND, "re-del k0 is NOT_FOUND");
    check(cdbs_kv_del(s, (const uint8_t *)"zzz", 3u) == CDBS_E_NOT_FOUND,
          "del of an absent key is NOT_FOUND");

    /* misuse is fail-closed. */
    check(cdbs_kv_del(NULL, k1, sizeof k1) == CDBS_E_INVALID_ARG, "del NULL store rejected");
    check(cdbs_kv_del(s, NULL, 3u) == CDBS_E_INVALID_ARG, "del NULL key rejected");
    check(cdbs_kv_del(s, k1, 0u) == CDBS_E_INVALID_ARG, "del zero-length key rejected");
    check(cdbs_kv_del(s, k1, (size_t)CDBS_MAX_KEY_LEN + 1u) == CDBS_E_TOO_LARGE,
          "del oversize key rejected before any read");

    cdbs_store_close(s);
}

/* ABI 0.4 CAS (#10): cdbs_kv_cas swaps only if the current value matches `expected`. */
static void test_cas_atomic_swap(void)
{
    char dir[256];
    char base[256];
    cdbs_store *s = open_fresh(dir, sizeof dir, base, sizeof base);
    uint8_t k[] = {'c', 'a', 's'};
    uint8_t v1[] = {0x11, 0x22};
    uint8_t v2[] = {0x33};
    uint8_t v3[] = {0x44, 0x55, 0x66};
    uint8_t buf[CDBS_MAX_VAL_LEN];
    size_t out_len = 0;

    check(cdbs_kv_put(s, k, sizeof k, v1, sizeof v1) == CDBS_OK, "put v1");

    /* a matching CAS swaps (RED under CDBS_ABI_CHAOS). */
    check(cdbs_kv_cas(s, k, sizeof k, v1, sizeof v1, v2, sizeof v2) == CDBS_OK, "cas v1->v2 OK");
    check(cdbs_kv_get(s, k, sizeof k, buf, sizeof buf, &out_len) == CDBS_OK &&
              out_len == sizeof v2 && buf[0] == v2[0],
          "value is v2 after a successful cas (RED under CDBS_ABI_CHAOS)");

    /* a stale `expected` loses the race: E_AGAIN, value unchanged. */
    check(cdbs_kv_cas(s, k, sizeof k, v1, sizeof v1, v3, sizeof v3) == CDBS_E_AGAIN,
          "cas with a stale expected is E_AGAIN");
    check(cdbs_kv_get(s, k, sizeof k, buf, sizeof buf, &out_len) == CDBS_OK && out_len == sizeof v2,
          "value is still v2 after a lost cas");

    /* cas on an absent key is NOT_FOUND. */
    check(cdbs_kv_cas(s, (const uint8_t *)"no", 2u, v1, sizeof v1, v2, sizeof v2) ==
              CDBS_E_NOT_FOUND,
          "cas on an absent key is NOT_FOUND");

    /* misuse is fail-closed. */
    check(cdbs_kv_cas(NULL, k, sizeof k, v1, sizeof v1, v2, sizeof v2) == CDBS_E_INVALID_ARG,
          "cas NULL store rejected");
    check(cdbs_kv_cas(s, k, sizeof k, NULL, 0u, v2, sizeof v2) == CDBS_E_INVALID_ARG,
          "cas NULL expected rejected");
    check(cdbs_kv_cas(s, k, sizeof k, v1, sizeof v1, NULL, 0u) == CDBS_E_INVALID_ARG,
          "cas NULL new_val rejected");
    check(cdbs_kv_cas(s, k, 0u, v1, sizeof v1, v2, sizeof v2) == CDBS_E_INVALID_ARG,
          "cas zero-length key rejected");
    check(cdbs_kv_cas(s, k, sizeof k, v1, (size_t)CDBS_MAX_VAL_LEN + 1u, v2, sizeof v2) ==
              CDBS_E_TOO_LARGE,
          "cas oversize expected rejected before any read");

    cdbs_store_close(s);
}

/* Issue #14: a store written, closed and reopened at the same path+namespace
 * must read back its committed data. The in-handle key index is rebuilt from the
 * persisted document bodies on open (issue #24; pre-#24 stores fall back to the
 * summary); before the fix (or under CDBS_ABI_CHAOS,
 * which skips the rebuild) the reopened handle reads empty -> these checks RED. */
static void test_reopen_persists_index(void)
{
    char dir[300];
    char base[320];
    cdbs_store *s = open_fresh(dir, sizeof dir, base, sizeof base);
    const uint8_t k1[] = {'k', '1'};
    const uint8_t k2[] = {'k', '2'};
    const uint8_t v1[] = {0x00, 0xDE, 0xAD, 0xBE, 0xEF};
    const uint8_t v2[] = {0x11, 0x22};
    const uint8_t v3[] = {0x55, 0x66, 0x77};
    cdbs_store *s2 = NULL;
    cdbs_store *s3 = NULL;
    uint8_t buf[64];
    size_t out_len = 0;
    size_t count = 0;

    check(cdbs_kv_put(s, k1, sizeof k1, v1, sizeof v1) == CDBS_OK, "reopen: put k1 OK");
    check(cdbs_kv_put(s, k2, sizeof k2, v2, sizeof v2) == CDBS_OK, "reopen: put k2 OK");
    check(cdbs_store_close(s) == CDBS_OK, "reopen: close after writes OK");

    /* Reopen the SAME path + namespace in a fresh handle. */
    check(cdbs_store_open(&s2, base, "tenant_a") == CDBS_OK && s2 != NULL, "reopen: open OK");

    check(cdbs_kv_count(s2, &count) == CDBS_OK && count == 2u,
          "reopen: index rehydrated to 2 keys (RED without rehydrate)");

    memset(buf, 0xAA, sizeof buf);
    check(cdbs_kv_get(s2, k1, sizeof k1, buf, sizeof buf, &out_len) == CDBS_OK,
          "reopen: get k1 OK (RED without rehydrate)");
    check(out_len == sizeof v1 && memcmp(buf, v1, sizeof v1) == 0, "reopen: k1 value byte-exact");

    memset(buf, 0xAA, sizeof buf);
    check(cdbs_kv_get(s2, k2, sizeof k2, buf, sizeof buf, &out_len) == CDBS_OK,
          "reopen: get k2 OK");
    check(out_len == sizeof v2 && memcmp(buf, v2, sizeof v2) == 0, "reopen: k2 value byte-exact");

    /* A write on the reopened handle updates the rehydrated entry (not a stray
     * duplicate): replace k1, reopen again, and confirm the new value + count. */
    check(cdbs_kv_put(s2, k1, sizeof k1, v3, sizeof v3) == CDBS_OK, "reopen: replace k1 OK");
    check(cdbs_store_close(s2) == CDBS_OK, "reopen: close second handle OK");

    check(cdbs_store_open(&s3, base, "tenant_a") == CDBS_OK && s3 != NULL, "reopen: third open OK");
    check(cdbs_kv_count(s3, &count) == CDBS_OK && count == 2u,
          "reopen: still 2 keys after replace (no duplicate entry)");
    memset(buf, 0xAA, sizeof buf);
    check(cdbs_kv_get(s3, k1, sizeof k1, buf, sizeof buf, &out_len) == CDBS_OK,
          "reopen: get replaced k1 OK");
    check(out_len == sizeof v3 && memcmp(buf, v3, sizeof v3) == 0,
          "reopen: k1 holds the replaced value");
    cdbs_store_close(s3);
    rmtree(dir);
}

/* Returns 1 if key (k[0..klen)) appears in the handle's enumeration. */
static int enum_contains(const cdbs_store *s, const uint8_t *k, size_t klen)
{
    size_t count = 0, i;
    if (cdbs_kv_count(s, &count) != CDBS_OK)
        return 0;
    for (i = 0; i < count; i++) {
        uint8_t kb[CDBS_MAX_KEY_LEN];
        size_t klen_i = 0;
        if (cdbs_kv_key_at(s, i, kb, sizeof kb, &klen_i) != CDBS_OK)
            return 0;
        if (klen_i == klen && memcmp(kb, k, klen) == 0)
            return 1;
    }
    return 0;
}

/* Issue #24: keys that are not valid UTF-8 (0xFF 0xFE), a lone NUL, and a key
 * with an embedded NUL must survive the whole lifecycle -- put, get, enumerate,
 * close+reopen, cas, delete -- and reopen byte-exact. Before the fix the key was
 * stored as the document summary, which the core rejects unless it is valid UTF-8,
 * so the first put returned CDBS_E_NOMEM (a mislabelled CDB_E_INVALID_ARG) and
 * these checks go RED. The key now rides the body as binary field 2, so any bytes
 * round-trip. */
static void test_binary_keys_roundtrip(void)
{
    char dir[300];
    char base[320];
    cdbs_store *s = open_fresh(dir, sizeof dir, base, sizeof base);
    const uint8_t kbin[] = {0xFF, 0xFE};       /* the exact repro: invalid UTF-8 */
    const uint8_t knul[] = {0x00};             /* a lone NUL byte */
    const uint8_t kemb[] = {'a', 0x00, 'b'};   /* an embedded NUL */
    const uint8_t vA[] = {0x01, 0x02, 0x03};
    const uint8_t vB[] = {0x04};
    const uint8_t vC[] = {0xAA, 0xBB};
    const uint8_t vA2[] = {0x09, 0x08, 0x07, 0x06};
    cdbs_store *s2 = NULL;
    uint8_t buf[64];
    size_t out_len = 0;
    size_t count = 0;

    /* put: all three binary keys store (RED before #24: the first returns NOMEM). */
    check(cdbs_kv_put(s, kbin, sizeof kbin, vA, sizeof vA) == CDBS_OK,
          "bin: put a non-UTF-8 key (0xFF 0xFE) OK (RED before #24)");
    check(cdbs_kv_put(s, knul, sizeof knul, vB, sizeof vB) == CDBS_OK, "bin: put a NUL key OK");
    check(cdbs_kv_put(s, kemb, sizeof kemb, vC, sizeof vC) == CDBS_OK,
          "bin: put an embedded-NUL key OK");

    /* get: each reads back byte-exact on the live handle. */
    memset(buf, 0x5A, sizeof buf);
    check(cdbs_kv_get(s, kbin, sizeof kbin, buf, sizeof buf, &out_len) == CDBS_OK &&
              out_len == sizeof vA && memcmp(buf, vA, sizeof vA) == 0,
          "bin: get the non-UTF-8 key byte-exact");

    /* enumerate: every binary key is reported by key_at. */
    check(cdbs_kv_count(s, &count) == CDBS_OK && count == 3u, "bin: 3 keys enumerate");
    check(enum_contains(s, kbin, sizeof kbin), "bin: the non-UTF-8 key enumerates");
    check(enum_contains(s, knul, sizeof knul), "bin: the NUL key enumerates");
    check(enum_contains(s, kemb, sizeof kemb), "bin: the embedded-NUL key enumerates");

    /* close + reopen: binary keys rehydrate from the body (field 2) byte-exact. */
    check(cdbs_store_close(s) == CDBS_OK, "bin: close after writes OK");
    check(cdbs_store_open(&s2, base, "tenant_a") == CDBS_OK && s2 != NULL, "bin: reopen OK");
    check(cdbs_kv_count(s2, &count) == CDBS_OK && count == 3u, "bin: 3 keys after reopen");
    memset(buf, 0x5A, sizeof buf);
    check(cdbs_kv_get(s2, kbin, sizeof kbin, buf, sizeof buf, &out_len) == CDBS_OK &&
              out_len == sizeof vA && memcmp(buf, vA, sizeof vA) == 0,
          "bin: non-UTF-8 key reads back byte-exact after reopen");
    memset(buf, 0x5A, sizeof buf);
    check(cdbs_kv_get(s2, kemb, sizeof kemb, buf, sizeof buf, &out_len) == CDBS_OK &&
              out_len == sizeof vC && memcmp(buf, vC, sizeof vC) == 0,
          "bin: embedded-NUL key reads back byte-exact after reopen");

    /* cas: a binary key compare-and-swaps, and the new body keeps the key. */
    check(cdbs_kv_cas(s2, kbin, sizeof kbin, vA, sizeof vA, vA2, sizeof vA2) == CDBS_OK,
          "bin: cas on the non-UTF-8 key OK");
    memset(buf, 0x5A, sizeof buf);
    check(cdbs_kv_get(s2, kbin, sizeof kbin, buf, sizeof buf, &out_len) == CDBS_OK &&
              out_len == sizeof vA2 && memcmp(buf, vA2, sizeof vA2) == 0,
          "bin: non-UTF-8 key holds the swapped value");

    /* delete: a binary key deletes and stops enumerating/getting, and that
     * persists across another reopen. */
    check(cdbs_kv_del(s2, knul, sizeof knul) == CDBS_OK, "bin: delete the NUL key OK");
    check(cdbs_kv_count(s2, &count) == CDBS_OK && count == 2u, "bin: 2 keys after delete");
    check(cdbs_kv_get(s2, knul, sizeof knul, buf, sizeof buf, &out_len) == CDBS_E_NOT_FOUND,
          "bin: the deleted NUL key is gone");
    check(cdbs_store_close(s2) == CDBS_OK, "bin: close after cas/delete OK");

    s2 = NULL;
    check(cdbs_store_open(&s2, base, "tenant_a") == CDBS_OK && s2 != NULL, "bin: reopen after delete OK");
    check(cdbs_kv_count(s2, &count) == CDBS_OK && count == 2u, "bin: delete persisted (2 keys)");
    check(enum_contains(s2, kbin, sizeof kbin), "bin: non-UTF-8 key survives the reopen");
    check(enum_contains(s2, kemb, sizeof kemb), "bin: embedded-NUL key survives the reopen");
    check(!enum_contains(s2, knul, sizeof knul), "bin: the deleted NUL key stays gone");
    cdbs_store_close(s2);
    rmtree(dir);
}

/* ----------------------------------------- compare-and-swap across processes */

static cdbs_status cas_retry(cdbs_store *s, const char *key, const char *from, const char *to)
{
    return cdbs_kv_cas(s, (const uint8_t *)key, strlen(key), (const uint8_t *)from, strlen(from),
                       (const uint8_t *)to, strlen(to));
}

/* This handle knows only "1". Another process swaps "1" for "2" and closes; a
 * swap from "1" must then lose. Deterministic: the processes take turns. */
static void test_cas_sees_other_process(void)
{
    char dir[256], base[512];
    uint8_t buf[32];
    size_t len = 0;
    int status = -1, tries;
    pid_t pid;
    cdbs_status rc = CDBS_E_AGAIN;
    cdbs_store *s = open_fresh(dir, sizeof dir, base, sizeof base);

    check(cdbs_kv_put(s, (const uint8_t *)"k", 1u, (const uint8_t *)"1", 1u) == CDBS_OK, "2proc: put");
    /* Another process sees a new key only once it is in the archive. */
    cdbs_store_close(s);
    s = NULL;
    check(cdbs_store_open(&s, base, "tenant_a") == CDBS_OK && s != NULL, "2proc: reopen");
    if (s == NULL)
        return;
    fflush(NULL);
    pid = fork();
    if (pid == 0) {
        cdbs_store *o = NULL;
        rc = cdbs_store_open(&o, base, "tenant_a");
        for (tries = 0; rc == CDBS_OK && tries < 200; tries++) {
            rc = cas_retry(o, "k", "1", "2");
            if (rc != CDBS_E_AGAIN)
                break;
            rc = CDBS_OK;
        }
        if (o != NULL)
            cdbs_store_close(o);
        _exit(rc == CDBS_OK && tries < 200 ? 0 : 1);
    }
    check(pid > 0 && waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0,
          "2proc: the other process swapped 1 -> 2");

    check(cas_retry(s, "k", "1", "3") == CDBS_E_AGAIN, "2proc: a swap from the replaced value is E_AGAIN");
    check(cdbs_kv_get(s, (const uint8_t *)"k", 1u, buf, sizeof buf, &len) == CDBS_OK && len == 1u &&
              buf[0] == '2',
          "2proc: the other process's value is still there");
    check(cas_retry(s, "k", "2", "3") == CDBS_OK, "2proc: the handle still works after a lost swap");
    cdbs_store_close(s);
    rmtree(dir);
}

/* Several processes count in one key at once: every swap reported OK must be in
 * the total. */
static void test_cas_no_lost_update(void)
{
    enum { PROCS = 3, SECONDS = 4, EACH = 150 };
    char dir[256], base[512];
    uint8_t buf[32] = { 0 };
    size_t len = 0;
    int fds[2], w, ok, sum = 0, got = 0;
    cdbs_store *s = open_fresh(dir, sizeof dir, base, sizeof base);

    check(cdbs_kv_put(s, (const uint8_t *)"n", 1u, (const uint8_t *)"0", 1u) == CDBS_OK, "count: put");
    cdbs_store_close(s);
    if (pipe(fds) != 0) {
        check(0, "count: pipe");
        return;
    }
    fflush(NULL);
    for (w = 0; w < PROCS; w++) {
        if (fork() == 0) {
            cdbs_store *o = NULL;
            time_t end = time(NULL) + SECONDS;
            ok = 0;
            if (cdbs_store_open(&o, base, "tenant_a") == CDBS_OK) {
                while (ok < EACH && time(NULL) < end) {
                    char from[32], to[32];
                    size_t n = 0;
                    if (cdbs_kv_get(o, (const uint8_t *)"n", 1u, (uint8_t *)from, sizeof from - 1u, &n) !=
                        CDBS_OK)
                        continue;
                    from[n] = '\0';
                    snprintf(to, sizeof to, "%d", atoi(from) + 1);
                    if (cas_retry(o, "n", from, to) == CDBS_OK)
                        ok++;
                }
                cdbs_store_close(o);
            }
            _exit(write(fds[1], &ok, sizeof ok) == (ssize_t)sizeof ok ? 0 : 1);
        }
    }
    close(fds[1]);
    while (wait(NULL) > 0)
        ;
    while (read(fds[0], &ok, sizeof ok) == (ssize_t)sizeof ok) {
        sum += ok;
        got++;
    }
    close(fds[0]);
    s = NULL;
    check(got == PROCS && sum > 0, "count: every process reported, and some swaps succeeded");
    check(cdbs_store_open(&s, base, "tenant_a") == CDBS_OK &&
              cdbs_kv_get(s, (const uint8_t *)"n", 1u, buf, sizeof buf - 1u, &len) == CDBS_OK,
          "count: read the total");
    printf("test_abi: %d swaps reported OK, value %s\n", sum, (const char *)buf);
    check(atoi((const char *)buf) == sum, "count: no successful swap was lost");
    if (s != NULL)
        cdbs_store_close(s);
    rmtree(dir);
}

/* Issue #19: the read-only inspection surface (ABI 0.5). Creates two document
 * pools (two namespaces on one db file), then enumerates them with
 * cdbs_catalog_next and scans their rows with cdbs_row_scan_next, plus the error
 * branches. Serve-only; the relational model + the UNSUPPORTED/SECURITY branches
 * are covered by the core-linked test_read.c. */
static void test_catalog_and_row_scan(void)
{
    char dir[300], base[320];
    cdbs_store *s = open_fresh(dir, sizeof dir, base, sizeof base); /* ns "tenant_a" */
    const uint8_t k1[] = {'a', '1'}, v1[] = {0x10, 0x11, 0x12};
    const uint8_t k2[] = {'a', '2'}, v2[] = {0x20};
    const uint8_t kb[] = {'b', '1'}, vb[] = {0x30, 0x31};
    cdbs_store *sb = NULL, *s2 = NULL;
    cdbs_collection col;
    int done = 0;
    uint64_t after, sid_a = 0, sid_b = 0, eid = 0;
    int found_a = 0, found_b = 0, ncols = 0, rdone = 0, rows;
    uint8_t rb[CDBS_MAX_ROW_LEN];
    size_t rl = 0;

    check(cdbs_kv_put(s, k1, sizeof k1, v1, sizeof v1) == CDBS_OK, "cat: put a1");
    check(cdbs_kv_put(s, k2, sizeof k2, v2, sizeof v2) == CDBS_OK, "cat: put a2");
    check(cdbs_store_close(s) == CDBS_OK, "cat: close tenant_a");

    check(cdbs_store_open(&sb, base, "tenant_b") == CDBS_OK && sb != NULL, "cat: open tenant_b");
    check(cdbs_kv_put(sb, kb, sizeof kb, vb, sizeof vb) == CDBS_OK, "cat: put b1");
    check(cdbs_store_close(sb) == CDBS_OK, "cat: close tenant_b");

    check(cdbs_store_open(&s2, base, "tenant_a") == CDBS_OK && s2 != NULL, "cat: reopen tenant_a");

    /* Enumerate: both document pools, ascending store id, no duplicates. */
    after = 0;
    for (;;) {
        cdbs_status rc = cdbs_catalog_next(s2, after, &col, &done);
        check(rc == CDBS_OK, "cat: catalog_next OK");
        if (rc != CDBS_OK || done)
            break;
        check(col.store_id > after, "cat: store id strictly ascends");
        check(col.model == (uint32_t)CDBS_MODEL_DOCUMENT, "cat: model is DOCUMENT");
        if (col.name_len == 8u && memcmp(col.name, "tenant_a", 8) == 0) {
            found_a = 1;
            sid_a = col.store_id;
        }
        if (col.name_len == 8u && memcmp(col.name, "tenant_b", 8) == 0) {
            found_b = 1;
            sid_b = col.store_id;
        }
        after = col.store_id;
        if (++ncols > 64) {
            check(0, "cat: enumeration did not terminate");
            break;
        }
    }
    check(done == 1, "cat: enumeration terminates with done");
    check(found_a && found_b, "cat: both collections enumerated");
    check(ncols == 2, "cat: exactly two collections");
    check(sid_a != sid_b, "cat: distinct store ids");

    /* Row scan tenant_a: two rows (the two KV values); cursor terminates. */
    rows = 0;
    after = 0;
    for (;;) {
        cdbs_status rc = cdbs_row_scan_next(s2, sid_a, after, &eid, rb, sizeof rb, &rl, &rdone);
        check(rc == CDBS_OK, "cat: row_scan_next tenant_a OK");
        if (rc != CDBS_OK || rdone)
            break;
        check(eid > after, "cat: entry id ascends");
        check(rl > 0, "cat: row has bytes");
        after = eid;
        if (++rows > 64) {
            check(0, "cat: row scan did not terminate");
            break;
        }
    }
    check(rows == 2, "cat: tenant_a has two rows");

    /* tenant_b: one row. */
    rows = 0;
    after = 0;
    for (;;) {
        cdbs_status rc = cdbs_row_scan_next(s2, sid_b, after, &eid, rb, sizeof rb, &rl, &rdone);
        if (rc != CDBS_OK || rdone)
            break;
        after = eid;
        if (++rows > 64)
            break;
    }
    check(rows == 1, "cat: tenant_b has one row");

    /* Error branches. */
    check(cdbs_row_scan_next(s2, 0xDEADBEEFu, 0, &eid, rb, sizeof rb, &rl, &rdone) == CDBS_E_NOT_FOUND,
          "cat: scan of a nonexistent store is NOT_FOUND");
    check(cdbs_row_scan_next(s2, sid_a, 0, &eid, rb, CDBS_MAX_ROW_LEN + 1u, &rl, &rdone) ==
              CDBS_E_TOO_LARGE,
          "cat: cap over the row bound is TOO_LARGE");
    check(cdbs_catalog_next(NULL, 0, &col, &done) == CDBS_E_INVALID_ARG, "cat: catalog_next NULL handle");
    check(cdbs_catalog_next(s2, 0, NULL, &done) == CDBS_E_INVALID_ARG, "cat: catalog_next NULL out");
    check(cdbs_row_scan_next(s2, sid_a, 0, NULL, rb, sizeof rb, &rl, &rdone) == CDBS_E_INVALID_ARG,
          "cat: row_scan NULL entry_id");

    cdbs_store_close(s2);
    rmtree(dir);
}

int main(void)
{
    printf("test_abi: ABI version %u.%u\n", CDBS_ABI_VERSION_MAJOR, CDBS_ABI_VERSION_MINOR);

    test_open_close_roundtrip();
    test_double_close_guarded();
    test_put_get_byte_exact();
    test_put_replaces_upsert();
    test_get_missing_key_not_found();
    test_null_args_rejected();
    test_oversize_length_rejected();
    test_overflow_probes_rejected();
    test_get_buffer_too_small();
    test_scan_count_and_key_at();
    test_delete_removes_key();
    test_cas_atomic_swap();
    test_cas_sees_other_process();
    test_cas_no_lost_update();
    test_reopen_persists_index();
    test_binary_keys_roundtrip();
    test_catalog_and_row_scan();
    test_partial_open_failure_no_leak();

    if (g_failures != 0) {
        fprintf(stderr, "test_abi: %d check(s) FAILED\n", g_failures);
        return 1;
    }
    printf("test_abi: PASS (all B0a C ABI checks)\n");
    return 0;
}
