/*
 * test_kv_shared.c -- one store used through several handles and processes.
 *
 * Regression tests for serve#25 (two handles adding the same new key stored it
 * twice, and one acknowledged write was lost) and serve#24 (keys that are not
 * valid UTF-8). Uses only the public ABI. Handles in one process behave like
 * handles in two: each has its own journal and view of the store.
 */
#define _XOPEN_SOURCE 700

#include <ftw.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#include "combolite_serve/cdbs_abi.h"

#if defined(__SANITIZE_THREAD__)
/* The children open a store, which starts a thread, after fork(). */
const char *__tsan_default_options(void);
const char *__tsan_default_options(void) { return "die_after_fork=0"; }
#endif

static int g_failures = 0;
static char g_dir[256];
static char g_base[300];

static void check(int cond, const char *what)
{
    if (!cond) {
        fprintf(stderr, "test_kv_shared: FAIL: %s\n", what);
        g_failures++;
    }
}

static int rm_entry(const char *path, const struct stat *sb, int type, struct FTW *ftw)
{
    (void)sb;
    (void)type;
    (void)ftw;
    return remove(path);
}

static void fresh_dir(void)
{
    const char *tmp = getenv("TMPDIR");
    (void)snprintf(g_dir, sizeof g_dir, "%s/cdbs_shared_XXXXXX",
                   tmp != NULL && tmp[0] != '\0' ? tmp : "/tmp");
    if (mkdtemp(g_dir) == NULL) {
        fprintf(stderr, "test_kv_shared: FATAL: mkdtemp failed\n");
        exit(2);
    }
    (void)snprintf(g_base, sizeof g_base, "%s/db", g_dir);
}

static void remove_dir(void)
{
    if (nftw(g_dir, rm_entry, 8, FTW_DEPTH | FTW_PHYS) != 0)
        fprintf(stderr, "test_kv_shared: warning: could not fully remove %s\n", g_dir);
}

static cdbs_store *must_open(void)
{
    cdbs_store *s = NULL;
    if (cdbs_store_open(&s, g_base, "tenant_a") != CDBS_OK || s == NULL) {
        fprintf(stderr, "test_kv_shared: FATAL: open failed\n");
        exit(2);
    }
    return s;
}

static cdbs_status put(cdbs_store *s, const char *key, const char *val)
{
    return cdbs_kv_put(s, (const uint8_t *)key, strlen(key), (const uint8_t *)val, strlen(val));
}

static cdbs_status del(cdbs_store *s, const char *key)
{
    return cdbs_kv_del(s, (const uint8_t *)key, strlen(key));
}

static int holds(cdbs_store *s, const char *key, const char *val)
{
    uint8_t buf[64];
    size_t n = 0;
    return cdbs_kv_get(s, (const uint8_t *)key, strlen(key), buf, sizeof buf, &n) == CDBS_OK &&
           n == strlen(val) && memcmp(buf, val, n) == 0;
}

static int absent(cdbs_store *s, const char *key)
{
    uint8_t buf[64];
    size_t n = 0;
    return cdbs_kv_get(s, (const uint8_t *)key, strlen(key), buf, sizeof buf, &n) ==
           CDBS_E_NOT_FOUND;
}

static size_t count_of(cdbs_store *s)
{
    size_t n = SIZE_MAX;
    return cdbs_kv_count(s, &n) == CDBS_OK ? n : SIZE_MAX;
}

/* serve#25, two open handles: both add the same new key. */
static void test_two_handles_add_same_key(void)
{
    cdbs_store *a, *b;

    fresh_dir();
    a = must_open();
    b = must_open();
    check(put(a, "k", "A") == CDBS_OK, "handles: A adds the key");
    check(put(b, "k", "B") == CDBS_OK, "handles: B puts the same key");
    check(cdbs_store_close(b) == CDBS_OK, "handles: close B");
    check(cdbs_store_close(a) == CDBS_OK, "handles: close A");

    a = must_open();
    check(count_of(a) == 1u, "handles: the key is stored once");
    check(holds(a, "k", "B"), "handles: the later put wins");
    check(del(a, "k") == CDBS_OK, "handles: delete it");
    check(absent(a, "k") && count_of(a) == 0u, "handles: deleting it leaves no second copy");
    cdbs_store_close(a);
    remove_dir();
}

/* A handle that was open before another added a key must still replace and delete
 * that key, although its own reads may not show it yet (see cdbs_kv_get). */
static void test_stale_handle_sees_new_key(void)
{
    cdbs_store *a, *b;

    fresh_dir();
    a = must_open();
    b = must_open();
    check(put(b, "x", "1") == CDBS_OK && put(b, "y", "1") == CDBS_OK, "stale: B adds two keys");
    check(cdbs_store_close(b) == CDBS_OK, "stale: close B");
    check(put(a, "x", "2") == CDBS_OK, "stale: A replaces B's key");
    check(holds(a, "x", "2"), "stale: A reads its own value");
    check(del(a, "y") == CDBS_OK, "stale: A deletes B's other key");
    check(count_of(a) == 1u, "stale: one key is left");
    cdbs_store_close(a);
    a = must_open();
    check(count_of(a) == 1u && holds(a, "x", "2") && absent(a, "y"), "stale: the same after reopen");
    cdbs_store_close(a);
    remove_dir();
}

/* A write must never act on a stale "not found": B still has the key in its
 * own journal when A deletes it, and when A compares and swaps it. */
static void test_writes_see_live_peer(void)
{
    cdbs_store *a, *b;
    cdbs_status rc = CDBS_E_AGAIN;
    int tries;

    fresh_dir();
    a = must_open();
    b = must_open();
    check(put(b, "d", "1") == CDBS_OK && put(b, "c", "1") == CDBS_OK, "peer: B adds two keys");
    check(del(a, "d") == CDBS_OK, "peer: A deletes a key B has just added");
    for (tries = 0; rc == CDBS_E_AGAIN && tries < 100; tries++)
        rc = cdbs_kv_cas(a, (const uint8_t *)"c", 1u, (const uint8_t *)"1", 1u, (const uint8_t *)"2", 1u);
    check(rc == CDBS_OK, "peer: A swaps a key B has just added");
    check(del(a, "never") == CDBS_E_NOT_FOUND, "peer: deleting an absent key is still NOT_FOUND");
    cdbs_store_close(b);
    cdbs_store_close(a);
    a = must_open();
    check(absent(a, "d") && holds(a, "c", "2") && count_of(a) == 1u, "peer: the result after reopen");
    cdbs_store_close(a);
    remove_dir();
}

/* After a refresh, a handle that only reads sees what another process, still
 * open, had committed: new keys, new values and deletes. */
static void test_refresh_catches_up(void)
{
    enum { ROUNDS = 12 };
    char val[16], c = 0;
    int to_child[2], to_parent[2], i, status = -1;
    cdbs_store *s;
    pid_t pid;

    check(cdbs_store_refresh(NULL) == CDBS_E_INVALID_ARG, "refresh: NULL store rejected");
    fresh_dir();
    s = must_open();
    check(put(s, "gone", "1") == CDBS_OK, "refresh: put");
    check(cdbs_store_refresh(s) == CDBS_OK && holds(s, "gone", "1"),
          "refresh: works with no other handle open");
    if (pipe(to_child) != 0 || pipe(to_parent) != 0)
        exit(2);
    fflush(NULL);
    pid = fork();
    if (pid == 0) {
        cdbs_store *o = must_open(); /* s belongs to the parent */
        int bad = 0;
        for (i = 0; i < ROUNDS; i++) {
            (void)snprintf(val, sizeof val, "%d", i);
            bad |= put(o, "n", val) != CDBS_OK;
            if (i == 1)
                bad |= del(o, "gone") != CDBS_OK;
            bad |= write(to_parent[1], "w", 1u) != 1 || read(to_child[0], &c, 1u) != 1;
        }
        bad |= cdbs_store_close(o) != CDBS_OK;
        _exit(bad);
    }
    for (i = 0; i < ROUNDS; i++) {
        (void)snprintf(val, sizeof val, "%d", i);
        if (read(to_parent[0], &c, 1u) != 1)
            break;
        check(cdbs_store_refresh(s) == CDBS_OK, "refresh: OK while the writer is open");
        check(holds(s, "n", val), "refresh: the newest value is there");
        check(i == 0 ? holds(s, "gone", "1") : absent(s, "gone"), "refresh: the delete is there");
        check(write(to_child[1], "r", 1u) == 1, "refresh: tell the writer");
    }
    check(i == ROUNDS, "refresh: every round ran");
    check(pid > 0 && waitpid(pid, &status, 0) == pid && WIFEXITED(status) &&
              WEXITSTATUS(status) == 0,
          "refresh: the writer succeeded");
    check(count_of(s) == 1u, "refresh: one key is left");
    cdbs_store_close(s);
    for (i = 0; i < 2; i++) {
        close(to_child[i]);
        close(to_parent[i]);
    }
    remove_dir();
}

/* Processes add the same SHARED keys and their own keys at once. Every key must
 * exist exactly once, holding a value that some process stored last. */
static void test_processes_add_same_keys(void)
{
    enum { PROCS = 3, SHARED = 12, OWN = 6 };
    char key[32], val[32];
    int w, i, status, ok = 1, seen[SHARED] = { 0 };
    cdbs_store *s;
    size_t n, c;

    fresh_dir();
    s = must_open();
    cdbs_store_close(s);
    fflush(NULL);
    for (w = 0; w < PROCS; w++) {
        if (fork() == 0) {
            int bad = 0;
            s = must_open();
            for (i = 0; i < SHARED; i++) {
                (void)snprintf(key, sizeof key, "shared%d", i);
                (void)snprintf(val, sizeof val, "w%d", w);
                bad |= put(s, key, val) != CDBS_OK;
                if (i < OWN) {
                    (void)snprintf(key, sizeof key, "own%d.%d", w, i);
                    bad |= put(s, key, val) != CDBS_OK;
                }
            }
            bad |= cdbs_store_close(s) != CDBS_OK;
            _exit(bad);
        }
    }
    for (w = 0; w < PROCS; w++)
        if (wait(&status) < 0 || !WIFEXITED(status) || WEXITSTATUS(status) != 0)
            ok = 0;
    check(ok, "processes: every put and close succeeded");

    s = must_open();
    c = count_of(s);
    check(c == (size_t)(SHARED + PROCS * OWN), "processes: every key is stored exactly once");
    for (n = 0; n < c && c != SIZE_MAX; n++) {
        size_t klen = 0;
        memset(key, 0, sizeof key);
        check(cdbs_kv_key_at(s, n, (uint8_t *)key, sizeof key - 1u, &klen) == CDBS_OK,
              "processes: key_at");
        if (sscanf(key, "shared%d", &i) == 1 && i >= 0 && i < SHARED)
            seen[i]++;
    }
    for (i = 0; i < SHARED; i++) {
        (void)snprintf(key, sizeof key, "shared%d", i);
        check(seen[i] == 1, "processes: a shared key is listed once");
        check(holds(s, key, "w0") || holds(s, key, "w1") || holds(s, key, "w2"),
              "processes: a shared key holds a stored value");
    }
    for (w = 0; w < PROCS; w++)
        for (i = 0; i < OWN; i++) {
            (void)snprintf(key, sizeof key, "own%d.%d", w, i);
            (void)snprintf(val, sizeof val, "w%d", w);
            check(holds(s, key, val), "processes: a process's own key is kept");
        }
    cdbs_store_close(s);
    remove_dir();
}

/* serve#24: a key is any 1 to CDBS_MAX_KEY_LEN bytes, stored exactly. */
static void test_any_key_bytes(void)
{
    static const size_t lens[] = { 1u, 247u, 248u, 494u, 495u, CDBS_MAX_KEY_LEN };
    static const uint8_t fills[] = { 0x00u, 0xFFu, 0x80u, 'a' };
    uint8_t *val = malloc(CDBS_MAX_VAL_LEN);
    uint8_t *got = malloc(CDBS_MAX_VAL_LEN);
    uint8_t key[CDBS_MAX_KEY_LEN], v[2], buf[2];
    size_t i, f, n = 0, stored = 0;
    int pass;
    cdbs_store *s;

    if (val == NULL || got == NULL)
        exit(2);
    fresh_dir();
    s = must_open();
    for (pass = 0; pass < 2; pass++) {
        for (f = 0; f < sizeof fills; f++)
            for (i = 0; i < sizeof lens / sizeof lens[0]; i++) {
                memset(key, fills[f], lens[i]);
                v[0] = (uint8_t)f;
                v[1] = (uint8_t)i;
                if (pass == 0) {
                    check(cdbs_kv_put(s, key, lens[i], v, 2u) == CDBS_OK, "bytes: put");
                    stored++;
                }
                check(cdbs_kv_get(s, key, lens[i], buf, 2u, &n) == CDBS_OK && n == 2u &&
                          memcmp(buf, v, 2u) == 0,
                      "bytes: get returns the value of exactly this key");
            }
        check(count_of(s) == stored, "bytes: every key is distinct");
        cdbs_store_close(s);
        s = must_open();
    }
    /* The largest key with the largest value. */
    memset(key, 0, sizeof key);
    for (i = 0; i < CDBS_MAX_VAL_LEN; i++)
        val[i] = (uint8_t)(i * 7u);
    check(cdbs_kv_put(s, key, sizeof key, val, CDBS_MAX_VAL_LEN) == CDBS_OK, "bytes: largest pair");
    check(cdbs_kv_get(s, key, sizeof key, got, CDBS_MAX_VAL_LEN, &n) == CDBS_OK &&
              n == CDBS_MAX_VAL_LEN && memcmp(got, val, n) == 0,
          "bytes: largest pair read back");
    cdbs_store_close(s);
    remove_dir();
    free(got);
    free(val);
}

int main(void)
{
    test_two_handles_add_same_key();
    test_stale_handle_sees_new_key();
    test_writes_see_live_peer();
    test_refresh_catches_up();
    test_processes_add_same_keys();
    test_any_key_bytes();
    if (g_failures != 0) {
        fprintf(stderr, "test_kv_shared: %d check(s) FAILED\n", g_failures);
        return 1;
    }
    printf("test_kv_shared: ok\n");
    return 0;
}
