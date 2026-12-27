/*
 * test_cas_race.c -- cdbs_kv_cas must compare inside its transaction.
 *
 * The window between a compare made before the transaction and the
 * transaction's begin is too short for a stress test to hit reliably. So this
 * target compiles src/cdbs_abi.c with cdb_tx_begin renamed to
 * cdbs_test_tx_begin (see CMakeLists.txt): just before the begin, another
 * process swaps the same key and closes. The swap must then lose.
 */
#define _GNU_SOURCE

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#undef cdb_tx_begin /* renamed for src/cdbs_abi.c only */
#include "cdb_db.h"
#include "combolite_serve/cdbs_abi.h"

#if defined(__SANITIZE_THREAD__)
/* The child opens a store, which starts a thread, after fork(). */
const char *__tsan_default_options(void);
const char *__tsan_default_options(void) { return "die_after_fork=0"; }
#endif

static char g_base[512];
static int g_armed;
static int g_fired;
static int g_failures;

cdb_status cdbs_test_tx_begin(cdb_db *db, cdb_durability durability);

static void check(int cond, const char *what)
{
    if (!cond) {
        fprintf(stderr, "test_cas_race: FAIL: %s\n", what);
        g_failures++;
    }
}

static cdbs_status swap(cdbs_store *s, const char *from, const char *to)
{
    return cdbs_kv_cas(s, (const uint8_t *)"k", 1u, (const uint8_t *)from, strlen(from),
                       (const uint8_t *)to, strlen(to));
}

/* The other process: opens the store, swaps "1" for "2", closes. */
static int other_process_swaps(void)
{
    int status = -1;
    pid_t pid;

    fflush(NULL);
    pid = fork();
    if (pid == 0) {
        cdbs_store *o = NULL;
        cdbs_status rc = cdbs_store_open(&o, g_base, "tenant_a");
        int tries;
        if (rc == CDBS_OK) {
            rc = CDBS_E_AGAIN;
            for (tries = 0; rc == CDBS_E_AGAIN && tries < 200; tries++)
                rc = swap(o, "1", "2");
            if (cdbs_store_close(o) != CDBS_OK)
                rc = CDBS_E_NOMEM;
        }
        _exit(rc == CDBS_OK ? 0 : 1);
    }
    return pid > 0 && waitpid(pid, &status, 0) == pid && WIFEXITED(status) &&
           WEXITSTATUS(status) == 0;
}

cdb_status cdbs_test_tx_begin(cdb_db *db, cdb_durability durability)
{
    if (g_armed) {
        g_armed = 0;
        g_fired = 1;
        check(other_process_swaps(), "the other process swapped 1 -> 2");
    }
    return cdb_tx_begin(db, durability);
}

int main(void)
{
    char dir[] = "/tmp/cdbs_cas_race_XXXXXX";
    char cmd[600];
    uint8_t buf[8] = { 0 };
    size_t len = 0;
    cdbs_store *s = NULL;

    if (mkdtemp(dir) == NULL)
        return 1;
    snprintf(g_base, sizeof g_base, "%s/db", dir);
    check(cdbs_store_open(&s, g_base, "tenant_a") == CDBS_OK && s != NULL, "open");
    if (s == NULL)
        return 1;
    check(cdbs_kv_put(s, (const uint8_t *)"k", 1u, (const uint8_t *)"1", 1u) == CDBS_OK, "put");
    /* Another process sees a new key only once it is in the archive. */
    check(cdbs_store_close(s) == CDBS_OK, "close");
    s = NULL;
    check(cdbs_store_open(&s, g_base, "tenant_a") == CDBS_OK && s != NULL, "reopen");
    if (s == NULL)
        return 1;

    g_armed = 1;
    check(swap(s, "1", "3") == CDBS_E_AGAIN, "a swap from the replaced value is E_AGAIN");
    check(g_fired, "the other process ran before the transaction began");
    check(cdbs_kv_get(s, (const uint8_t *)"k", 1u, buf, sizeof buf, &len) == CDBS_OK && len == 1u &&
              buf[0] == '2',
          "the other process's value is still there");
    check(swap(s, "2", "3") == CDBS_OK, "the handle still works after a lost swap");
    check(cdbs_store_close(s) == CDBS_OK, "last close");

    snprintf(cmd, sizeof cmd, "rm -rf '%s'", dir);
    if (system(cmd) != 0)
        fprintf(stderr, "test_cas_race: could not remove %s\n", dir);
    printf("test_cas_race: %s\n", g_failures == 0 ? "ok" : "FAILED");
    return g_failures == 0 ? 0 : 1;
}
