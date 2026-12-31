/* Leak-gate test for the single-arena store handle (refactor_serve-store-arena) --
 * ctest, ASan+UBSan. Every fixed-size handle buffer + the key index + the namespace
 * now live in one malloc freed once at close; cdbs_debug_live_stores() counts the
 * live arenas. This drives that counter: it rises per open, returns to 0 once every
 * handle is closed. ASan+LeakSanitizer stays the authoritative leak oracle; this is
 * the cheap runtime guard the arena enables, exercised deterministically.
 *
 * House style (matches tests/test_abi.c): plain C, no framework, deterministic +
 * hermetic (private per-run temp dirs), fail-closed. Temp dirs are removed.
 *
 * red->green (ADR-0011 gate): build with -DCDBS_ARENA_CHAOS and one store is NOT
 * closed, so "live == 0 after closing all" FAILS -- proving the counter observes a
 * leaked (never-freed) arena. OFF (default) = green. Test-local; ABI untouched.
 */
#define _XOPEN_SOURCE 700

#include <ftw.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "combolite_serve/cdbs_abi.h"

#define N_STORES 3

static int g_failures = 0;

static void check(int cond, const char *what)
{
    if (!cond) {
        fprintf(stderr, "test_store_arena: FAIL: %s\n", what);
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

static void rmtree(const char *dir)
{
    if (nftw(dir, rm_entry, 8, FTW_DEPTH | FTW_PHYS) != 0)
        fprintf(stderr, "test_store_arena: warning: could not fully remove %s\n", dir);
}

int main(void)
{
    char dirs[N_STORES][256];
    cdbs_store *s[N_STORES];
    const char *tmp = getenv("TMPDIR");
    size_t base;
    int i;

    if (tmp == NULL || tmp[0] == '\0')
        tmp = "/tmp";

    fprintf(stderr, "test_store_arena: ABI version %u.%u\n", CDBS_ABI_VERSION_MAJOR,
            CDBS_ABI_VERSION_MINOR);

    base = cdbs_debug_live_stores(); /* whatever the process starts at (expected 0) */

    for (i = 0; i < N_STORES; i++) {
        char tmpl[256];
        char path[320];
        char *d;
        (void)snprintf(tmpl, sizeof tmpl, "%s/cdbs_arena_XXXXXX", tmp);
        d = mkdtemp(tmpl);
        if (d == NULL) {
            fprintf(stderr, "test_store_arena: FATAL: mkdtemp failed\n");
            return 2;
        }
        (void)snprintf(dirs[i], sizeof dirs[i], "%s", d);
        (void)snprintf(path, sizeof path, "%s/db", d);
        if (cdbs_store_open(&s[i], path, "tenant_a") != CDBS_OK || s[i] == NULL) {
            fprintf(stderr, "test_store_arena: FATAL: open %d failed\n", i);
            return 2;
        }
        check(cdbs_debug_live_stores() == base + (size_t)(i + 1), "one more live arena per open");
    }

    /* Close all but one normally; the chaos build leaks the last one. */
    for (i = 0; i < N_STORES - 1; i++)
        cdbs_store_close(s[i]);
#ifndef CDBS_ARENA_CHAOS
    cdbs_store_close(s[N_STORES - 1]);
#endif

    /* Every handle closed -> the live-arena count returns to where it started.
     * Under CDBS_ARENA_CHAOS the last store is still open, so this FAILS. */
    check(cdbs_debug_live_stores() == base, "live arenas back to baseline after closing all");

    for (i = 0; i < N_STORES; i++)
        rmtree(dirs[i]);

    if (g_failures != 0) {
        fprintf(stderr, "test_store_arena: %d FAILURE(S)\n", g_failures);
        return 1;
    }
    fprintf(stderr, "test_store_arena: PASS (single-arena handle; leak counter returns to 0)\n");
    return 0;
}
