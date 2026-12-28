/*
 * test_kv_migrate.c -- cdbs_store_migrate: copying a store that ABI 0.4 wrote
 * into the current layout.
 *
 * Includes the ABI source, with hooks on the calls that change files, to write
 * old stores with the core, to end the process at every step of a migration, and
 * to interfere in the middle of one.
 */
#define _XOPEN_SOURCE 700

#include <dirent.h>
#include <errno.h>
#include <ftw.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include "cdb_catalog.h"
#include "cdb_db.h"
#include "cdb_doc.h"
#include "cdb_table.h"

/* Called before each file-changing step of the ABI source. */
static unsigned g_step;
static unsigned g_exit_at;          /* end the process at this step; 0: never */
static void (*g_on_link)(void);     /* called once, just before the copy is published */
static void (*g_on_insert)(void);   /* called once, before the first row is written */
static int g_no_links;               /* 1: a file system without hard links */
static int g_drop_insert;           /* 1: pretend to write the next row */

static void step(void)
{
    if (++g_step == g_exit_at)
        _exit(9);
}

static void call_once(void (**fn)(void))
{
    void (*f)(void) = *fn;
    *fn = NULL;
    if (f != NULL)
        f();
}

static int hooked_link(const char *from, const char *to)
{
    call_once(&g_on_link);
    step();
    if (g_no_links) {
        errno = EPERM;
        return -1;
    }
    return link(from, to);
}

static cdb_status hooked_insert(cdb_db *db, uint64_t t, const void *row, size_t len, uint64_t *entry)
{
    call_once(&g_on_insert);
    if (g_drop_insert) {
        g_drop_insert = 0;
        return CDB_OK;
    }
    return cdb_table_insert(db, t, row, len, entry);
}

/* Another process creates the file just before this one does. */
static void (*g_on_open)(void);

static cdb_status hooked_open(cdb_db *db, const cdb_env *env, const char *base,
                              const cdb_db_config *cfg, const cdb_header *create)
{
    if (g_on_open != NULL) {
        call_once(&g_on_open);
        return CDB_E_EXISTS;
    }
    step();
    return cdb_db_open(db, env, base, cfg, create);
}

#define link hooked_link
#define cdb_db_open hooked_open
#define cdb_table_insert hooked_insert
#define cdb_tx_commit(db) (step(), (cdb_tx_commit)(db))
#define cdb_db_close(db) (step(), (cdb_db_close)(db))
#define unlink(p) (step(), (unlink)(p))
#define rmdir(p) (step(), (rmdir)(p))
#define mkdtemp(p) (step(), (mkdtemp)(p))
#include "../src/cdbs_abi.c"

static int g_failures = 0;
static char g_dir[] = "/tmp/cdbs_migrate_XXXXXX";
static char g_src[64], g_dst[64];

static void check(int cond, const char *what)
{
    if (!cond) {
        fprintf(stderr, "test_kv_migrate: FAIL: %s\n", what);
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

static void clear_dir(void)
{
    (void)nftw(g_dir, rm_entry, 8, FTW_DEPTH | FTW_PHYS);
    if (mkdir(g_dir, 0700) != 0)
        exit(2);
}

/* How many names in the test folder start with `prefix`. */
static int names(const char *prefix)
{
    DIR *d = opendir(g_dir);
    struct dirent *e;
    int n = 0;
    while (d != NULL && (e = readdir(d)) != NULL)
        n += strncmp(e->d_name, prefix, strlen(prefix)) == 0;
    if (d != NULL)
        closedir(d);
    return n;
}

/* ------------------------------------------------------------- old stores */

typedef struct old_store {
    cdbs_store *s; /* only its core database is used */
    uint64_t id;
} old_store;

static void old_open(old_store *o, const char *ns)
{
    cdb_header h;
    int found = 0;
    memset(&h, 0, sizeof h);
    h.order = CDB_ORDER_LITTLE;
    h.layout_flags = CDB_LAYOUT_ADDR64;
    h.default_page_log2 = CDBS_PAGE_LOG2;
    memset(h.db_id, 0x5D, sizeof h.db_id);
    if (store_new(&o->s, ns, CDBS_IDX_STAGE) != CDBS_OK ||
        cdb_db_open(&o->s->db, &o->s->env, g_src, &o->s->cfg, &h) != CDB_OK)
        exit(2);
    o->s->db_open = 1;
    if (cdb_db_find_store(&o->s->db, ns, strlen(ns), &o->id, &found) != CDB_OK ||
        (!found &&
         cdb_db_create_store(&o->s->db, ns, strlen(ns), CDB_MODEL_DOCUMENT, &o->id) != CDB_OK))
        exit(2);
}

/* Adds a document {field: value} as ABI 0.4 did for a key it did not know. */
static void old_add_field(old_store *o, const void *key, size_t klen, uint64_t field,
                          const void *val, size_t vlen)
{
    cdb_value_writer w;
    uint64_t entry = 0;
    cdb_value_writer_init(&w, o->s->enc_buf, o->s->enc_cap, CDB_ORDER_LITTLE, CDB_DECIMAL_COMPACT);
    cdb_value_begin_object(&w);
    cdb_value_field(&w, field);
    cdb_value_write_binary(&w, val, vlen);
    cdb_value_end_object(&w);
    if (w.error != CDB_OK || cdb_tx_begin(&o->s->db, CDB_DURABILITY_DEFAULT) != CDB_OK ||
        cdb_doc_insert(&o->s->db, o->id, key, klen, o->s->enc_buf, cdb_value_writer_len(&w),
                       &entry) != CDB_OK ||
        cdb_tx_commit(&o->s->db) != CDB_OK)
        exit(2);
}

static void old_add(old_store *o, const char *key, const char *val)
{
    old_add_field(o, key, strlen(key), 1u, val, strlen(val));
}

static void old_make(const char *const *pairs) /* key, value, ..., NULL */
{
    old_store o;
    clear_dir();
    old_open(&o, "kv");
    for (; *pairs != NULL; pairs += 2)
        old_add(&o, pairs[0], pairs[1]);
    store_free(o.s);
}

/* ------------------------------------------------------------------ notes */

typedef struct notes {
    int n;
    struct {
        int kind;
        char name[64];
        size_t value_len;
        uint8_t sha[32];
        int readable;
    } at[16];
} notes;

static void take_note(void *ctx, const cdbs_migrate_note *n)
{
    notes *t = ctx;
    if (t->n < 16) {
        t->at[t->n].kind = n->kind;
        (void)snprintf(t->at[t->n].name, sizeof t->at[0].name, "%.*s", (int)n->name_len,
                       (const char *)n->name);
        t->at[t->n].value_len = n->value_len;
        memcpy(t->at[t->n].sha, n->value_sha256, 32u);
        t->at[t->n].readable = n->readable;
    }
    t->n++;
}

static cdbs_status migrate(unsigned flags, notes *t, size_t *copied)
{
    if (t != NULL)
        memset(t, 0, sizeof *t);
    return cdbs_store_migrate(g_src, g_dst, "kv", flags, t != NULL ? take_note : NULL, t, copied);
}

static int holds(cdbs_store *s, const void *key, size_t klen, const void *val, size_t vlen)
{
    static uint8_t buf[CDBS_MAX_VAL_LEN];
    size_t n = 0;
    return cdbs_kv_get(s, key, klen, buf, sizeof buf, &n) == CDBS_OK && n == vlen &&
           (n == 0 || memcmp(buf, val, n) == 0);
}

/* Whether the destination opens and holds exactly these pairs. */
static int dst_holds(const char *const *pairs)
{
    cdbs_store *s = NULL;
    size_t n = 0, want = 0;
    int ok = cdbs_store_open(&s, g_dst, "kv") == CDBS_OK;
    for (; ok && *pairs != NULL; pairs += 2, want++)
        ok = holds(s, pairs[0], strlen(pairs[0]), pairs[1], strlen(pairs[1]));
    ok = ok && cdbs_kv_count(s, &n) == CDBS_OK && n == want;
    if (s != NULL)
        cdbs_store_close(s);
    return ok;
}

static int dst_absent(void)
{
    return names("dst") == 0;
}

/* ------------------------------------------------------------------ tests */

static const char *const PLAIN[] = { "a", "one", "b", "", "c", "three", NULL };

/* More rows than one transaction takes, and the largest keys and values. */
static void test_copies_everything(void)
{
    enum { ROWS = 300 };
    static uint8_t big[CDBS_MAX_VAL_LEN], key[CDBS_MAX_KEY_LEN];
    char k[16];
    old_store o;
    cdbs_store *s = NULL;
    size_t copied = 0, n = 0;
    int i, same = 1;

    clear_dir();
    old_open(&o, "kv");
    for (i = 0; i < ROWS; i++) {
        (void)snprintf(k, sizeof k, "key-%d", i);
        old_add_field(&o, k, strlen(k), 1u, k, (size_t)i % strlen(k));
    }
    memset(key, 'K', sizeof key);
    for (i = 0; i < 20; i++) { /* more than CDBS_COPY_BYTES */
        memset(big, i, sizeof big);
        key[0] = (uint8_t)('a' + i);
        old_add_field(&o, key, sizeof key, 1u, big, sizeof big);
    }
    store_free(o.s);

    check(migrate(0u, NULL, &copied) == CDBS_OK && copied == ROWS + 20u, "all: migrate");
    check(names("dst") == 1, "all: the result is one file, and no temporary folder");
    check(cdbs_store_open(&s, g_dst, "kv") == CDBS_OK, "all: the copy opens");
    if (s == NULL)
        return;
    for (i = 0; i < ROWS; i++) {
        (void)snprintf(k, sizeof k, "key-%d", i);
        same &= holds(s, k, strlen(k), k, (size_t)i % strlen(k));
    }
    for (i = 0; i < 20; i++) {
        memset(big, i, sizeof big);
        key[0] = (uint8_t)('a' + i);
        same &= holds(s, key, sizeof key, big, sizeof big);
    }
    check(same && cdbs_kv_count(s, &n) == CDBS_OK && n == ROWS + 20u, "all: every pair is identical");
    check(cdbs_kv_put(s, (const uint8_t *)"new", 3u, (const uint8_t *)"v", 1u) == CDBS_OK,
          "all: the copy takes writes");
    cdbs_store_close(s);
}

static void test_empty_store(void)
{
    static const char *const none[] = { NULL };
    size_t copied = 9;
    old_make(none);
    check(migrate(0u, NULL, &copied) == CDBS_OK && copied == 0 && dst_holds(none),
          "empty: an empty store migrates");
}

static void test_source_unchanged(void)
{
    old_store o;
    migration m;
    old_make(PLAIN);
    check(migrate(0u, NULL, NULL) == CDBS_OK && dst_holds(PLAIN), "source: migrate");
    old_open(&o, "kv");
    memset(&m, 0, sizeof m);
    m.src = o.s;
    o.s->store_id = o.id;
    check(old_list_read(&m) == CDBS_OK && m.old.count == 3u, "source: still an old store, all there");
    free(m.old.items);
    store_free(o.s);
    check(migrate(0u, NULL, NULL) == CDBS_E_EXISTS && dst_holds(PLAIN),
          "source: a second migration leaves the copy alone");
}

static void test_duplicates(void)
{
    static const char *const pairs[] = { "k", "first", "a", "1", "k", "second!", "k", "", NULL };
    static const char *const kept[] = { "k", "first", "a", "1", NULL };
    uint8_t sha[32];
    size_t copied = 9;
    notes t;

    old_make(pairs);
    check(migrate(0u, &t, &copied) == CDBS_E_DUPLICATE_KEYS && copied == 0, "dup: it stops");
    check(dst_absent(), "dup: nothing was written");
    check(t.n == 3 && t.at[0].kind == CDBS_NOTE_DUPLICATE && strcmp(t.at[0].name, "k") == 0 &&
              t.at[0].value_len == 5u && t.at[0].readable && t.at[1].value_len == 7u &&
              !t.at[1].readable && t.at[2].value_len == 0u && !t.at[2].readable,
          "dup: every value of the key is noted, the readable one first");
    check(cdb_crypto_sha256((const uint8_t *)"second!", 7u, sha) == CDB_OK &&
              memcmp(sha, t.at[1].sha, 32u) == 0,
          "dup: with its digest");
    check(migrate(CDBS_MIGRATE_KEEP_READABLE, &t, &copied) == CDBS_OK && copied == 2u && t.n == 3,
          "dup: keeping the readable value copies, and still notes the others");
    check(dst_holds(kept), "dup: the copy has the value ABI 0.4 returned");
}

static void test_other_stores_named(void)
{
    old_store o;
    notes t;
    old_make(PLAIN);
    old_open(&o, "second");
    old_add(&o, "x", "y");
    store_free(o.s);
    check(migrate(0u, &t, NULL) == CDBS_OK && t.n == 1 && t.at[0].kind == CDBS_NOTE_OTHER_STORE &&
              strcmp(t.at[0].name, "second") == 0,
          "others: the store that is not copied is named, and only that");
}

static void test_refusals(void)
{
    static const char target[] = "keep me";
    char path[96], got[16] = "", longp[CDB_DB_PATH_MAX + 1];
    cdbs_store *s = NULL;
    old_store o;
    FILE *f;

    clear_dir();
    check(migrate(0u, NULL, NULL) == CDBS_E_NOT_FOUND && names("") == 2,
          "refuse: no source; none is created");
    old_make(PLAIN);
    check(cdbs_store_migrate(g_src, g_dst, "nope", 0u, NULL, NULL, NULL) == CDBS_E_NOT_FOUND,
          "refuse: no such namespace");
    check(cdbs_store_migrate(NULL, g_dst, "kv", 0u, NULL, NULL, NULL) == CDBS_E_INVALID_ARG &&
              cdbs_store_migrate(g_src, NULL, "kv", 0u, NULL, NULL, NULL) == CDBS_E_INVALID_ARG &&
              cdbs_store_migrate(g_src, g_dst, NULL, 0u, NULL, NULL, NULL) == CDBS_E_INVALID_ARG &&
              cdbs_store_migrate(g_src, g_dst, "", 0u, NULL, NULL, NULL) == CDBS_E_INVALID_ARG &&
              migrate(2u, NULL, NULL) == CDBS_E_INVALID_ARG,
          "refuse: bad arguments");
    memset(longp, 'x', sizeof longp - 1u);
    longp[sizeof longp - 1u] = '\0';
    check(cdbs_store_migrate(g_src, longp, "kv", 0u, NULL, NULL, NULL) == CDBS_E_TOO_LARGE,
          "refuse: a destination path that is too long");

    old_open(&o, "kv");
    check(migrate(0u, NULL, NULL) == CDBS_E_AGAIN, "refuse: the source is open elsewhere");
    store_free(o.s);

    old_open(&o, "kv");
    old_add_field(&o, "z", 1u, 2u, "v", 1u);
    store_free(o.s);
    check(migrate(0u, NULL, NULL) == CDBS_E_INVALID_ARG, "refuse: a document ABI 0.4 never wrote");
    check(dst_absent(), "refuse: no destination was made");

    old_make(PLAIN);
    check(cdbs_store_open(&s, g_src, "new") == CDBS_OK, "refuse: make a current store");
    cdbs_store_close(s);
    check(cdbs_store_migrate(g_src, g_dst, "new", 0u, NULL, NULL, NULL) == CDBS_E_INVALID_ARG,
          "refuse: a store in the current layout");

    (void)snprintf(path, sizeof path, "%s.cdbarch", g_dst);
    f = fopen(path, "w");
    if (f == NULL || fputs(target, f) < 0 || fclose(f) != 0)
        exit(2);
    check(migrate(0u, NULL, NULL) == CDBS_E_EXISTS, "refuse: something is at the destination");
    f = fopen(path, "r");
    if (f == NULL || fgets(got, sizeof got, f) == NULL || fclose(f) != 0)
        exit(2);
    check(strcmp(got, target) == 0, "refuse: and it is left alone");
}

static void write_source(void)
{
    old_store o;
    old_open(&o, "kv");
    old_add(&o, "late", "write");
    store_free(o.s);
}

/* The same, by a writer that stays: its write is not in the archive yet. */
static old_store g_stays;

static void write_source_and_stay(void)
{
    old_open(&g_stays, "kv");
    old_add(&g_stays, "late", "write");
}

/* Has the source open, and may write to it at any time. */
static void open_source_and_stay(void)
{
    old_open(&g_stays, "kv");
}

static void test_source_changes_meanwhile(void)
{
    old_make(PLAIN);
    g_on_insert = write_source;
    check(migrate(0u, NULL, NULL) == CDBS_E_AGAIN && dst_absent(),
          "change: a write to the source during the copy is noticed");
    check(migrate(0u, NULL, NULL) == CDBS_OK, "change: the next migration works");

    old_make(PLAIN);
    g_on_insert = write_source_and_stay;
    check(migrate(0u, NULL, NULL) == CDBS_E_AGAIN && dst_absent(),
          "change: also when the writer still has the source open");
    store_free(g_stays.s);

    old_make(PLAIN);
    g_on_insert = open_source_and_stay;
    check(migrate(0u, NULL, NULL) == CDBS_E_AGAIN && dst_absent(),
          "change: so is a program that opened the source and has yet to write");
    store_free(g_stays.s);
}

static void make_destination(void)
{
    cdbs_store *s = NULL;
    if (cdbs_store_open(&s, g_dst, "kv") != CDBS_OK ||
        cdbs_kv_put(s, (const uint8_t *)"mine", 4u, (const uint8_t *)"v", 1u) != CDBS_OK)
        exit(2);
    cdbs_store_close(s);
}

static void test_destination_appears_meanwhile(void)
{
    static const char *const theirs[] = { "mine", "v", NULL };
    old_make(PLAIN);
    g_on_link = make_destination;
    check(migrate(0u, NULL, NULL) == CDBS_E_EXISTS && dst_holds(theirs) && names("dst") == 1,
          "race: a store created at the destination meanwhile is not replaced");

    old_make(PLAIN);
    g_no_links = 1;
    check(migrate(0u, NULL, NULL) == CDBS_OK && dst_holds(PLAIN) && names("dst") == 1,
          "race: it also works without hard links");
    old_make(PLAIN);
    g_on_link = make_destination;
    check(migrate(0u, NULL, NULL) == CDBS_E_EXISTS && dst_holds(theirs),
          "race: and still sees a store that is already there");
    g_no_links = 0;
}

/* Two processes open a new store at once: the one that loses the creation uses
 * the winner's store. */
static void test_open_loses_creation(void)
{
    cdbs_store *s = NULL;
    clear_dir();
    g_on_open = make_destination;
    check(cdbs_store_open(&s, g_dst, "kv") == CDBS_OK && holds(s, "mine", 4u, "v", 1u),
          "open: losing the creation of a store opens the winner's");
    if (s != NULL)
        cdbs_store_close(s);
}

static void test_wrong_copy_is_noticed(void)
{
    old_make(PLAIN);
    g_drop_insert = 1;
    check(migrate(0u, NULL, NULL) == CDBS_E_INTERNAL && dst_absent(),
          "verify: a missing row is noticed, and nothing is left");
}

/* Ends the process at each step in turn. Whatever is at the destination must be
 * complete, and the source must still migrate. */
static void test_killed_at_every_step(void)
{
    unsigned at, killed = 0, published = 0;
    int ok = 1;
    for (at = 1; at < 200u && ok; at++) {
        int st = 0;
        pid_t pid;
        old_make(PLAIN);
        pid = fork();
        if (pid == 0) {
            g_step = 0;
            g_exit_at = at;
            _exit(migrate(0u, NULL, NULL) == CDBS_OK ? 0 : 1);
        }
        if (pid < 0 || waitpid(pid, &st, 0) != pid || !WIFEXITED(st))
            exit(2);
        if (WEXITSTATUS(st) != 9) {
            ok = WEXITSTATUS(st) == 0;
            break;
        }
        killed++;
        if (names("dst.cdb") > 0) {
            published++;
            ok = dst_holds(PLAIN) && migrate(0u, NULL, NULL) == CDBS_E_EXISTS;
        } else {
            ok = migrate(0u, NULL, NULL) == CDBS_OK && dst_holds(PLAIN);
        }
    }
    if (!ok)
        fprintf(stderr, "test_kv_migrate: killed at step %u\n", at);
    check(ok, "kill: the destination is absent or complete, and the source still works");
    check(killed >= 8u && published >= 1u && published < killed, "kill: it covered the steps");
    printf("test_kv_migrate: killed at %u steps, %u after publishing\n", killed, published);
}

int main(void)
{
    if (mkdtemp(g_dir) == NULL)
        return 2;
    (void)snprintf(g_src, sizeof g_src, "%s/src", g_dir);
    (void)snprintf(g_dst, sizeof g_dst, "%s/dst", g_dir);
    test_copies_everything();
    test_empty_store();
    test_source_unchanged();
    test_duplicates();
    test_other_stores_named();
    test_refusals();
    test_source_changes_meanwhile();
    test_destination_appears_meanwhile();
    test_open_loses_creation();
    test_wrong_copy_is_noticed();
    test_killed_at_every_step();
    (void)nftw(g_dir, rm_entry, 8, FTW_DEPTH | FTW_PHYS);
    printf("test_kv_migrate: %s\n", g_failures == 0 ? "ok" : "FAILED");
    return g_failures == 0 ? 0 : 1;
}
