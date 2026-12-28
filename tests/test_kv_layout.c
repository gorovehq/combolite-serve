/*
 * test_kv_layout.c -- what cdbs_store_open and cdbs_kv_get do with stores that
 * the current ABI did not write, or that are damaged.
 *
 * Includes the ABI source, to reach the handle's core database and write such
 * stores with it.
 */
#define _XOPEN_SOURCE 700

#include "../src/cdbs_abi.c"

#include <ftw.h>
#include <stdio.h>
#include <sys/stat.h>

static int g_failures = 0;
static char g_dir[] = "/tmp/cdbs_layout_XXXXXX";
static char g_base[64];

static void check(int cond, const char *what)
{
    if (!cond) {
        fprintf(stderr, "test_kv_layout: FAIL: %s\n", what);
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

static cdbs_store *must_open(const char *ns)
{
    cdbs_store *s = NULL;
    if (cdbs_store_open(&s, g_base, ns) != CDBS_OK || s == NULL) {
        fprintf(stderr, "test_kv_layout: FATAL: open of %s failed\n", ns);
        exit(2);
    }
    return s;
}

/* One pair as ABI 0.4 stored it: a document {1: value} with the key as summary. */
static size_t old_body(uint8_t *buf, size_t cap)
{
    cdb_value_writer w;
    cdb_value_writer_init(&w, buf, cap, CDB_ORDER_LITTLE, CDB_DECIMAL_COMPACT);
    cdb_value_begin_object(&w);
    cdb_value_field(&w, 1u);
    cdb_value_write_binary(&w, "old", 3u);
    cdb_value_end_object(&w);
    return w.error == CDB_OK ? cdb_value_writer_len(&w) : 0u;
}

static void test_old_store_refused(void)
{
    uint8_t body[64], got[64];
    char key[8];
    size_t len = old_body(body, sizeof body), n = 0, klen = 0;
    uint64_t id = 0, entry = 0;
    int found = 0;
    cdbs_store *s = must_open("other");
    cdbs_store *refused = (cdbs_store *)0x1;

    check(cdb_db_create_store(&s->db, "oldns", 5u, CDB_MODEL_DOCUMENT, &id) == CDB_OK &&
              cdb_tx_begin(&s->db, CDB_DURABILITY_DEFAULT) == CDB_OK &&
              cdb_doc_insert(&s->db, id, "k", 1u, body, len, &entry) == CDB_OK &&
              cdb_tx_commit(&s->db) == CDB_OK,
          "old: write a store as ABI 0.4 did");
    cdbs_store_close(s);

    check(cdbs_store_open(&refused, g_base, "oldns") == CDBS_E_OLD_LAYOUT,
          "old: opening it is CDBS_E_OLD_LAYOUT");
    check(refused == NULL, "old: no handle escapes");

    s = must_open("other"); /* another namespace in the same file still opens */
    check(cdb_db_find_store(&s->db, "oldns", 5u, &id, &found) == CDB_OK && found &&
              cdb_doc_get(&s->db, id, entry, 0u, got, sizeof got, &n, key, sizeof key, &klen, NULL) ==
                  CDB_OK &&
              n == len && memcmp(got, body, len) == 0 && klen == 1u && key[0] == 'k',
          "old: its data is untouched");
    cdbs_store_close(s);
}

static void test_foreign_table_refused(void)
{
    cdb_table_column col;
    cdb_table_def def;
    uint64_t id = 0;
    cdbs_store *s = must_open("other");
    cdbs_store *refused = NULL;

    memset(&col, 0, sizeof col);
    col.name = "digest";
    col.name_len = 6u;
    col.type = CDB_TYPE_BINARY;
    memset(&def, 0, sizeof def);
    def.columns = &col;
    def.ncolumns = 1u;
    check(cdb_table_create(&s->db, "theirs", 6u, &def, &id) == CDB_OK, "foreign: create a table");
    cdbs_store_close(s);
    check(cdbs_store_open(&refused, g_base, "theirs") == CDBS_E_INVALID_ARG && refused == NULL,
          "foreign: another application's table is refused");
}

/* A row whose stored key is not the one its digest was made from. */
static void test_wrong_key_is_an_error(void)
{
    const uint8_t key[] = { 'a' }, other[] = { 'b' }, v[] = { 1 };
    uint8_t buf[8] = { 0x5A };
    uint64_t entry = 0;
    size_t len = 0, i;
    cdb_value val;
    cdb_value_writer w;
    uint8_t digest[CDB_CRYPTO_HASH_SIZE];
    cdbs_store *s = must_open("damaged");

    check(cdbs_kv_put(s, key, 1u, v, 1u) == CDBS_OK, "damage: put");
    check(find_row(s, key, 1u, &entry, &val) == CDB_OK && cdb_crypto_sha256(key, 1u, digest) == CDB_OK,
          "damage: find the row");
    cdb_value_writer_init(&w, s->enc_buf, s->enc_cap, CDB_ORDER_LITTLE, CDB_DECIMAL_COMPACT);
    cdb_value_begin_object(&w);
    for (i = 0; i < COL_COUNT; i++) {
        cdb_value_field(&w, s->col[i]);
        if (i == COL_DIGEST)
            cdb_value_write_binary(&w, digest, sizeof digest);
        else
            cdb_value_write_binary(&w, i == COL_KEY ? other : v, 1u);
    }
    cdb_value_end_object(&w);
    check(cdb_tx_begin(&s->db, CDB_DURABILITY_DEFAULT) == CDB_OK &&
              cdb_table_replace(&s->db, s->store_id, entry, s->enc_buf, cdb_value_writer_len(&w)) ==
                  CDB_OK &&
              cdb_tx_commit(&s->db) == CDB_OK,
          "damage: give the row another key");
    check(cdbs_kv_get(s, key, 1u, buf, sizeof buf, &len) == CDBS_E_INTERNAL && buf[0] == 0x5A,
          "damage: get reports an error, not another key's value");
    check(cdbs_kv_put(s, key, 1u, v, 1u) == CDBS_E_INTERNAL, "damage: put does not overwrite it");
    check(cdbs_kv_del(s, key, 1u) == CDBS_E_INTERNAL, "damage: del does not remove it");
    cdbs_store_close(s);
}

int main(void)
{
    if (mkdtemp(g_dir) == NULL)
        return 2;
    (void)snprintf(g_base, sizeof g_base, "%s/db", g_dir);
    test_old_store_refused();
    test_foreign_table_refused();
    test_wrong_key_is_an_error();
    if (nftw(g_dir, rm_entry, 8, FTW_DEPTH | FTW_PHYS) != 0)
        fprintf(stderr, "test_kv_layout: warning: could not fully remove %s\n", g_dir);
    printf("test_kv_layout: %s\n", g_failures == 0 ? "ok" : "FAILED");
    return g_failures == 0 ? 0 : 1;
}
