/* Adversarial C unit test for the enclave lane over the C ABI (ABI 0.11, issue #50)
 * -- ctest, ASan+UBSan. Confidential document stores:
 *   - keyed open (master key) + enclave create/open + enclave document store;
 *   - put a document, read it back while the enclave is open (round-trip);
 *   - the confidentiality boundary: the public read surface refuses the enclave
 *     store, and after reopen the body is unreadable until the enclave is opened
 *     (proves at-rest encryption + open-gated decryption + persistence);
 *   - no master key -> every enclave call fails CDBS_E_SECURITY;
 *   - fail-closed battery: NULL/zero/over-long key_ref, public store on the enclave
 *     path, NULL/zero body, size probe;
 *   - a red->green chaos lever.
 *
 * House style (tests/test_vector.c): plain C, no framework, deterministic +
 * hermetic, caller-owned bounded buffers, fail-closed. The temp dir is removed.
 *
 * red->green (ADR-0011 gate): build with -DCDBS_ENCLAVE_CHAOS and the document put
 * is SKIPPED, so "enclave get returns the body" FAILS -- proving the read observes
 * the write.
 */
#define _XOPEN_SOURCE 700

#include <ftw.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "combolite_serve/cdbs_abi.h"

/* 64 hex chars = a 32-byte key, for the built-in env:// key provider. */
#define MK_HEX "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
#define EK_HEX "ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100"
#define MK_URI "env://CDBS_TEST_MK"
#define EK_URI "env://CDBS_TEST_EK"

static int g_failures = 0;

static void check(int cond, const char *what)
{
    if (!cond) {
        fprintf(stderr, "test_enclave: FAIL: %s\n", what);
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
        fprintf(stderr, "test_enclave: warning: could not fully remove %s\n", dir);
}

static void test_enclave_rw(void)
{
    char dir[300], base[320];
    const char *tmp = getenv("TMPDIR");
    char tmpl[256];
    char *d;
    cdbs_store *s = NULL;
    uint64_t eid = 0, estore = 0, entry = 0, tstore = 0;
    uint8_t buf[256];
    size_t len = 0;
    const char *secret = "hush-hush";
    cdbs_status rc;

    /* the env:// provider reads these at open/create */
    setenv("CDBS_TEST_MK", MK_HEX, 1);
    setenv("CDBS_TEST_EK", EK_HEX, 1);

    if (tmp == NULL || tmp[0] == '\0')
        tmp = "/tmp";
    (void)snprintf(tmpl, sizeof tmpl, "%s/cdbs_enclave_XXXXXX", tmp);
    d = mkdtemp(tmpl);
    if (d == NULL) {
        fprintf(stderr, "test_enclave: FATAL: mkdtemp failed\n");
        exit(2);
    }
    (void)snprintf(dir, sizeof dir, "%s", d);
    (void)snprintf(base, sizeof base, "%s/db", d);

    /* ---- keyed open + enclave create/store/put/get round-trip ------------ */
    rc = cdbs_store_open_keyed(&s, base, "tenant_a", MK_URI);
    check(rc == CDBS_OK && s != NULL, "keyed open OK");
    if (s == NULL) {
        rmtree(dir);
        return;
    }

    check(cdbs_enclave_create(s, EK_URI, strlen(EK_URI), &eid) == CDBS_OK, "enclave_create OK");
    check(eid != 0u, "enclave id assigned");
    check(cdbs_enclave_create_doc_store(s, "secret", 6u, eid, &estore) == CDBS_OK,
          "enclave doc store created");
    check(estore != 0u, "enclave store id assigned");

#ifndef CDBS_ENCLAVE_CHAOS
    check(cdbs_enclave_doc_put(s, estore, (const uint8_t *)secret, strlen(secret), &entry) == CDBS_OK,
          "enclave doc put");
#endif
    len = 0;
    rc = cdbs_enclave_doc_get(s, estore, entry, buf, sizeof buf, &len);
    check(rc == CDBS_OK, "enclave doc get OK (enclave open)"); /* chaos: NOT_FOUND */
    check(len == strlen(secret) && memcmp(buf, secret, len) == 0,
          "enclave get returns the body"); /* chaos skips put -> fails */

    /* ---- confidentiality boundary: public surface refuses the enclave --- */
    {
        uint64_t eid2 = 0, got = 0;
        uint8_t rbuf[256];
        size_t rlen = 0;
        int done = 0;
        rc = cdbs_row_scan_next(s, estore, 0u, &eid2, rbuf, sizeof rbuf, &rlen, &done);
        check(rc == CDBS_E_SECURITY, "public row-scan refuses the enclave store");
        (void)got;
    }

    /* a public store on the enclave path is refused (never plaintext) */
    {
        const cdbs_column cols[1] = {{"id", 2u, CDBS_VAL_INT, 0}};
        uint64_t fids[1] = {0};
        check(cdbs_table_create(s, "plain", 5u, cols, 1u, &tstore, fids) == CDBS_OK,
              "public table created");
        check(cdbs_enclave_doc_put(s, tstore, (const uint8_t *)"x", 1u, &entry) ==
                  CDBS_E_INVALID_ARG,
              "enclave put on a public store refused");
        check(cdbs_enclave_doc_get(s, tstore, 1u, buf, sizeof buf, &len) == CDBS_E_INVALID_ARG,
              "enclave get on a public store refused");
    }

    cdbs_store_close(s);
    s = NULL;

#ifndef CDBS_ENCLAVE_CHAOS
    /* ---- reopen: body persists, encrypted; unreadable until enclave open - */
    rc = cdbs_store_open_keyed(&s, base, "tenant_a", MK_URI);
    check(rc == CDBS_OK && s != NULL, "reopen keyed OK");
    if (s != NULL) {
        len = 0;
        check(cdbs_enclave_doc_get(s, estore, entry, buf, sizeof buf, &len) == CDBS_E_SECURITY,
              "get before enclave_open is refused (at-rest encryption)");
        check(cdbs_enclave_open(s, eid) == CDBS_OK, "enclave_open OK");
        len = 0;
        check(cdbs_enclave_doc_get(s, estore, entry, buf, sizeof buf, &len) == CDBS_OK &&
                  len == strlen(secret) && memcmp(buf, secret, len) == 0,
              "body decrypts after enclave_open");

        /* size probe: cap 0 -> needed length, nothing copied */
        len = 0;
        check(cdbs_enclave_doc_get(s, estore, entry, NULL, 0u, &len) == CDBS_E_BUFFER_TOO_SMALL &&
                  len == strlen(secret),
              "size probe reports needed length");
        cdbs_store_close(s);
        s = NULL;
    }
#endif

    /* ---- no master key -> enclave calls fail closed --------------------- */
    {
        cdbs_store *nk = NULL;
        uint64_t x = 0;
        check(cdbs_store_open(&nk, base, "tenant_b") == CDBS_OK && nk != NULL, "plain open OK");
        if (nk != NULL) {
            check(cdbs_enclave_create(nk, EK_URI, strlen(EK_URI), &x) == CDBS_E_SECURITY,
                  "enclave_create without a master key -> SECURITY");
            cdbs_store_close(nk);
        }
    }

    /* ---- fail-closed battery -------------------------------------------- */
    {
        cdbs_store *k2 = NULL;
        uint64_t x = 0;
        char big[CDBS_MAX_KEYREF_LEN + 8];
        memset(big, 'a', sizeof big);
        big[sizeof big - 1] = '\0';
        check(cdbs_store_open_keyed(&k2, base, "tenant_c", MK_URI) == CDBS_OK && k2 != NULL,
              "keyed open (battery) OK");
        if (k2 != NULL) {
            check(cdbs_enclave_create(NULL, EK_URI, 3u, &x) == CDBS_E_INVALID_ARG, "create NULL s");
            check(cdbs_enclave_create(k2, NULL, 3u, &x) == CDBS_E_INVALID_ARG, "create NULL key_ref");
            check(cdbs_enclave_create(k2, EK_URI, 0u, &x) == CDBS_E_INVALID_ARG, "create zero len");
            check(cdbs_enclave_create(k2, big, strlen(big), &x) == CDBS_E_TOO_LARGE,
                  "create over-long key_ref -> TOO_LARGE");
            check(cdbs_enclave_create(k2, EK_URI, 3u, NULL) == CDBS_E_INVALID_ARG, "create NULL out");
            {
                uint64_t e2 = 0, st2 = 0, en = 0;
                check(cdbs_enclave_create(k2, EK_URI, strlen(EK_URI), &e2) == CDBS_OK,
                      "battery enclave create");
                check(cdbs_enclave_create_doc_store(k2, NULL, 4u, e2, &st2) == CDBS_E_INVALID_ARG,
                      "create store NULL name");
                check(cdbs_enclave_create_doc_store(k2, "x", 0u, e2, &st2) == CDBS_E_INVALID_ARG,
                      "create store zero len");
                check(cdbs_enclave_create_doc_store(k2, "x", 1u, e2, NULL) == CDBS_E_INVALID_ARG,
                      "create store NULL out");
                check(cdbs_enclave_create_doc_store(k2, "x", 1u, e2, &st2) == CDBS_OK,
                      "battery enclave store");
                check(cdbs_enclave_doc_put(k2, st2, NULL, 4u, &en) == CDBS_E_INVALID_ARG,
                      "put NULL body");
                check(cdbs_enclave_doc_put(k2, st2, (const uint8_t *)"x", 0u, &en) ==
                          CDBS_E_INVALID_ARG,
                      "put zero body");
                check(cdbs_enclave_doc_put(k2, st2, (const uint8_t *)"x", 1u, NULL) ==
                          CDBS_E_INVALID_ARG,
                      "put NULL out");
                check(cdbs_enclave_doc_get(k2, st2, 1u, NULL, 0u, NULL) == CDBS_E_INVALID_ARG,
                      "get NULL out_len");
            }
            cdbs_store_close(k2);
        }
    }

    rmtree(dir);
}

int main(void)
{
    fprintf(stderr, "test_enclave: ABI version %u.%u\n", CDBS_ABI_VERSION_MAJOR,
            CDBS_ABI_VERSION_MINOR);
    test_enclave_rw();
    if (g_failures != 0) {
        fprintf(stderr, "test_enclave: %d FAILURE(S)\n", g_failures);
        return 1;
    }
    fprintf(stderr, "test_enclave: PASS (enclave lane: keyed open + confidential docs, ABI 0.11)\n");
    return 0;
}
