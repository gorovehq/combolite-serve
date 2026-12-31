# ADR-0023: ABI 0.11 — enclave lane (confidential document stores)

- Status: proposed (human review)
- Issue: gorovehq/combolite-serve#50
- Supersedes / amends: none (extends ADR-0012 the no-facade core coupling; additive over ADR-0022 0.10)

## Context

The S5 "serve ABI per model" line gives each of the six ADR-0002 models a read+write lane over the C
ABI. Document (0.5), graph (0.6), vector (0.7 + 0.10), time-series (0.8), relational (0.9) are done.
The sixth — **enclave** — is the confidentiality model: an encryption domain with its own key, whose
document stores are encrypted at rest. Nothing on the serve ABI provisioned a master key, and
`endpoint_public()` refused every enclave store (domain != 0) across the existing lanes, so enclave
data was unreachable. This slice adds the keyed open and the enclave-only access path.

The core exposes the enclave primitives at the low level serve already consumes (ADR-0012, no facade):
`cdb_db_create_enclave` / `cdb_db_open_enclave` / `cdb_db_create_store_in_enclave`, with the master key
provisioned through `cdb_db_config.master_key_uri` + `aead_alg`.

## Decision

Add, at **ABI 0.11** (additive MINOR bump 10→11):

- **`cdbs_store_open_keyed`** — as `cdbs_store_open`, but copies a `master_key_uri` into the handle and
  sets `cfg.master_key_uri` + `cfg.aead_alg = CDB_AEAD_AES_256_GCM`, so the database master key is
  resolved at open (built-in `env://VAR` provider). `cdbs_store_open` is the no-key form and forwards
  with a NULL URI; without a master key every enclave call fails `CDBS_E_SECURITY`.
- **`cdbs_enclave_create`** — creates and opens an enclave with a key reference (bounded by
  `CDBS_MAX_KEYREF_LEN`, mirroring `CDB_ENCLAVE_KEYREF_MAX` = 256); self-committing.
- **`cdbs_enclave_open`** — reopens an enclave by id so its stores decrypt.
- **`cdbs_enclave_create_doc_store`** — a `CDB_MODEL_DOCUMENT` store inside the open enclave.
- **`cdbs_enclave_doc_put` / `_get`** — write/read an opaque body. The body is wrapped as a canonical
  document `{1: binary(body)}` (the core's `cdb_doc_insert` takes a canonical `cdb_value`, as the KV
  path does) and `_get` decodes field 1 back to the caller's bytes. `_put` is transactional.

**Master-key string lifetime:** copied into the handle (`mk_uri`), since `cfg.master_key_uri` must
outlive the open call.

## The confidentiality boundary (the point of the lane)

Enclave stores are reachable **only** through these calls:

- The public read/write surface already refuses them: `endpoint_public()` returns `CDBS_E_SECURITY`
  for a domain != 0 store, so `cdbs_row_scan_next`, the KV calls, and every per-model lane refuse an
  enclave store.
- The enclave-lane `_put`/`_get` refuse a **public** store (`store_is_enclave` = domain != 0), so a
  confidential body is never written into a domain-0 store in the clear.
- A store's rows decrypt **only while its enclave is open** in the session: after reopen, `_get` fails
  `CDBS_E_SECURITY` until `cdbs_enclave_open` (proves at-rest encryption, not just an ACL).
- No master key → every enclave call fails closed (`CDBS_E_SECURITY`).

Key references are URIs, never inlined keys; lengths bounded (CWE-190); all calls hold the db lock;
`_put` wraps `cdb_tx_begin`/`commit`/`abort`. No new thread; TSan-clean.

## No engine logic in the wrapper

The ABI provisions the key, maps status, wraps/unwraps the opaque body, and enforces the public-store
refusal; all enclave semantics — key wrapping, domain stamping, at-rest encryption, open-gated
decryption — stay in core. Consistent with ADR-0012 and the Security/Efficiency tenets.

## Tests

`tests/test_enclave.c` drives only the public port: keyed open + enclave create/store/put/get
round-trip; the confidentiality boundary (public `cdbs_row_scan_next` refuses the enclave store; a
public table store is refused on the enclave path); a **close + reopen** that proves at-rest
encryption — `_get` fails `CDBS_E_SECURITY` until `cdbs_enclave_open`, then the body decrypts and the
data persisted; a size probe; the no-master-key path (`cdbs_store_open` → `cdbs_enclave_create` =
`CDBS_E_SECURITY`); and the full fail-closed battery (NULL/zero/over-long key_ref, NULL/zero body,
NULL outs). **red→green** chaos lever `CDBS_ENCLAVE_CHAOS` (a separate `test_enclave_chaos` target,
`WILL_FAIL`) skips the document put, so "enclave get returns the body" must fail — proving the read
observes the write.

Gates green: ASan+UBSan 19/19 and TSan 20/20 (both incl. `test_enclave` + the `WILL_FAIL` chaos
target); no leaks.

## Scope / next

Keyed open + enclave create/open + a confidential document store + put/get, with the confidentiality
boundary enforced. This **completes S5**: all six ADR-0002 models have a serve-ABI read+write lane.
Deferred: enclave key rotation / compaction over the ABI (`cdb_db_compact_enclave` exists in core),
non-document models in an enclave (core wires only document this slice), a KMS/vault key provider (the
built-in `env://` provider only), and a typed document read.
