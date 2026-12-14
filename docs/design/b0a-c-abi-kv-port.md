# Design — B0a: C ABI (port) for KV over core `cdb_doc`

> Issue gorovehq/combolite-serve#5 · slice **B0a** · realizes the *port* of ADR-0009.
> Decisions: ADR-0010 (ABI shape + stability), ADR-0011 (bounded arithmetic + RAII).
> Scope: the stable C ABI **only** — the cffi adapter, packaging and pytest are **B0b**.

## 1. Components

| Component | Path | Role |
|---|---|---|
| `cdbs_abi` public header | `include/combolite_serve/cdbs_abi.h` | The **port**: extern-C, opaque `cdbs_store`, `cdbs_store_open/kv_put/kv_get/store_close`, `CDBS_MAX_*` constants, `CDBS_ABI_VERSION`, contract docs |
| `cdbs_status` (shared) | `include/combolite_serve/cdbs_status.h` | Typed status; extended **additively** with `CDBS_E_NOT_FOUND`, `CDBS_E_BUFFER_TOO_SMALL`, `CDBS_E_TOO_LARGE` (SV1/SV2 values unchanged) |
| `cdbs_abi` impl | `src/cdbs_abi.c` | Handle definition (private), validation + bounded arithmetic, RAII ladder, mapping onto core `cdb_doc`/`cdb_status` |
| core `cdb_doc` / `cdb_db` | `third_party/combolite-core/src/` | Pinned submodule (ADR-0006), **untouched**; composed, never modified |
| ABI library targets | `CMakeLists.txt` | `combolite_serve_abi` as a **shared** lib (for B0b's cffi) **and** a form the C test links; links the core **concurrent** profile |
| C unit test | `tests/test_abi.c` | ctest; round-trip/upsert, fail-closed/bounds, overflow probes, leak/ownership, double-close, red→green chaos; ASan + UBSan |

## 2. Interfaces (the port surface)

```c
/* opaque — definition lives only in cdbs_abi.c; no core pointer crosses the ABI */
typedef struct cdbs_store cdbs_store;

#define CDBS_ABI_VERSION 1
enum { CDBS_MAX_KEY_LEN = /* bounded */, CDBS_MAX_VAL_LEN = /* bounded */ };

cdbs_status cdbs_store_open (cdbs_store **out, const char *path, const char *namespace);
cdbs_status cdbs_kv_put     (cdbs_store *s, const uint8_t *key, size_t klen,
                                            const uint8_t *val, size_t vlen);
cdbs_status cdbs_kv_get     (cdbs_store *s, const uint8_t *key, size_t klen,
                                            uint8_t *buf, size_t cap, size_t *out_len);
cdbs_status cdbs_store_close(cdbs_store *s);
```

**Contract.** Caller-owned buffers. `*out` is valid **iff** `CDBS_OK` (NULL/untouched on error).
`get` copies the value into `buf[0..cap)` and sets `*out_len` to the true length; if `cap <
value_len` it returns `CDBS_E_BUFFER_TOO_SMALL`, sets `*out_len = value_len`, and writes nothing.
Not-found → `CDBS_E_NOT_FOUND`. Any NULL required arg → `CDBS_E_INVALID_ARG`. Any length over
`CDBS_MAX_*` → `CDBS_E_TOO_LARGE`, no state change. `namespace` is a **caller label** in B0a (not
an authorization boundary — see seam §5). Sync only.

## 3. Data flow

```
B0b cffi adapter (B0b)           ┌──────────── trust boundary ────────────┐
   / C unit test (B0a)  ──call──▶ │  cdbs_abi (serve, C11 host)             │ ──▶ core cdb_doc
   (untrusted key/val/cap, size_t)│  validate NULL → bound vs MAX →         │     (cdb_db,
                                  │  checked arith → cdb_doc_* → map status │      caller-owned)
   ◀── cdbs_status + out_len ─────│  opaque handle only; no core ptr out    │ ◀── cdb_status
                                  └─────────────────────────────────────────┘
```

- **open:** validate args → `malloc(cdbs_store)` → copy `namespace` → `cdb_db` open → on any
  partial failure, free-in-reverse and return typed error with `*out = NULL` (ADR-0011 RAII ladder).
- **put:** validate NULL → bound `klen`/`vlen` vs MAX → `cdb_doc_insert`/`_replace` (upsert) → map.
- **get:** validate NULL → bound `klen`/`cap` → `cdb_doc_get` into caller `buf`; set `*out_len`;
  too-small → `CDBS_E_BUFFER_TOO_SMALL` + needed size, nothing copied; absent → `CDBS_E_NOT_FOUND`.
- **close:** free owned resources once; poison fields; second close → `CDBS_E_INVALID_ARG`.

Keys/values are **content-agnostic opaque bytes** — never logged, inspected, or copied beyond the
single bounded `memcpy` into core / the caller buffer (data classification, ideation §6).

## 4. Trust boundary — STRIDE (untrusted caller → C ABI)

This ABI is a **new trust boundary**: an untrusted caller (ultimately Python) hands raw pointers
and `size_t` lengths into the C host. `workflow-threat-model` + `std-zero-trust` — validate every
call, server-side-of-the-boundary, fail-closed.

| STRIDE | Threat at this boundary | Mitigation (this slice) |
|---|---|---|
| **S**poofing | — (no identity yet; `namespace` is an unauthenticated label) | Seam documented, authz deferred B3/M4 — port shape doesn't foreclose it |
| **T**ampering | Overflowed length → wild `memcpy` corrupts heap (CWE-787) | Bound vs `CDBS_MAX_*` + checked arithmetic before any copy (ADR-0011); ASan/UBSan gate |
| **R**epudiation | — (library primitive; no audit surface) | n/a this slice |
| **I**nfo disclosure | Over-read past value / leaky core pointer | `get` bounded to `cap`, exact `out_len`; opaque handle, **no** `cdb_db*` across ABI (ADR-0010); never log payloads |
| **D**enial of service | NULL deref (CWE-476); oversize alloc; double-free (CWE-415) | NULL → `INVALID_ARG`; oversize → `TOO_LARGE` (no wild alloc); RAII single-owner + guarded double-close |
| **E**levation of privilege | Cross-"namespace" access via caller-chosen label | **Out of scope, flagged:** namespace is a label, not authz, in B0a; authenticated derivation = B3/M4 |

Abuse cases → negative tests: NULL/garbage, `klen`/`vlen`/`cap` near `SIZE_MAX`, buffer-too-small,
partial-open failure, double-close, chaos-corrupted bytes (ideation §7, FR10).

## 5. Seams & deferrals (extend, never break)

- **Namespace authz seam** — B0a `namespace` is a caller label only; cross-namespace isolation and
  derivation from an authenticated principal are **B3/M4** (`topic-multi-tenancy`). Documented in the
  header so the port shape admits it later without an ABI break.
- **Sync only** — non-blocking/pool integration (SV1 `cdbs_pool` / SV2 `cdbs_future`) is a later
  slice; B0a adds **no** SV1/SV2 source changes.
- **One primitive** — scan/batch/delete-exposure are future symbols; the versioned ABI
  (`CDBS_ABI_VERSION`) grows additively.
- **cffi adapter + packaging + pytest** — **B0b** (explicitly excluded here, ideation §2).

## 6. Verification (gates)

- C11 `-Wall -Wextra -Wpedantic -Werror`; builds as a linkable lib; C test links the ABI lib +
  core concurrent lib; ctest green under **ASan + UBSan** (AC12).
- Coverage of `src/cdbs_abi.c` meets the configured floor with **every** error/fail-closed return
  exercised (AC13).
- **Red→green chaos** (`CDBS_ABI_CHAOS`) flips a round-trip/bounds test red, proving the guards/tests
  bite (AC11).
- Scope check: no Python/cffi/pyproject/pytest in the diff; submodule SHA unchanged; no SV1/SV2
  source edits (AC15).
