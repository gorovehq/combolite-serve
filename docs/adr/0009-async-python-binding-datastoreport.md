# 9. Async Python binding — DataStorePort (C ABI port + cffi/ctypes adapter)

Date: 2026-12-13

## Status

Proposed.

## Context

The entire JEV framework stack is Python 3.13 async. Its typed durable-state seam —
the **DataStorePort** (jev-contract#37 epic) — needs an async Python client over
Combolite. No such client exists, so five consumers (jev-runtime#601, jev-gate#629,
db-combolite#3, jev-observatory#218, jev-driver#210) each ship a divergent sqlite/file
fallback. combolite-serve#5 is the cross-stack blocker.

This ADR is a **design-only** pass (like ADR-0002..0005 for SV2): it decides and
justifies the binding approach so implementation can proceed as slices B0..B5. **No
product code and no C ABI implementation land here** — only this ADR and its index row.

Fixed constraints (owner-decided, not re-litigated here — assumption A3):

- **No new compiled language or toolchain** beyond the C the serve layer already uses.
- **combolite-core stays strict C99 / embeddable / no-heap / untouched.** The binding
  lives in the serve/host lane and depends on an *abstraction*, not on core.

Substrate already merged (M0): SV2's non-blocking completion API —
`cdbs_pool_submit_async` → `cdbs_future` with bounded `poll`/`wait` and bounded-queue
`CDBS_E_AGAIN` back-pressure (ADR-0002..0005). The binding is built *on* SV2, which is
consumed unchanged.

## Decision

Expose a **stable C ABI in combolite-serve (the port)** — opaque handles, caller-owned
buffers, typed `cdbs_status`, serve house style — and ship a **thin pure-Python FFI
binding over that ABI via cffi/ctypes (the adapter)** that presents the async
DataStorePort. This is hexagonal:

```
 ┌─────────── JEV lane (jev-contract#37) ───────────────────────────────┐
 │  DataStorePort  — typed async Python Protocol (THE consumer interface)│
 │     ▲ implemented by              ▲ implemented by                     │
 └─────┼──────────────────────────────┼──────────────────────────────────┘
       │ (combolite adapter — HERE)    │ (sibling adapters — NOT this slice)
 ┌─────┴──────────────────────────┐ ┌─┴──────────────────────────┐
 │ CombolitAdapter (Python, async)│ │ SqliteAdapter / FileAdapter │ ← fallbacks B5 supersedes
 │  = cffi API-mode binding        │ └────────────────────────────┘
 │  ctypes binding (no-build fb)   │
 └─────┬──────────────────────────┘
       │  cffi/ctypes FFI  ════════  ◄── TRUST BOUNDARY (Python ↔ C)
 ┌─────┴────────────── combolite-serve host lane (HERE) ─────────────────┐
 │  C ABI (cdbs_store* port) ──submit──▶ SV2 pool + cdbs_future (unchanged)│
 │     per-worker ──binds──▶ combolite-core session (concurrent profile)  │
 └────────────────────────────────────────────────────────────────────────┘
```

- **Port** = the stable C ABI (`cdbs_store`). **Adapter** = the cffi/ctypes binding.
  **Interface consumers depend on** = `DataStorePort` (jev-contract#37). sqlite/file
  = **sibling adapters** of the same port.
- The binding depends on the *abstraction* (the C ABI), **not on combolite-core**. Core
  C99 purity is provably untouched: this slice has zero core-lane diff.
- **Tenant isolation is structural + server-derived** (see STRIDE B-SCOPE below): the
  store handle is scoped at open to a host-validated capability, and **no per-op tenant
  parameter exists** — a client cannot name, forge, or cross a tenant.

### Sub-fork resolved: cffi API-mode (primary) vs ctypes (no-build fallback)

Neither adds a new *language* — both are pure-Python PyPI FFI over the C ABI. We
**recommend cffi API-mode as primary, with ctypes as the no-build fallback.**

| | cffi **API-mode** (primary) | ctypes (fallback) |
|---|---|---|
| **Pro** | Compiled against the real serve headers → **build-time signature/type checking**; no hand-mirrored struct layout; fast per-call via C trampolines | **Zero build** — pure Python, loads a prebuilt `.so`; works where no C toolchain exists (R1) |
| **Con** | Needs a **compiler/build step + a binary wheel** per platform (R1) | **ABI-brittle**: struct layout is hand-mirrored → a silent break if the ABI changes (R2); slower per-call |

- **Fallback trigger (R1):** no C toolchain at install, or no platform wheel → load
  ctypes mode against a prebuilt `libcombolite_serve.so`.
- **R2 mitigation:** caller-owned buffers + opaque handles mean the *only* ABI structs
  ctypes must mirror are the two tiny value types (`cdbs_slice`, `cdbs_buf`); the ABI is
  semver'd (below); cffi API-mode is the type-checked default.

### C ABI surface — the port (signatures only; NOT implemented)

The 7 DataStorePort primitives as C signatures, plus lifecycle. These are **design
targets for B0+**; the leaf header `include/combolite_serve/cdbs_store.h` lands in B0,
**not** in this slice. House-style value types:

```c
typedef struct cdbs_store cdbs_store;                     /* opaque, tenant/namespace-scoped */
typedef struct { const uint8_t *ptr; size_t len; } cdbs_slice;     /* borrowed input, never retained */
typedef struct { uint8_t *ptr; size_t cap; size_t len; } cdbs_buf; /* CALLER-OWNED output; len set by callee, cap enforced */
typedef enum { CDBS_KV_GET, CDBS_KV_PUT, CDBS_KV_MERGE } cdbs_kv_mode;
```

All mutating ops are **async-submit**: they return a `cdbs_future*` (the SV2 substrate);
the future's caller-owned pass-through `result` points at a per-op result struct. Sync
convenience wrappers are permitted, but the port is async-first (FR6).

```c
/* 0. lifecycle (not one of the 7 primitives) --------------------------------------- */
/*  scope_token is SERVER-DERIVED/VALIDATED — an opaque capability the host resolved,
 *  NOT a client-supplied tenant string. The handle is bound to exactly that scope;
 *  no per-op tenant parameter exists ⇒ cross-tenant access is impossible by construction. */
cdbs_status cdbs_store_open(cdbs_pool *p, uint64_t scope_token, cdbs_store **out);
cdbs_status cdbs_store_close(cdbs_store *s);

/* 1. idempotent primary-key insert — ON CONFLICT DO NOTHING (no dup error) ---------- */
/*  dup is NOT an error: future completes CDBS_OK with an `inserted` flag in the result. */
cdbs_status cdbs_store_insert_unique_async(cdbs_store *s, cdbs_slice key, cdbs_slice val,
                                           cdbs_future **out);

/* 2. serialized single-writer hash-chain append (attestation ledger primitive) ------ */
/*  append linked to prev_head; new_head_out (caller-owned, cap>=32) gets the new head;
 *  head mismatch → future CDBS_E_INTEGRITY. */
cdbs_status cdbs_store_ledger_append_async(cdbs_store *s, cdbs_slice record,
                                           const uint8_t prev_head[32], cdbs_buf *new_head_out,
                                           cdbs_future **out);

/* 3. range/cursor scan + changed_since (incremental read) --------------------------- */
/*  rows in [lo,hi) changed after `changed_since` → caller-owned rows_out; next_cursor =
 *  resume watermark; CDBS_E_RANGE if rows_out.cap too small (callee writes required len). */
cdbs_status cdbs_store_scan_async(cdbs_store *s, cdbs_slice lo, cdbs_slice hi,
                                  uint64_t changed_since, cdbs_buf *rows_out,
                                  uint64_t *next_cursor, cdbs_future **out);

/* 4. trim-to-cap retention ---------------------------------------------------------- */
/*  bound `collection` to keep_newest; expire the rest; trimmed_out = count removed. */
cdbs_status cdbs_store_trim_async(cdbs_store *s, cdbs_slice collection, uint64_t keep_newest,
                                  uint64_t *trimmed_out, cdbs_future **out);

/* 5. KV/doc get-set + atomic field merge -------------------------------------------- */
/*  GET fills caller-owned val_out (miss → found=0 in result, NOT a status); PUT replaces;
 *  MERGE merges fields into the doc ATOMICALLY. */
cdbs_status cdbs_store_kv_apply_async(cdbs_store *s, cdbs_slice key, cdbs_slice val,
                                      cdbs_kv_mode mode, cdbs_buf *val_out, cdbs_future **out);

/* 6. fsync crash-durability barrier ------------------------------------------------- */
/*  future completes CDBS_OK only after the backing store is fsync'd (a committed write
 *  survives a crash); I/O failure → CDBS_E_IO (fail closed). */
cdbs_status cdbs_store_sync_async(cdbs_store *s, cdbs_future **out);
```

**Typed status set (Q2 — designed; lands in B0; append-only to keep ctypes mirrors
forward-compatible).** New: `CDBS_E_NOTFOUND`, `CDBS_E_RANGE` (buffer too small; required
len returned so the caller resizes), `CDBS_E_INTEGRITY` (chain head mismatch),
`CDBS_E_IO` (durability/IO failure), `CDBS_E_SCOPE` (defense-in-depth scope violation —
structurally unreachable). Reuses SV2 `CDBS_E_AGAIN` / `CDBS_E_SHUTDOWN` /
`CDBS_E_INVALID_ARG` / `CDBS_E_NOMEM`. Consistent with SV2 (ADR-0004): **get-miss and
scan-exhaustion are reported via out-param flags, not status** — status is reserved for
genuine misuse.

### Async model

Substrate = SV2: `cdbs_store_*_async` → (internally `cdbs_pool_submit_async`) →
`cdbs_future*`. The binding bridges `cdbs_future` → `asyncio.Future` **without blocking
the event loop**:

- **Chosen bridge (Q1): one completion/reaper thread + eventfd wakeup, loop-thread
  resolution.** A single reaper thread bounded-waits (`cdbs_future_wait` with a budget)
  on in-flight futures; on completion it enqueues `(asyncio.Future, result)` onto a
  thread-safe completion queue and writes one byte to an **eventfd** that the asyncio
  loop watches via `loop.add_reader`. The reader callback runs **on the loop thread**,
  drains the queue, and calls `fut.set_result` / `fut.set_exception` for each.
- **Fallbacks:** a **self-pipe** on platforms without eventfd; `loop.call_soon_threadsafe`
  is the portable last-resort mechanism.
- **Why:** serve is Linux-first (io_uring/epoll, SV3), so eventfd integrates natively
  with the selector, **batches** many completions per wakeup (one fd event drains N
  futures), and keeps all `asyncio.Future` mutation **on the loop thread**
  (`asyncio.Future` is not thread-safe). Per-op `call_soon_threadsafe` would add a lock
  + a scheduling hop per call and is strictly worse at throughput — hence fallback-only.
  **No sync blocking anywhere in the asyncio path** — the only `_wait` is on the reaper
  thread, bounded (ADR-0004), off-loop.
- **Back-pressure (fail-closed):** submit returning `CDBS_E_AGAIN` (SV2 bounded-queue
  full) → the adapter raises a typed `StoreBusy`; back-pressure is surfaced to the caller
  with **no unbounded client-side buffering**. `CDBS_E_SHUTDOWN` → `StoreClosed`. DoS
  resistance maps straight from SV2's bounded queue.

## STRIDE / security

Flow: `consumer → DataStorePort → CombolitAdapter → [cffi/ctypes FFI] → cdbs_store C ABI
→ SV2 pool/future → core session`. Trust boundaries: **B-FFI** (Python↔C, the primary
new boundary), **B-SCOPE** (tenant handle scope, structural), **B-DUR** (store↔disk,
integrity/durability).

| STRIDE | Boundary | Threat | Mitigation |
|---|---|---|---|
| **S**poofing | B-SCOPE | client forges a tenant/namespace id to reach another tenant | **Structural + server-derived**: `cdbs_store_open(scope_token)` with a host-validated capability; **no per-op tenant param** ⇒ forgery impossible by construction (not a bypassable runtime check). OWASP A01/BOLA analog. |
| **T**ampering | B-FFI | bad size/pointer corrupts C memory across the ABI | Every crossing value validated+bounded: `cdbs_slice.len` / `cdbs_buf.cap` checked; `CDBS_E_RANGE` on short buffer; **no buffer overruns**; **opaque handles only** (no raw pointer leaked to Python). ASan/UBSan gate from B0. |
| **T**ampering | B-DUR | silent ledger/record alteration | **single-writer hash-chain append** (linked to `prev_head`, `CDBS_E_INTEGRITY` on mismatch) = tamper-evident ordering. |
| **R**epudiation | B-DUR | deny a write / its ordering | hash-chain head + **fsync barrier** (committed write survives crash) = durable, auditable ordering. |
| **I**nformation disclosure | B-FFI | secrets/payloads leak via logs/handles | **No secrets cross the ABI in the clear — redact** in any trace the design implies; serve never copies/logs/inspects payloads (pass-through, ADR-0002); payload classification is the **consuming adapter's** responsibility, carried through the port contract. |
| **D**enial of service | B-FFI | unbounded buffering under load | back-pressure from SV2 `CDBS_E_AGAIN` surfaced as `StoreBusy`; **fail-closed** on full/shutting-down pool; bounded reaper wait (ADR-0004). |
| **E**levation of privilege | B-SCOPE / B-FFI | handle reuse across scopes / type confusion | handle is scope-bound at open; `CDBS_E_SCOPE` defense-in-depth; cffi API-mode type-checks signatures against real headers (prevents mis-typed FFI calls). |

**Supply chain.** cffi/ctypes are pure-Python PyPI deps — **vet + pin** (e.g.
`cffi>=1.16` pinned in `pyproject`, with a lockfile + hashes). **No new compiled
language/toolchain** beyond the C the serve layer already uses. The C ABI is versioned
as a **stable semver contract** (below). Integrity primitives = fsync + hash-chain
append. (SLSA / `std-supplychain`.)

**Data classification.** Tenant/namespace scope = confidential, structural, server-derived.
Stored KV/doc/ledger payloads = consumer-defined, up to restricted (may carry PII/secrets)
→ the port contract requires redaction + classification pass-through so regulated handling
stays satisfiable at the consumer + jev-contract#37 layer. Hash-chain records =
confidential, integrity-critical. No PII/PHI/cardholder data is introduced by this slice.

## Packaging (named, not built)

Python package/wheel **`combolite-datastore`** (the combolite adapter for `DataStorePort`):

- **cffi API-mode (primary):** `build_ext` compiles `_cdbs_cffi` against
  `include/combolite_serve/*.h` → a **binary wheel per platform** linking
  `libcombolite_serve`.
- **ctypes mode (fallback):** pure-Python wheel; `ctypes.CDLL("libcombolite_serve.so")`;
  mirrors only `cdbs_slice` / `cdbs_buf`.
- **C ABI semver policy (Q3):** opaque handles + caller-owned buffers mean struct layout
  is *not* ABI surface.
  - **MAJOR** — change/remove a function signature; change `cdbs_slice` / `cdbs_buf`
    layout; renumber or remove a status/enum value.
  - **MINOR** — add a function; **append** a status/enum value (append-only ⇒ ctypes
    mirrors stay forward-compatible).
  - **PATCH** — behavior/bugfix with no signature change.
  - The build is pinned + documented.

## Slice plan — M0 = SV2 (done)

- **B0** — `cdbs_store.h` + a minimal ABI for **one** primitive (KV get-set, #5) + the
  cffi binding skeleton + a Python round-trip test (proves the FFI + the port shape).
- **B1** — single-writer hash-chain append (#2) + idempotent PK insert (#1).
- **B2** — range/cursor + `changed_since` (#3).
- **B3** — tenant/namespace isolation (`cdbs_store_open` + handle scope) + trim-to-cap
  (#4) + atomic doc merge (#5 MERGE).
- **B4** — the asyncio-over-SV2 bridge (eventfd reaper) — `DataStorePort` goes **truly
  async**.
- **B5** — packaging/wheel + `DataStorePort` published + **one consumer migrated off its
  fallback as proof**. **Q4 recommendation:** first proof = **db-combolite#3** (closest
  lane, lowest cross-lane coupling); jev-gate#629 as the hash-chain/attestation exemplar
  to follow.

## Cross-lane routing

- The **C ABI + binding live in combolite-serve** (the host lane).
- The **`DataStorePort` interface is jev-contract#37** (the JEV lane) — this ADR **pins
  the port version** it designs against (R3 mitigation); combolite ships an *adapter* for
  that port, not the port itself.
- **combolite internals stay the combolite lane's** to build.

## Alternatives considered

- **pyo3 — rejected: adds Rust** (a new compiled language + toolchain). Violates the
  owner's no-new-compiled-language constraint.
- **pybind11 — rejected: adds C++** (a new compiled language). Violates the same
  constraint.
- **ctypes as the *primary* binding — not chosen:** ABI-brittle (hand-mirrored struct
  layout) and slower per-call; kept as the **no-build fallback**, not the default.
- **Caller-provided (no-heap) C storage for results — deferred:** no host-profile
  consumer need; the caller-owned-buffer model already covers output ownership.

## Consequences

- A downstream engineer can start **B0 with zero open design questions**: the decision,
  the rejected alternatives, the cffi/ctypes resolution, all 7 signatures, the async
  bridge (Q1), the status set (Q2), the semver policy (Q3), and the B5 proof target (Q4)
  are settled here.
- **combolite-core C99 purity is provably untouched** (zero core-lane diff); SV1/SV2 are
  consumed as substrate, unmodified.
- Consumers converge on one typed async port; the five sqlite/file fallbacks are retired
  as B0..B5 land, ending the divergence risk (R4).
- Risks recorded: R1 (no compiler → ctypes fallback), R2 (ctypes brittleness → opaque
  handles + caller-owned buffers + semver + cffi default), R3 (port drift → pin the
  seam/version), R4 (fallback divergence → prioritize the slice sequence).
- This slice is **design-only**: no product code and no C ABI implementation ship until
  B0+; the primary compliance control here is that discipline (no new runtime attack
  surface is introduced).
