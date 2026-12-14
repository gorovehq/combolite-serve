# 10. B0a — C ABI (port) for KV over core `cdb_doc`

Date: 2026-12-14

## Status

Proposed. Realizes the *port* half of ADR-0009 (async Python binding — C ABI port + cffi
adapter) for slice **B0a**. Does not re-decide ADR-0009; the cffi *adapter* and packaging are
**B0b** and are out of scope here.

## Context

ADR-0009 split the JEV `DataStorePort` into a stable **C ABI (the port)** and a thin **cffi
adapter (B0b)**. A prior combined attempt (ABI + cffi + packaging in one slice) over-reached and
was blocked on CWE-190 integer-overflow, RAII/leak, and coverage findings. There is currently no
port surface for the adapter to wrap.

B0a must ship exactly one primitive — KV get/put/open/close over core's document store
`cdb_doc` (`cdb_doc_insert/get/replace/delete` on a `cdb_db`, caller-owned buffers, `cdb_status`)
— as a stable, typed, extern-C boundary. The ultimate caller is Python (via B0b), so **every
pointer and length crossing this boundary is untrusted**. combolite-core is a commit-pinned
submodule (ADR-0006) and must stay untouched and C99; serve is the C11 host layer (heap allowed).
This ADR records the **shape and stability contract** of that boundary; the memory-safety
discipline (bounds + ownership) is ADR-0011.

## Decision

- **Compose core `cdb_doc`, never modify core.** A `cdbs_store` wraps one core `cdb_db`; KV
  put = `cdb_doc_insert`/`cdb_doc_replace` (upsert), get = `cdb_doc_get`, over the caller key as
  document id. Serve maps the typed `cdbs_status` surface onto core's `cdb_status`.
  *Rejected: forking/patching core to add a KV facade* — breaks the pinned-submodule tenet
  (ADR-0006), couples serve's release to a core change, and the document API already provides
  upsert semantics. *Rejected: binding the lower-level raw `cdb_db` record API directly* —
  re-implements what `cdb_doc` already gives and widens the core surface serve depends on.

- **Opaque handle — no raw core pointer leaks.** `cdbs_store` is a forward-declared
  `struct cdbs_store;` in the public header; its definition (the `cdb_db`, the namespace label)
  lives only in `cdbs_abi.c`. Consumers hold `cdbs_store *` and never see `cdb_db`/`cdb_doc`.
  *Rejected: exposing `cdb_db *` (or core structs) across the ABI* — a leaky abstraction that
  makes the port unstable (any core layout change is an ABI break) and hands FFI callers a
  pointer they could misuse. *Rejected: an integer handle + global registry table* — needs a
  process-global mutable map (a concurrency hazard and hidden singleton) to buy nothing over an
  opaque pointer for a sync, caller-owned handle.

- **Caller-owned buffers; `get` reports the needed size.** `cdbs_kv_get` copies the value into
  the caller's `buf`/`cap` and writes the true value length to `*out_len`; the library allocates
  no buffer handed back to the caller. *Rejected: library-allocated return buffer + a
  `cdbs_free` function* — splits ownership across the FFI boundary, inviting leak/double-free at
  the B0b seam (exactly the class that blocked the prior attempt) and forcing a second call
  convention.

- **Typed `cdbs_status`, extended additively.** Reuse the shared `cdbs_status.h`; add
  `CDBS_E_NOT_FOUND`, `CDBS_E_BUFFER_TOO_SMALL`, `CDBS_E_TOO_LARGE` as new **negative** values
  below the existing SV1/SV2 codes — **no existing value is renumbered**. *Rejected: overloading
  `CDBS_E_INVALID_ARG` for not-found / too-small / oversize* — collapses distinct, contractually
  meaningful outcomes the adapter must branch on (not-found → `None`, too-small → grow-and-retry)
  into one ambiguous code. *Rejected: `errno`/`bool`/sentinel returns* — not stable, not
  self-describing, not FFI-friendly.

- **Versioned, extern-C, stable port surface.** The header is `extern "C"`-guarded and carries a
  `CDBS_ABI_VERSION` macro; it is documented as *the* versioned contract B0b binds to (opaque
  handle, typed status, caller-owned buffers, no leaky internals), and the
  `namespace`-is-caller-label vs. authenticated-principal seam (deferred to B3/M4) is noted in
  the header. *Rejected: treating the header as internal/unstable* — defeats the port/adapter
  split of ADR-0009 and would force B0b to re-bind on every internal change.

## Consequences

- B0b binds a single, stable, typed header with no core types in scope and no ownership shared
  across the FFI boundary — the three prior-blocking classes cannot re-enter through the *shape*
  of the ABI (the *safety* of it is ADR-0011).
- The additive status extension keeps SV1 (`cdbs_pool`) and SV2 (`cdbs_future`) ABI-stable; their
  sources are untouched.
- The port is deliberately minimal (one primitive, sync only): scan/batch/delete-exposure, async,
  and authenticated namespace derivation are future slices that **extend** (new symbols / new
  `CDBS_ABI_VERSION`), never break, this contract.
- Cost: `get` needs a size-probe round-trip when the caller under-sizes `buf` (grow-on-too-small
  at B0b) rather than a single library-allocated return — accepted as the price of unambiguous
  cross-FFI ownership.
