# 0012 — B0b: cffi API-mode Python adapter over the C ABI

## Status

Proposed (slice B0b). Builds on ADR-0009 (split the JEV `DataStorePort` binding
into a stable C ABI *port* + a thin Python *adapter*) and ADR-0010/0011 (the
merged, pinned C ABI port). Supersedes nothing.

## Context

ADR-0009 decided the Python binding is a **thin adapter over a stable C ABI**,
not a binding that reaches into core internals. ADR-0010/0011 shipped and merged
that port: `include/combolite_serve/cdbs_abi.h` + `src/cdbs_abi.c` — an opaque
`cdbs_store` with `cdbs_store_open` / `cdbs_kv_put` / `cdbs_kv_get` /
`cdbs_store_close`, a typed `cdbs_status` enum, caller-owned buffers, bounded
(CWE-190) and fail-closed, built as the `cdbs_abi` **shared** library that
PIC-embeds the static `combolite` core (concurrent profile) and its vendored
deps.

B0b is the **Python side only**. A prior combined attempt (C ABI + cffi +
packaging at once) drowned; B0a fixed and merged the C, so B0b now binds a
*stable, merged* ABI and the only new surface is Python. The adapter must:

- compile + link a real extension against the merged header and shared lib (the
  make-or-break step);
- expose a typed, synchronous `Store` (open/put/get/close, `bytes` I/O);
- map every `cdbs_status` to a precise typed outcome — a value, `None`
  (not-found), or a typed exception — never a bare int/bool (the strict typed
  boundary mandate);
- handle the caller-owned `get` buffer (grow-and-retry on
  `CDBS_E_BUFFER_TOO_SMALL`);
- validate/bound inputs Python-side *before* crossing (defense in depth — the
  ABI bounds again);
- hold the `cdbs_store *` strictly opaque (never dereferenced in Python) and
  turn use-after-close into a clean typed error, not a segfault.

Constraints: no modification to `cdbs_abi.h`/`.c`, `cdbs_status.h`, the core
submodule, or SV1/SV2; **no new compiled language**; cffi + pytest **pinned**
(supply chain); sync only (asyncio bridge is B4); no wheel publish (B5).

## Decision

Bind the merged ABI with **cffi in API mode**: an `ffibuilder` (`_build.py`)
`cdef()`s the opaque `cdbs_store`, the four functions, the status enum, and the
`CDBS_MAX_*` bounds, and `set_source("combolite_serve._cdbs",
'#include "combolite_serve/cdbs_abi.h"', include_dirs=[<repo>/include],
libraries=["cdbs_abi"], library_dirs/runtime_library_dirs=[<build dir>])`,
compiling and linking a real `_cdbs` extension against the merged shared lib. A
single `include/` resolves both `cdbs_abi.h` and its internal
`combolite_serve/cdbs_status.h`; linking only `cdbs_abi` suffices because the
static core is PIC-embedded into `libcdbs_abi.so`; `runtime_library_dirs` sets
an RPATH so the loaded extension finds the lib without `LD_LIBRARY_PATH`. The
build dir is discovered from `CDBS_BUILD_DIR` (default `<repo>/build`); no
network access.

A thin `Store` wraps it: a classmethod/context-manager `open`, `put`/`get`/
`close` with `bytes` I/O, Python-side type + bounds validation, a single bounded
grow-and-retry `get`, `CDBS_E_NOT_FOUND → None`, and a module-level
`_status_to_exc` mapping every other status to a `CdbsError` subclass
(`InvalidArg` / `NoMem` / `TooLarge` / `Shutdown` / `Again`), with an unknown
code falling back to the `CdbsError` base (fail-closed). `close` is idempotent
and nulls the handle; a post-close call raises `StoreClosed`.

Packaging is minimal and editable: `pyproject.toml` pins `cffi` (build +
runtime) and `pytest` (test extra); a `setup.py` shim registers the extension
via `cffi_modules`, so `pip install -e python/` compiles it. The pytest gate
runs via `run-pytest.sh` (or `pytest python/`), kept **separate** from the C
`ctest`; the root `CMakeLists.txt` is not modified.

## Alternatives

- **ctypes ABI-mode vs cffi API-mode** — chosen **cffi API-mode**. API mode
  compiles against the *real* `cdbs_abi.h`, so signatures are type-checked at
  build time and any ABI drift fails the build; calls are fast (no per-call
  marshalling of hand-written signatures). ctypes needs no build step but is
  ABI-brittle — signatures are hand-transcribed and a mismatch fails silently at
  runtime — and is slower per call. For a binding over a C ABI we control and
  build alongside, the compile-time safety of API mode outweighs ctypes'
  build-free convenience.
- **library-allocated return buffer + a `cdbs_free` fn vs caller-owned buffer +
  grow-on-too-small** — chosen **caller-owned grow-and-retry**. The merged ABI's
  `get` contract is already caller-owned (reports the needed length via
  `*out_len` on `CDBS_E_BUFFER_TOO_SMALL`, writing nothing), so the adapter
  grows its buffer to exactly that and retries once. A library-allocated buffer
  would split ownership across the FFI boundary (who frees, and when?) —
  precisely the leak/double-free class that sank the earlier combined-B0. Cost:
  one size-probe re-call for an under-sized read — accepted.
- **sync-now vs async-now** — chosen **sync**. `Store` is the synchronous
  adapter; the asyncio bridge is **slice B4** and is designed to build on this
  sync surface. Doing async now would re-open the very scope the combined-B0
  drowned in, with no merged async ABI to bind yet.
- **pyo3 / pybind11** — **rejected**. Both introduce a new compiled language
  (Rust / C++), violating the no-new-compiled-language tenet. cffi compiles
  plain C against the already-merged ABI and adds no new toolchain beyond a C
  compiler we already require.

## Consequences

- **Positive:** the make-or-break build is a compile-time-checked API-mode
  extension over the real merged ABI; the strict typed boundary is realized end
  to end (bytes in, bytes/`None`/typed-exception out, opaque handle,
  use-after-close guarded); no ownership split across the FFI; supply chain is
  pinned and network-free; the C `ctest` is undisturbed.
- **Negative / cost:** a fresh clone must `git submodule update --init
  --recursive` and build the C `cdbs_abi` library *before* the cffi extension
  can link (documented in the README); an under-sized `get` pays one extra
  size-probe call; the `_cdbs` extension is a generated artifact (git-ignored,
  rebuilt by the gate).
- **Follow-ups:** the asyncio bridge (B4) over this sync `Store`; further KV/
  other primitives (B1+); wheel packaging + publish polish (B5);
  principal-derived `namespace` / multi-tenant isolation (B3/M4 — the label is
  explicitly *not* access control in B0b).
- **Unchanged (guarded):** `cdbs_abi.h`/`.c`, `cdbs_status.h`, the core
  submodule, SV1/SV2 (`cdbs_pool`/`cdbs_future`), and the root `CMakeLists.txt`.
