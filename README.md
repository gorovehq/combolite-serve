# combolite-serve

Async, multithreaded **serving layer** above the embeddable
[`combolite-core`](../combolite-core) datastore. The core stays embeddable /
no-heap / single-threaded / microcontroller-safe and is never linked with
threads; all concurrency and the heap-using runtime live here.

Design: `combolite-core/docs/adr/0010-async-multithreaded-serving-layer.md`.

## Status

Slice **SV1** — worker-pool skeleton (C11 `<threads.h>`, bounded job queue,
fail-closed, graceful drain). Next: SV2 non-blocking completion API, SV3 async
I/O (io_uring/epoll + fallback), SV4 concurrent-reader fan-out (TSan), SV5 the
JEV enforcement gates.

### `cdbs_abi` — the C ABI port (slice B0a)

`include/combolite_serve/cdbs_abi.h` is the stable, versioned, extern-C **port**
over core `cdb_doc` for one KV primitive (`cdbs_store_open` / `cdbs_kv_put` /
`cdbs_kv_get` / `cdbs_store_close`): an opaque `cdbs_store` handle (no core
pointer leaks), caller-owned buffers, typed `cdbs_status`, fail-closed and
bounded (CWE-190 guarded), leak-free. The cffi Python adapter that binds it is
B0b. Design: `docs/design/b0a-c-abi-kv-port.md`; ADR-0010/0011.

### `combolite_serve` — the Python cffi adapter (slice B0b)

`python/combolite_serve/` is a thin, **synchronous** Python package binding the
`cdbs_abi` C ABI via **cffi (API mode)** — a compiled `_cdbs` extension linked
against the merged shared library (ADR-0012). It exposes a typed `Store`
(`open` / `put` / `get` / `close`, `bytes` keys and values, context-manager
usable) that maps every `cdbs_status` to a precise typed outcome: a value,
`None` (not found), or a typed exception (`CdbsError` and its subclasses
`InvalidArg` / `NoMem` / `TooLarge` / `Shutdown` / `Again` / `StoreClosed`). The
opaque handle is never dereferenced in Python; inputs are validated/bounded
before crossing the FFI. The asyncio bridge is a later slice (B4).

Build + test it (a fresh clone must init the submodule and build the C library
first, so the extension can link):

```bash
# 1. core submodule + the C ABI shared library (libcdbs_abi.so)
git submodule update --init --recursive
cmake -S . -B build && cmake --build build --target cdbs_abi

# 2. the Python adapter (cffi API-mode extension) + its hermetic pytest
python -m venv .venv && . .venv/bin/activate
pip install -e "python/[test]"      # compiles combolite_serve._cdbs
CDBS_BUILD_DIR="$PWD/build" ./python/run-pytest.sh
```

`run-pytest.sh` is the single Python gate entrypoint (build the extension, run
`pytest python/`), kept **separate** from the C `ctest`. `CDBS_BUILD_DIR`
locates `libcdbs_abi.so` (default `<repo>/build`). cffi and pytest are pinned
(supply chain).

## Tenets (mandatory)

Efficiency · Speed · Security — see `CLAUDE.md`. No external deps beyond the C
stdlib + `combolite-core`; stdlib-only concurrency; crypto = mbedtls (via core);
auth = app-side.

## Build

```
cmake -S . -B build && cmake --build build && ctest --test-dir build
cmake -S . -B build-asan -DCDBS_SANITIZE=address && cmake --build build-asan && ctest --test-dir build-asan
cmake -S . -B build-tsan -DCDBS_SANITIZE=thread   && cmake --build build-tsan && ctest --test-dir build-tsan
```

MIT licensed (see `LICENSE`). Developed with AI assistance — see the umbrella
`ATTRIBUTIONS.md`.
