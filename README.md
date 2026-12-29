# combolite-serve

Async, multithreaded **serving layer** above the embeddable
[`combolite-core`](../combolite-core) datastore. The core is a dual build: its
default embeddable profile stays no-heap / single-threaded /
microcontroller-safe, and this repo links its **concurrent** profile
(`CDB_CONCURRENT=ON`; core ADR-0012). The server-class runtime (worker pool,
non-blocking API, async I/O) lives here.

Design: `combolite-core/docs/adr/0010-async-multithreaded-serving-layer.md`.

## Status

| Slice | What | State |
|---|---|---|
| SV1 | Worker pool: POSIX pthreads, bounded job queue, fail-closed, graceful drain | done |
| SV2 | Non-blocking submit + completion futures (poll / bounded wait) | done |
| B0a | C ABI for key-value storage + read-only multi-model inspection (`cdbs_abi`, now at 0.5) | done |
| B0b | Synchronous Python adapter (`combolite_serve`) | done |
| SV3 | Async I/O (io_uring/epoll + fallback) | planned |
| SV4 | Concurrent-reader fan-out (TSan) | planned |
| SV5 | JEV enforcement gates | planned |
| B3 | Namespace derived from an authenticated principal | planned |
| B4 | asyncio bridge for the Python adapter | planned |

The pool and the KV store are **not connected yet**: KV calls run synchronously
on the caller's thread.

### `cdbs_serve` — worker pool and futures (slices SV1, SV2)

`cdbs_pool.h` runs jobs on a fixed set of threads. On a full queue,
`cdbs_pool_submit` waits, while `cdbs_pool_try_submit` and
`cdbs_pool_submit_async` return `CDBS_E_AGAIN`. `cdbs_pool_shutdown` rejects new
jobs and finishes every queued one.

`cdbs_pool_submit_async` returns a `cdbs_future` (`cdbs_future.h`): poll it, or
wait with a timeout (there is no infinite wait), then release it exactly once.
Design: `docs/design/sv2-completion-api.md`.

### `cdbs_abi` — the C ABI port (slice B0a)

`include/combolite_serve/cdbs_abi.h` is the versioned, extern-C **port** over
core `cdb_doc`: an opaque `cdbs_store` handle (no core pointer leaks),
caller-owned buffers, typed `cdbs_status`, fail-closed and bounded (CWE-190
guarded).

| Function | Purpose | Since |
|---|---|---|
| `cdbs_store_open` / `cdbs_store_close` | open (creating if absent) / close a store | 0.1 |
| `cdbs_kv_put` / `cdbs_kv_get` | upsert / read a value | 0.1 |
| `cdbs_kv_count` / `cdbs_kv_key_at` | enumerate keys (no ordering guarantee) | 0.2 |
| `cdbs_kv_del` | delete a key | 0.3 |
| `cdbs_kv_cas` | atomic compare-and-swap; `CDBS_E_AGAIN` means re-read and retry | 0.4 |
| `cdbs_catalog_next` | enumerate the database's stores (collections) in store-id order | 0.5 |
| `cdbs_row_scan_next` | read the next row of a document / row-layout relational store | 0.5 |

Limits: keys 1–512 bytes (any bytes, including NUL and non-UTF-8), values up to
64 KiB, namespace labels 1–128 bytes.
The namespace is an **unauthenticated label, not a security boundary** (until
B3).

Design: `docs/design/b0a-c-abi-kv-port.md` and the records in `docs/adr/`.

### `combolite_serve` — the Python cffi adapter (slice B0b)

`python/combolite_serve/` is a thin, **synchronous** Python package binding the
`cdbs_abi` C ABI via **cffi (API mode)** — a compiled `_cdbs` extension linked
against the merged shared library (ADR-0012). It exposes a typed `Store` (`open`
/ `put` / `get` / `delete` / `keys` / `cas` / `close`, `bytes` keys and values,
context-manager usable; one `Store` per thread) that maps every `cdbs_status` to
a precise typed outcome: a value, `None` (not found), a `bool` (`delete`:
existed; `cas`: swapped), or a typed exception (`CdbsError` and its subclasses
`InvalidArg` / `NoMem` / `TooLarge` / `Shutdown` / `Again` / `StoreClosed`). The
opaque handle is never dereferenced in Python; inputs are validated/bounded
before crossing the FFI. The asyncio bridge is a later slice (B4).

The **0.5 read-only inspection** surface (#19) adds `Store.collections()` —
enumerate the database's stores as typed `Collection`s (name, `Model`, store id,
full-text flag) — and `Store.scan_rows(store_id)` — iterate a document or
row-layout relational store's rows as raw bytes. `combolite_serve.value.decode`
turns a row's canonical `cdb_value` bytes into Python objects (scalars, `list`,
a `{field_id: value}` `dict`, `Ref` / `Timestamp`, or `Raw` for an uninterpreted
type). Row/name bytes are byte-exact and untrusted — a consumer that displays a
decoded string sanitizes Unicode itself (combolite-core#187). New typed
outcomes: `NotFound` (unknown store), `Unsupported` (columnar / vector /
time-series / graph), `Security` (enclave store).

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

Initialize the submodule first: `git submodule update --init --recursive`.

```sh
cmake -S . -B build && cmake --build build && ctest --test-dir build
cmake -S . -B build-asan -DCDBS_SANITIZE=address && cmake --build build-asan && ctest --test-dir build-asan
cmake -S . -B build-tsan -DCDBS_SANITIZE=thread   && cmake --build build-tsan && ctest --test-dir build-tsan
```

The TSan build first runs a fail-closed preflight; if TSan can't instrument this
toolchain's threads, it fails and the threaded tests don't run (ADR-0013).

MIT licensed (see `LICENSE`). Developed with AI assistance — see the umbrella
`ATTRIBUTIONS.md`.
