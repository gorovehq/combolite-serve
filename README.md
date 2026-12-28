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
| B0a | C ABI for key-value storage (`cdbs_abi`, now at 0.5) | done |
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
a core table: an opaque `cdbs_store` handle (no core pointer leaks),
caller-owned buffers, typed `cdbs_status`, fail-closed and bounded (CWE-190
guarded).

| Function | Purpose | Since |
|---|---|---|
| `cdbs_store_open` / `cdbs_store_close` | open (creating if absent) / close a store | 0.1 |
| `cdbs_kv_put` / `cdbs_kv_get` | upsert / read a value | 0.1 |
| `cdbs_kv_count` / `cdbs_kv_key_at` | enumerate keys (no ordering guarantee) | 0.2 |
| `cdbs_kv_del` | delete a key | 0.3 |
| `cdbs_kv_cas` | atomic compare-and-swap; `CDBS_E_AGAIN` means re-read and retry | 0.4 |
| `cdbs_store_refresh` | make this handle's reads show every write committed so far | 0.5 |
| `cdbs_store_migrate` | copy a store written by ABI 0.4 or earlier into a new one | 0.5 |

Several handles, in one process or several, may use one store. A key exists at
most once, and writes are always checked against the others' writes. Reads can lag
behind other handles, with no upper limit for a handle that only reads: call
`cdbs_store_refresh` when current data matters.

Limits: keys 1–512 bytes of any value, values up to 64 KiB, namespace labels 1–128
bytes (the core currently accepts at most 64).
The namespace is an **unauthenticated label, not a security boundary** (until
B3).

Design: `docs/design/b0a-c-abi-kv-port.md` and the records in `docs/adr/`; the
storage layout is ADR-0014.

#### Stores written by ABI 0.4 or earlier

ABI 0.5 stores data differently. It refuses to open an older store
(`CDBS_E_OLD_LAYOUT`, `OldLayout` in Python) and leaves it alone. Copy it first:

```python
from combolite_serve import DuplicateKeys, Store

try:
    print(Store.migrate("data/old", "data/new", "my-namespace"))
except DuplicateKeys as e:
    print(e.duplicates)  # every value's size and SHA-256
```

- Stop every program that uses the old store before you start.
- The new store appears only once every key and value was compared with the old one.
  The old one keeps its data, so it is your backup; it needs disk space for both.
- Each call copies one namespace. The result names the other stores in the file.
- Old revisions of values and the audit log are not copied.
- Older versions could store a key twice. The migration then stops and lists the
  values. With `keep_readable=True` it copies the value that the old version returns
  after reopening the store; the others remain in the old store only.
- After a crash, a folder named `<new>.migrating-…` may be left. It can be deleted.

### `combolite_serve` — the Python cffi adapter (slice B0b)

`python/combolite_serve/` is a thin, **synchronous** Python package binding the
`cdbs_abi` C ABI via **cffi (API mode)** — a compiled `_cdbs` extension linked
against the merged shared library (ADR-0012). It exposes a typed `Store` (`open`
/ `put` / `get` / `delete` / `keys` / `cas` / `refresh` / `migrate` / `close`, `bytes` keys and values,
context-manager usable; one `Store` per thread) that maps every `cdbs_status` to
a precise typed outcome: a value, `None` (not found), a `bool` (`delete`:
existed; `cas`: swapped), or a typed exception (`CdbsError` and its subclasses
`InvalidArg` / `NoMem` / `TooLarge` / `Shutdown` / `Again` / `Internal` /
`OldLayout` / `DuplicateKeys` / `AlreadyExists` / `NotFound` / `StoreClosed`). The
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
