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
