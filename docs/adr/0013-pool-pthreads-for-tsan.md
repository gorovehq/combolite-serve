# 13. Pool/future threading primitives: POSIX pthreads over C11 `<threads.h>` (TSan-instrumentable)

Date: 2026-12-24

## Status

Accepted.

## Context

serve mandates a **merge-blocking ThreadSanitizer (TSan) data-race gate** on all
threaded code (combolite-serve `CLAUDE.md`; the Security tenet, ADR-0010 gate 6).
The worker pool (SV1, `src/cdbs_pool.c`) and the completion-future latch (SV2,
`src/cdbs_future.c`) were built on C11 `<threads.h>` — `thrd_create`/`thrd_join`,
`mtx_t`, `cnd_t`, `cnd_timedwait`.

The TSan gate could not actually run on that code: `test_pool` and `test_future`
**SEGV at worker-thread entry** under TSan (serve#16). Root cause, pinned by
bisection (gcc-14 `libtsan2` 14.2.0-19 **and** stock clang-18; ASLR on and off):

| thread create | memory the worker touches | result |
|---|---|---|
| `pthread_create` | cross-thread heap (parent-allocated) | clean |
| `thrd_create` | own stack | clean |
| `thrd_create` | own heap (self-allocated) | clean |
| `thrd_create` | **cross-thread heap** (parent-allocated, passed as arg) | **SEGV `0x18`** |

**TSan does not (fully) instrument C11 `thrd_create` threads.** TSan establishes the
parent→child happens-before and publishes the parent's shadow memory state only
through its intercepted `pthread_create`. A `thrd_create` child has no such setup, so
its first access to heap allocated by another thread computes an unmapped shadow cell
and faults (read at `~0x18`, the zero page). The pool trips this exactly:
`cdbs_pool_create` (main thread) `calloc`s the `cdbs_pool`, spawns workers via
`thrd_create`, and each worker's first act is `mtx_lock(&p->lock)` — cross-thread
heap. This is a **TSan↔C11-threads tooling gap, not a data race in serve**; the pool
code is correct, but the mandated gate was unenforceable.

(An earlier triage misattributed the crash first to the swiftly clang-21 TSan runtime,
then to ASLR; both were disproven and retracted on serve#16. The real build uses
gcc-14 + `libtsan2`, and the crash reproduces under stock clang-18 and survives
`setarch -R`.)

## Decision

Switch serve's threading and synchronization primitives from C11 `<threads.h>` to
**POSIX pthreads**:

- `thrd_t`/`thrd_create`/`thrd_join` → `pthread_t`/`pthread_create`/`pthread_join`
  (thread start routines return `void *`).
- `mtx_t`/`mtx_init`(`mtx_plain`)/`mtx_lock`/`mtx_unlock`/`mtx_destroy` →
  `pthread_mutex_t`/`pthread_mutex_init(…, NULL)`/`pthread_mutex_{lock,unlock,destroy}`.
- `cnd_t`/`cnd_init`/`cnd_wait`/`cnd_signal`/`cnd_broadcast`/`cnd_destroy` →
  `pthread_cond_t`/`pthread_cond_{init,wait,signal,broadcast,destroy}`.
- `cnd_timedwait` → `pthread_cond_timedwait`; `thrd_timedout` → `ETIMEDOUT`,
  `thrd_success` → `0`. The deadline is still computed with
  `timespec_get(&ts, TIME_UTC)`, which matches `pthread_cond_timedwait`'s default
  `CLOCK_REALTIME`, so the bounded-wait semantics are byte-for-byte preserved.
- `thrd_yield()` in the tests → `sched_yield()`.

Scope: `src/cdbs_pool.c`, `src/cdbs_future.c`, `tests/test_pool.c`,
`tests/test_future.c`, and the doc comments on the two public headers. No public API
changes — `cdbs_pool` and `cdbs_future` are opaque; the primitives are internal.
`Threads::Threads` is already linked (ADR-0007), so no CMake change is needed.

**Rationale.** pthreads is TSan's natively-intercepted target, so the mandated gate
runs. serve's Efficiency tenet already lists **"stdlib-only concurrency (C11
`<threads.h>` / pthreads)"** as the allowed set — pthreads is a pre-approved
primitive, not a new dependency. The serving host is POSIX (io_uring/epoll, ADR-0010),
so dropping the C11-threads abstraction costs no real portability.

**Alternatives rejected:**

- A TSan-only `thrd_create`→`pthread_create` interceptor shim — fragile and
  toolchain-version-dependent; it would hide the same gap behind a wrapper.
- Excluding C11-threads code from the TSan gate — guts a merge-blocking security gate
  (unacceptable under the Security tenet).

## Consequences

- **The TSan data-race gate now runs and is green:** `test_pool` + `test_future` pass
  under gcc-14 TSan with **zero races reported** — which also confirms no genuine data
  race was hiding behind the tooling gap (serve#16 item-3). ASan+UBSan and the plain
  build remain green (3/3 each).
- **Red→green proof (the gate is load-bearing):** the pre-fix C11-`<threads.h>` pool
  SEGVs under TSan (exit 141); the pthreads pool passes. The gate was demonstrated to
  go red on the old code and green on the new — it is not a silent pass.
- The three tenets hold: still stdlib-only, no new dependency, bounded, fail-closed;
  lock placement and drain/shutdown semantics (ADR-0005) are unchanged — only the
  primitive names moved.
- Regression guard: new threaded code in serve uses pthreads, not C11 `<threads.h>`,
  so it stays TSan-instrumentable. Recorded in `CLAUDE.md` (Build / test).
