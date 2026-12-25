# combolite-serve — project rules

> Inherits the master SSDLC ruleset (`~/.claude/CLAUDE.md`) automatically. The async, multithreaded
> serving layer above the embeddable `combolite-core`. Architecture: `combolite-core/docs/adr/0010`.

## Project tenets — MANDATORY, ENFORCED (inherited from combolite-core)

**Efficiency, Speed, Security** are paramount and mandatory (see `combolite-core/CLAUDE.md`). For the
serving layer specifically:

- **Efficiency** — lean: **no external dependencies** beyond `combolite-core` + the C stdlib; **stdlib-
  only concurrency** (C11 `<threads.h>` / pthreads); bounded queues/pools (no unbounded growth);
  never roll crypto/auth (crypto = mbedtls via the core; auth = app-side / vetted).
- **Speed** — fast by design: a **non-blocking API** (the public API never blocks the caller's thread),
  a worker pool + async I/O runtime (io_uring/epoll + portable fallback); locks held only to hand work
  across, never across a job body or I/O; **performance budgets + no-regression** on hot paths.
- **Security** — fail-closed: validate every client boundary (this is a new trust boundary — threat-
  model it per `@~/.claude/rules/workflow-threat-model.md` + `@~/.claude/rules/std-zero-trust.md`); a
  full/shutting-down pool rejects fail-closed; graceful drain (no job dropped, no thread leaked);
  **TSan** on all threaded code; fuzz/chaos on request parsing.

## Core is a dual build (ADR-0012)

`combolite-core` is a **dual build**: the **embeddable** profile (`CDB_CONCURRENT=OFF`, default) stays
no-heap / single-threaded / microcontroller-safe — the "no malloc/threads in core" gate runs on THAT
build; the **concurrent** profile (`CDB_CONCURRENT=ON`) MAY use heap/threads in-core. combolite-serve
links the **concurrent** profile and **consumes the core by including its `src/` headers directly** (no
facade — ADR-0012 superseded ADR-0011). combolite-serve still owns the server-class runtime (pool,
non-blocking API, async I/O) and remains stdlib-only for its own primitives.

## Applied rule modules
@~/.claude/rules/lang-cpp.md
@~/.claude/rules/topic-concurrency.md
@~/.claude/rules/topic-resource-management.md
@~/.claude/rules/topic-reliability.md
@~/.claude/rules/topic-performance.md
@~/.claude/rules/topic-realtime.md
@~/.claude/rules/std-owasp-proactive.md
@~/.claude/rules/std-cwe.md
@~/.claude/rules/std-zero-trust.md
@~/.claude/rules/std-supplychain.md
@~/.claude/rules/topic-testing.md
@~/.claude/rules/topic-deterministic-gates.md
@~/.claude/rules/workflow-threat-model.md
@~/.claude/rules/workflow-cicd.md

## Build / test

- C11, `-Wall -Wextra -Wpedantic -Werror`. `cmake -DCDBS_SANITIZE=address` (ASan+UBSan) and
  `-DCDBS_SANITIZE=thread` (TSan, the data-race gate) are both merge-blocking for threaded code.
- **Threaded code uses POSIX pthreads, never C11 `<threads.h>`** (`pthread_create`/`pthread_mutex`/
  `pthread_cond`). TSan does not instrument C11 `thrd_create` threads — they SEGV at worker entry, so
  the gate can't run on them (ADR-0013, serve#16). Keep new threaded code on `pthread_*`.
- The TSan build runs a fail-closed **preflight** (`tests/tsan_preflight.c`, a required CTest setup
  fixture) that exercises a cross-thread heap access under instrumentation before the gate's verdict
  is trusted: if the TSan runtime can't instrument this toolchain's threads it fails with a clear
  message and leaves the threaded tests un-run, instead of a confusing mid-suite SEGV.
  `-DCDBS_TSAN_PREFLIGHT_CHAOS=ON` is its red→green lever (serve#16, ADR-0013).
- Depends on `combolite-core` (concurrent profile); binds per-worker sessions by including the core's
  `src/cdb_db.h` directly (ADR-0012 — no facade, no public-header prerequisite).

## Slices (ADR-0010)

SV1 pool skeleton (this repo's genesis) → SV2 non-blocking completion API → SV3 async I/O backend
(io_uring/epoll + fallback) → SV4 concurrent-reader fan-out (TSan) → SV5 the JEV enforcement gates.
Multi-writer (MVCC) and core-level concurrency are deferred.
