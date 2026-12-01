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

## Hard boundary — never link threads into the core

`combolite-core` stays embeddable / no-heap / single-threaded / microcontroller-safe and **must never
be built with threads**. All concurrency + heap-using runtime lives HERE. Core-level concurrency is
stakeholder-approval-gated (ADR-0010). The "core stays embeddable" JEV gate enforces this.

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
- Depends on `combolite-core`; the core's session API (`cdb_db`) must be a **public** header for the
  per-worker-session binding (a core prerequisite tracked separately).

## Slices (ADR-0010)

SV1 pool skeleton (this repo's genesis) → SV2 non-blocking completion API → SV3 async I/O backend
(io_uring/epoll + fallback) → SV4 concurrent-reader fan-out (TSan) → SV5 the JEV enforcement gates.
Multi-writer (MVCC) and core-level concurrency are deferred.
