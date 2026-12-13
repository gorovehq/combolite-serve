# 2. SV2 completion handle & ownership

Date: 2026-12-13

## Status

Proposed.

## Context

ADR-0010 slice SV2 / ADR-0014 M0 adds a non-blocking submit returning a completion handle.
combolite-serve is the host profile (heap allowed; the embeddable core stays no-heap). The
handle is shared between the caller (polls/waits/releases) and a worker (writes completion) —
its free must be race-free regardless of which finishes first, and must not leak or allow a
use-after-free on misuse.

## Decision

- Completion handle = opaque heap-allocated `cdbs_future`, one small allocation per
  `cdbs_pool_submit_async`.
- **Dual-reference refcount = 2** at creation (caller ref + pool/worker ref). The block is
  freed by whichever party drops the **last** reference (atomic decrement observing old value
  1). A party never touches the block after dropping its own ref; its ref keeps the count ≥ 1
  until it drops → neither party can free under the other. Free is ordering-race-free.
- Caller ref dropped by explicit `cdbs_future_release` (fail-closed on NULL / detected repeat).
  Pool ref dropped by the worker in `complete`/`failclose`. Pre-publish failures reclaim via
  `cdbs__future_destroy` (nothing handed out).
- **No retained future list** — the pool references a future only while queued/in-flight, so
  future memory is bounded by `queue_cap + workers`, not unbounded.
- **Result is caller-owned pass-through**: the future stores the `void*` value only; release
  frees only the control block, never `arg`/`result`. combolite-serve never copies, logs,
  serializes, or inspects payloads (data classification §6).

## Alternatives considered

- **Caller-provided (no-heap) storage** — deferred; no consumer need in the host profile.
- **Pool owns a list of all futures, freed at shutdown** — rejected: unbounded growth under a
  long-running server, violating the bounded/DoS tenet, and it only buys a marginally simpler
  double-release guard.

## Consequences

Leak-free and UAF-free under ASan; race-free free under TSan. Double-release is guarded
fail-closed for a live block; releasing an already-freed (post-completion-released) handle is a
documented contract violation, as with double-free.
