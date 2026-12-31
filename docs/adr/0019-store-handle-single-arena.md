# ADR-0019: single arena for the serve store handle (one malloc / one free)

- Status: proposed (human review)
- Issue: gorovehq/combolite-serve#42
- Supersedes / amends: none (implementation detail of the handle introduced across ADR-0010..0018)

## Context

The `cdbs_store` handle allocated ~15 fixed-size buffers — the core config/work buffers (pager arena,
nodes, free list, record buffer, catalog work/entries/page, doc/table/vec buffers, vec work, doc
stage, encode/decode scratch), the in-handle key-index array, and the namespace string — with ~15
separate `malloc`/`calloc` calls, a 15-way NULL check at open, and a 15-line `free` cluster at close.
Every slice that added a model (graph #38, vector #40) lengthened both the alloc list and the free
cluster. That is a repeated-free smell and a wide partial-failure surface: a missed `free` leaks, and
the "did I free everything?" check is by inspection, not by construction.

All of those buffers share **exactly one lifetime** — born at `cdbs_store_open`, released at
`cdbs_store_close`. That is the textbook case for an arena.

(Scope note: this is a **serve host-layer** change. `combolite-core` stays no-heap in the embeddable
profile — gate-enforced — and is untouched. The core *facade* already uses a bump allocator; only the
serve handle is refactored here, per the owner's decision to keep the scope to the serve handle.)

## Decision

Back every fixed-size, handle-lifetime buffer with **one arena**:

- `store_alloc_buffers` computes each region's size (unchanged), reserves them in one offset-carved
  layout — each region aligned to `_Alignof(max_align_t)` so typed aliases (pager nodes, index
  entries, key slots) are correctly aligned — with a single overflow-checked pass (`arena_reserve`,
  CWE-190), then **one `malloc`** and **one `memset`** (the zero covers the former `calloc` regions).
  The typed members (`s->nodes`, `s->index`, `s->ns`, …) become **aliases into the arena**; none is
  owned on its own. The namespace string lives in the arena too (no separate `strdup`).
- `store_free` frees **one block** (`s->mem`). Partial-failure at open is a single branch (the
  layout fails closed before the malloc, or the malloc fails).
- **Not** in the arena: the per-key `index[i].key` strings, which are dynamic (allocated/freed by
  `kv_put` at runtime) — they keep their own free loop.

**Debug/runtime leak counter (owner decision):** a single atomic counter of live arenas,
`cdbs_debug_live_stores()` — one per open, minus one per close, back to 0 when all handles close;
`store_free` asserts the arena is not double-freed. It is TSan-clean (atomic) and cheap. **ASan +
LeakSanitizer remains the authoritative leak gate** (serve merge gate); this counter is the
belt-and-suspenders runtime guard the arena makes cheap, and it is exercised deterministically by a
test rather than trusted.

## Why not the alternatives

- *Tracked registry + per-ptr free loop* — still N mallocs (N failure points) and more machinery;
  weaker than ASan for leaks. The arena removes the failure points outright.
- *Leave as-is* — correct, but the repeated-free cluster grows with every model slice and the
  partial-failure check stays by-inspection.

## Tests

Behaviour-preserving: the whole existing suite (document/graph/vector read+write, CAS race, inspection)
stays green as the characterization net. `tests/test_store_arena.c` drives the new counter: opening N
stores raises it to N, closing all returns it to 0. **red→green** chaos lever `CDBS_ARENA_CHAOS` (a
separate `test_store_arena_chaos` target, `WILL_FAIL`, with leak detection disabled so the assert is
the failure) skips one close, so "live arenas back to baseline" must fail — proving the counter
observes a never-freed arena.

Gates green: ASan+UBSan 11/11 and TSan 12/12 — ASan confirms the arena layout has no out-of-bounds and
no leak; TSan confirms the atomic counter is race-free.

## Consequences

One place to reason about handle allocation and one free at teardown; adding a future buffer is one
`arena_reserve` + one alias, not another malloc/NULL-check/free triple. The handle holds one owned
allocation (`mem`) plus the dynamic key strings.
