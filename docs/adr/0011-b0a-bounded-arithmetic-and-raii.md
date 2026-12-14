# 11. B0a — bounded arithmetic (CWE-190) & owner-bound allocation (RAII) at the C ABI

Date: 2026-12-14

## Status

Proposed. Companion to ADR-0010 (ABI shape). ADR-0010 fixes *what* crosses the boundary; this
ADR fixes *how it is handled safely* — the discipline that pre-empts the integer-overflow and
leak findings that blocked the prior combined attempt.

## Context

Key/value/cap lengths at the `cdbs_abi` boundary come from an untrusted caller (ultimately
Python). Unchecked size arithmetic is CWE-190 → wild `alloc`/`memcpy` → out-of-bounds write/read
(CWE-787/125); a NULL arg is CWE-476; a partial-open or double-close is a leak (CWE-401) or
double-free (CWE-415). The prior attempt was blocked precisely on CWE-190 and RAII/leak findings,
so these must be designed in from the first line, not retrofitted. Serve is the C11 host layer, so
`cdbs_store` **may** heap-allocate — but heap in the host demands acquire→guard→release discipline
on every path (CLAUDE.md tenet; `topic-resource-management`).

## Decision

- **Explicit MAX constants, validated up front.** Define `CDBS_MAX_KEY_LEN` and
  `CDBS_MAX_VAL_LEN` (and bound `cap` by `CDBS_MAX_VAL_LEN`) as documented public constants.
  `cdbs_kv_put`/`cdbs_kv_get` validate `klen`/`vlen`/`cap` against these **before** any arithmetic,
  allocation, or `memcpy`, rejecting oversize with `CDBS_E_TOO_LARGE` and mutating no state.
  *Rejected: trusting caller-supplied lengths* — the defining CWE-190 mistake. *Rejected: silently
  clamping an oversize length to MAX* — hides caller misuse and causes silent truncation/corruption
  of downstream-sensitive data; fail **closed** (reject), don't fail open (clamp).

- **Checked/saturating arithmetic on every derived size.** Any add/multiply on untrusted lengths
  (e.g. a needed-size computation) uses an overflow-guarded form (compare-against-limit before the
  op, or a `__builtin_*_overflow`/manual check); no bare `a + b` / `a * b` on untrusted sizes
  reaches a size parameter of `memcpy`/`malloc`. *Rejected: relying on `size_t` unsigned
  wraparound being "defined behaviour"* — defined-wrap is still a **logic** overflow (CWE-190): a
  wrapped small result then drives a wild copy. The up-front MAX bound (above) keeps every value
  far from `SIZE_MAX`, so the guard is belt-and-suspenders, not the sole defense.

- **Owner-bound allocation, released on every path (RAII ladder).** `cdbs_store_open` acquires the
  handle (`malloc`), then the namespace copy, then the core `cdb_db` open, in order, with a
  single-exit cleanup ladder (`goto` cleanup idiom): on **any** partial failure it frees exactly
  what was already acquired, in reverse order, and returns the typed error with `*out` set to NULL
  — no half-built handle escapes, no naked `malloc` result stranded. *Rejected: scattered early
  `return` after each `malloc` without a cleanup path* — the exact pattern that leaks on
  partial-open failure. *Rejected: a half-initialized handle handed back on error for the caller to
  clean up* — pushes ownership onto a caller that didn't fully acquire and breaks the
  "`*out` valid iff `CDBS_OK`" contract.

- **Single free, guarded double-close.** `cdbs_store_close` frees all owned resources exactly once
  and poisons/zeroes the owned fields so a second close detects misuse and returns
  `CDBS_E_INVALID_ARG` rather than double-freeing. *Rejected: an unguarded `free`* — double-close
  then double-frees (CWE-415); the guard turns a crash into a typed, testable fail-closed result.

- **Buffer-too-small `get` is exact, not partial.** When `cap < value_len`, `cdbs_kv_get` returns
  `CDBS_E_BUFFER_TOO_SMALL`, sets `*out_len` to the needed size, and copies **nothing** past `cap`.
  *Rejected: partial copy + a truncation flag* — silent data loss and an ambiguous `out_len`
  (copied vs. needed); the clean "needed size, nothing written" contract lets B0b grow-and-retry
  deterministically.

## Consequences

- The CWE-190 and leak/double-free classes are closed by construction: every untrusted length is
  bounded before use, every allocation has one owner and a release on every path, and double-close
  is a typed misuse rather than UB — verified under ASan + UBSan as a merge gate (AC7/AC9/AC10).
- Testability is first-class: each decision maps to a fail-closed branch the C unit test exercises
  (NULL → `INVALID_ARG`, oversize/overflow probe → `TOO_LARGE`, too-small → `BUFFER_TOO_SMALL` +
  `out_len`, partial-open → no leak, double-close → guarded), so coverage reaches every error
  return (AC13).
- A serve-local chaos define (`CDBS_ABI_CHAOS`) that corrupts returned bytes or skips a bound check
  must flip a round-trip/bounds test red (AC11), proving the guards and tests actually bite — a
  guard never seen red is unproven (`topic-deterministic-gates`).
- Cost: the up-front MAX bounds cap a single key/value size at this layer; chosen proportional to
  core limits plus a sane server bound, and extensible later without an ABI break (the constants are
  documented, not implied).
