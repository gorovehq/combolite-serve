# 12. ABI 0.4 — compare-and-swap (CAS), completing the #10 DocStorePort primitives

Date: 2026-12-23

## Status

Accepted (implemented — third and final slice of gorovehq/combolite-serve#10, after
ADR-0010 scan and ADR-0011 delete).

## Context

Scan (ABI 0.2) and delete (ABI 0.3) unblocked `DocStorePort.query` and `.delete`. The last
conformance assertion is **no-lost-update** under concurrency: two writers that each read a
document, compute a new revision, and write must not clobber one another. On a plain
`get` + `put` that is a read-modify-write race (both read rev N, both write rev N+1, one
update is lost). An atomic primitive is required.

## Decision

Add **CAS** as an additive ABI minor bump (0.3 → 0.4): `cdbs_kv_cas(s, key, klen, expected,
elen, new_val, nlen)`. It reads the current value, compares it **byte-for-byte** to
`expected`, and replaces it with `new_val` **only on a match**, as one uninterruptible call.
Returns `CDBS_OK` on swap, `CDBS_E_AGAIN` on mismatch (the caller lost the race — re-read and
retry), `CDBS_E_NOT_FOUND` if absent.

Comparison is on the **whole stored value bytes**, not a parsed revision field, so serve
stays KV-agnostic: the revision/optimistic-concurrency envelope is entirely the jev-storage
adapter's concern (it reads the current envelope, computes the next revision, and CASes the
full new envelope against the one it read). The read, compare, encode of the new value, and
commit reuse the existing get decode path (`dec_buf`) and put encode/commit path (`enc_buf`,
`commit_doc`); the two buffers are distinct, so encoding the replacement never disturbs the
comparison just made.

Python `Store.cas(key, expected, new_value) -> bool` returns `True` on swap and `False` when
the precondition fails (`E_AGAIN` or `NOT_FOUND`) — the idiomatic CAS surface the adapter's
update loop uses.

## Consequences

- With scan + delete + CAS, the jev-storage combolite adapter can implement the **full**
  `DocStorePort` — bounded query, idempotent delete, and no-lost-update update — and join the
  conformance param and the factory (jev-storage#10). This is the last combolite-serve
  blocker for the ADR-in-combolite store path.
- `combolite-serve#10` is complete; ABI is at **0.4**, backward compatible (every slice was
  additive).
- CAS is O(value) for the byte compare; acceptable at the run-metadata/ADR scale this serves.
- The red→green chaos lever (`CDBS_ABI_CHAOS`) turns the swap into a no-op, proving the
  "new value after a successful CAS" assertions are load-bearing (verified: chaos build fails
  those checks).
- Concurrency note: atomicity holds under serve's existing single-handle external
  serialization contract; cross-process/handle atomicity rides on combolite-core's
  transaction, which the swap is committed through.
