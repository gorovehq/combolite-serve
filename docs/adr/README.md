# Architecture Decision Records — combolite-serve

Module-local ADRs for the async/multithreaded serving layer above combolite-core. The
founding design is `combolite-core/docs/adr/0010-async-multithreaded-serving-layer.md`;
decisions local to this module live here as `000N-*.md` (ADR-0001).

New contributors read the log in order. Status is `Proposed` → `Accepted` →
(`Superseded by 000M`). ADRs are **append-only** — superseded, never rewritten.

| # | Title | Status | Date |
|---|---|---|---|
| [0001](0001-record-architecture-decisions.md) | Record architecture decisions | Accepted | 2026-12-01 |
| [0002](0002-sv2-completion-handle-ownership.md) | SV2 completion handle & ownership | Proposed | 2026-12-13 |
| [0003](0003-sv2-future-fsm.md) | SV2 future finite-state machine | Proposed | 2026-12-13 |
| [0004](0004-sv2-async-model.md) | SV2 async model — the serving API never blocks the caller | Proposed | 2026-12-13 |
| [0005](0005-sv2-shutdown-async-semantics.md) | SV2 shutdown async semantics | Proposed | 2026-12-13 |
| [0006](0006-combolite-core-pinned-submodule.md) | combolite-core is a commit-pinned git submodule | Accepted | 2026-12-13 |
| [0007](0007-cmake-core-concurrent-coupling.md) | CMake coupling to core's concurrent profile (scoped flags, propagated sanitizer) | Accepted | 2026-12-13 |
| [0008](0008-core-link-smoke-test.md) | core↔serve coupling smoke test (host env round-trip + red→green lever) | Accepted | 2026-12-13 |
| [0009](0009-async-python-binding-datastoreport.md) | Async Python binding — DataStorePort (C ABI port + cffi/ctypes adapter) | Proposed | 2026-12-13 |
| [0010](0010-b0a-c-abi-kv-port.md) | B0a — C ABI (port) for KV over core `cdb_doc` | Proposed | 2026-12-14 |
| [0011](0011-b0a-bounded-arithmetic-and-raii.md) | B0a — bounded arithmetic (CWE-190) & owner-bound allocation (RAII) at the C ABI | Proposed | 2026-12-14 |
| [0012](0012-b0b-cffi-adapter.md) | B0b — cffi API-mode Python adapter over the C ABI | Proposed | 2026-12-14 |
| [0014](0014-binary-kv-keys-in-body-field.md) | Binary KV keys stored as a body field, not the document summary (issue #24) | Proposed | 2026-12-27 |
| [0015](0015-abi-0-5-read-only-inspection.md) | ABI 0.5 — read-only multi-model inspection (catalog enumeration + row read) | Accepted | 2026-12-29 |
| [0016](0016-python-read-adapter-and-value-decoder.md) | Python read adapter (collections / scan_rows) + canonical value decoder | Accepted | 2026-12-29 |
| [0017](0017-abi-0-6-graph-read-write.md) | ABI 0.6 — graph/link read + write (first writable non-document model; #38, extends #34/#19) | Proposed | 2026-12-31 |
| [0018](0018-abi-0-7-vector-read-write.md) | ABI 0.7 — vector read + write (f32; k-NN search + live scan; #40, extends #32/#19) | Proposed | 2026-12-31 |
| [0019](0019-store-handle-single-arena.md) | Single arena for the store handle (one malloc/one free + debug leak counter; #42) | Proposed | 2026-12-31 |
| [0020](0020-abi-0-8-timeseries-read-write.md) | ABI 0.8 — time-series read + write (metric lane, single f64 field; #44) | Proposed | 2026-12-31 |
| [0021](0021-abi-0-9-relational-write.md) | ABI 0.9 — relational table write (create + typed row insert; completes relational, read is 0.5; #46) | Proposed | 2026-12-31 |
| [0022](0022-abi-0-10-vector-element-types.md) | ABI 0.10 — vector element types beyond f32 (f16/bf16/i8; extends 0.7; #48) | Proposed | 2026-12-31 |
| [0023](0023-abi-0-11-enclave-lane.md) | ABI 0.11 — enclave lane: confidential document stores (keyed open + create/open + encrypted docs; completes the 6 models; #50) | Proposed | 2026-12-31 |

> Note: ADRs 0006–0009 are merged on `main`; this B0a branch was cut before them and carries only
> 0001–0005 locally plus the B0a records 0010–0011 — the index lists the canonical `main` sequence
> these rows merge into. The B0b record (0012) adds the Python cffi adapter over that merged port.
