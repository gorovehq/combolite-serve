# 6. combolite-core is a commit-pinned git submodule

Date: 2026-12-13

## Status

Accepted.

## Context

ADR-0014 M1 needs combolite-serve to ingest JEV Cost metrics through
combolite-core's `cdb_metrics` engine model. Before any endpoint (M1b-2), the
build-time dependency on core must exist, be reproducible, and be
integrity-anchored. This slice (M1b-1) wires that dependency and proves the
coupling.

Options for pulling in core:

- **Vendored copy** (commit core's source into this repo) — reproducible, but
  heavy, hard to update, and divorces the copy from core's history.
- **CMake `FetchContent` on a branch/tag** — convenient, but a floating ref is a
  supply-chain tampering risk (the resolved source can change under us).
- **Git submodule pinned by commit** — the gitlink records an exact core commit;
  every clone resolves to byte-identical source.

Security analysis of this slice (STRIDE) is dominated by **Tampering /
Supply-chain**: the dependency edge is the attack surface, and an unpinned ref is
the concrete risk. No new *runtime* trust boundary is crossed here (no network
ingest, no untrusted input parsed) — that arrives in M1b-2.

## Decision

Add `gorovehq/combolite-core` as a **git submodule under
`third_party/combolite-core`, pinned by commit**
`9972d86f46703946aaf276bebb1664688b196a46` (the merged `cdb_metrics` commit).
Commit `.gitmodules` + the gitlink. **No `branch`/floating ref** — the commit SHA
is the single integrity anchor (`std-supplychain`, `workflow-git`).

A core upgrade is an explicit, reviewed **pin-bump PR** that moves the gitlink to
a new SHA (documented in `README.md`) — never an implicit update. core is treated
as an external dependency and is **never modified locally**.

## Consequences

- A fresh/isolated clone must run `git submodule update --init --recursive`
  (core has nested submodules: mbedtls, xz, unity) before it can build.
- Builds are reproducible: the gitlink deterministically resolves the exact core
  source; a reviewer sees any core movement as a gitlink change in the diff.
- Updating core is deliberate and auditable (one pin-bump commit), preserving the
  requirement→issue→PR→commit provenance.
- Committing the submodule gitlink and any push are **gated actions**
  (`workflow-gated-actions`): the implementer stops and returns a gate request.
