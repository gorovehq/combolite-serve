# 1. Record architecture decisions

Date: 2026-12-01

## Status

Accepted.

## Context

combolite-serve is the async/multithreaded serving layer above combolite-core.
Significant decisions should be recorded as ADRs, like combolite-core.

## Decision

Use Architecture Decision Records. The founding design for this module is
`combolite-core/docs/adr/0010-async-multithreaded-serving-layer.md`; module-local
decisions live here as `000N-*.md`.

## Consequences

Decisions are traceable; new contributors read the ADR log.
