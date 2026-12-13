# Security Policy

## Reporting a Vulnerability

Please report security vulnerabilities **privately**, never in a public issue or
pull request. Open a private security advisory:

- https://github.com/gorovehq/combolite-serve/security/advisories/new

Include a description, affected version/commit, reproduction steps, and impact.
We triage promptly, fix under embargo, and publish an advisory with a patched
release and credit.

## Scope

combolite-serve is the **concurrent serving layer** above the embeddable
combolite-core datastore (ADR-0010). Security-relevant areas: the worker pool
and job queue (bounded, fail-closed), per-worker core sessions, and — as the
async API grows — request handling and any network/IPC seam. The embeddable core
and its at-rest cryptography are covered by combolite-core's policy; secrets/keys
are caller-provided at the API boundary, never read from the environment.

## Supported Versions

Pre-1.0: only the latest `main` is supported. Security fixes land on `main`.
