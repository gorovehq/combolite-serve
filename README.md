# combolite-serve

Async, multithreaded **serving layer** above
[`combolite-core`](https://github.com/gorovehq/combolite-core). The core is a
**dual build** (ADR-0012): its *embeddable* profile stays no-heap /
single-threaded / microcontroller-safe, while its *concurrent* profile
(`CDB_CONCURRENT=ON`, host) MAY use heap/threads in-core. combolite-serve links
the **concurrent** profile and owns the server-class runtime (worker pool,
non-blocking completion API, async I/O); its own primitives stay stdlib-only.

Design: `combolite-core/docs/adr/0010-async-multithreaded-serving-layer.md`;
the JEV metrics coupling: `combolite-core/docs/adr/0014` + this repo's
`docs/adr/0006`–`0008`.

## Status

- **SV1** — worker-pool skeleton (C11 `<threads.h>`, bounded job queue,
  fail-closed, graceful drain). **merged.**
- **SV2** — non-blocking completion API (`cdbs_future`,
  `cdbs_pool_submit_async`). **merged.**
- **M1b step 1 (this slice)** — foundational core↔serve coupling: pin
  `combolite-core` as a submodule, build its concurrent profile, and prove the
  `cdb_metrics` Cost API round-trips from a serve TU (`tests/test_core_link.c`).
  No ingest/read endpoints yet — those are **M1b-2**.
- Next: M1b-2 (SV2-async Cost ingest + read endpoints, server-side tenant
  derivation), SV3 async I/O, SV4 concurrent-reader fan-out (TSan), SV5 the JEV
  enforcement gates.

## Dependency: `combolite-core` (pinned git submodule)

combolite-core is vendored as a **git submodule pinned by commit**, under
`third_party/combolite-core`:

- **The commit SHA is the supply-chain integrity anchor** (ADR-0006,
  `std-supplychain`). The dependency is pinned at an exact commit — **never a
  floating branch or tag** — so every build resolves to byte-identical core
  source. A floating ref would be the tampering risk a pin removes.
- The submodule itself has nested submodules (mbedtls, xz, unity), so an
  isolated clone initializes **recursively** (see Build).

### Updating the pin (explicit, reviewed bump)

A core upgrade is an explicit, reviewed submodule-pin change — one commit that
moves the gitlink to the new SHA — never an implicit/floating update:

```bash
git -C third_party/combolite-core fetch origin
git -C third_party/combolite-core checkout <new-core-commit-sha>
git add third_party/combolite-core        # stages the new gitlink (pin)
git commit -m "build(deps): bump combolite-core pin to <new-core-commit-sha>"
```

Open the bump as its own PR; CI re-runs the gates (including
`test_core_link`) against the new core before it lands.

## Build

```bash
# First time / fresh clone: fetch the pinned core + its nested submodules.
git submodule update --init --recursive

cmake -S . -B build && cmake --build build && ctest --test-dir build
cmake -S . -B build-asan -DCDBS_SANITIZE=address && cmake --build build-asan && ctest --test-dir build-asan
cmake -S . -B build-tsan -DCDBS_SANITIZE=thread   && cmake --build build-tsan && ctest --test-dir build-tsan
```

`CDBS_SANITIZE=address` builds serve **and** the core subbuild with
AddressSanitizer + UBSan, so `test_core_link` runs ASan+UBSan clean.

Serve targets are built with warnings-as-errors (`-Wall -Wextra -Wpedantic
-Werror`) and the standard C hardening set — `-fstack-protector-strong`,
`-fstack-clash-protection`, `-fcf-protection`, PIE, full RELRO + `BIND_NOW`
(`-Wl,-z,relro -Wl,-z,now`), and `_FORTIFY_SOURCE=2` on non-sanitized builds
(it is omitted under `CDBS_SANITIZE`, where the sanitizer already traps the
overflows it guards and would otherwise clash with the interceptors). These
flags are scoped **per serve target**, never applied at directory scope, so they
do not leak into the pinned `combolite-core` / third-party subbuild (ADR-0007).

### Red→green behavioral levers

Each is a CMake `option` (OFF ships) that deliberately breaks one invariant so a
test goes **red**, proving the test is load-bearing:

```bash
# SV2: drop the future completion signal -> poll/wait tests fail.
cmake -S . -B build-rg -DCDBS_SV2_NO_COMPLETE_SIGNAL=ON && cmake --build build-rg && ctest --test-dir build-rg

# M1b-1: corrupt the recorded Cost value -> test_core_link's exact readback fails.
cmake -S . -B build-rg -DCDBS_CORE_LINK_CHAOS=ON && cmake --build build-rg --target test_core_link && ctest --test-dir build-rg -R test_core_link
```

## Tenets (mandatory)

Efficiency · Speed · Security — see `CLAUDE.md`. No external deps beyond the C
stdlib + `combolite-core`; stdlib-only concurrency; crypto = mbedtls (via core);
auth = app-side.

MIT licensed (see `LICENSE`). Developed with AI assistance — see the umbrella
`ATTRIBUTIONS.md`.
