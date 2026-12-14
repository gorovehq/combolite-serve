# 7. CMake coupling to core's concurrent profile (scoped flags, propagated sanitizer)

Date: 2026-12-13

## Status

Accepted.

## Context

With core pinned as a submodule (ADR-0006), serve's CMake must build and link it.
Constraints:

- core is a **dual build** (ADR-0012). serve is a host serving layer, so it needs
  the **concurrent** profile: `CDB_CONCURRENT=ON` (which requires
  `CDB_PROFILE=host`). The embeddable profile's "no heap/threads in core" gate
  does not apply to this build.
- core exposes its library as the `combolite` target, with `include/` **PUBLIC**
  and `src/` **PRIVATE**. The `cdb_metrics` / `cdb_db` / `cdb_ts` headers live
  under `src/`, so per ADR-0012 serve consumes core `src/` headers **directly**
  (no facade).
- **Flag-leak risk** (requirements §8): serve builds with
  `-Wall -Wextra -Wpedantic -Werror`. Imposed at directory scope, that `-Werror`
  would leak into the core subbuild and its vendored deps (mbedtls/xz) and break
  them — they have their own warning expectations.
- core's own tests (unity) must not be built or registered inside the serve build.

## Decision

- `add_subdirectory(third_party/combolite-core EXCLUDE_FROM_ALL)` after forcing
  the core options in the cache: `CDB_PROFILE=host`, `CDB_CONCURRENT=ON`,
  `CDB_BUILD_TESTS=OFF`.
- **Scope serve's warning flags to serve targets only** — `CDBS_WARNINGS` is
  applied via `target_compile_options` on each serve target, never at directory
  scope — so the core subbuild keeps its own flags.
- **Propagate the sanitizer into core**: `CDBS_SANITIZE=address|undefined` forces
  core's `CDB_SANITIZE=ON`. Because core applies its sanitizer flags **PUBLIC** on
  `combolite`, the serve TU that links it (`test_core_link`) inherits ASan+UBSan —
  so sanitizer flags are set once, in core, never doubled.
- The core-linking test target adds `${core}/src` and `${core}/include` to its
  own include path and links `combolite` (+ `Threads`); it does **not** inherit
  serve's `-Werror`/`-Wpedantic`, since it includes external core headers.
- A missing `third_party/combolite-core/CMakeLists.txt` fails configuration with a
  clear "run `git submodule update --init --recursive`" message.

## Consequences

- serve builds + links core's concurrent host profile; core public + `src/`
  headers are reachable from serve targets.
- SV1/SV2 build options are unchanged in effect (same flags on serve targets);
  only their *placement* moved from directory scope to target scope, which is the
  mechanism that stops the leak.
- A default serve build links core unsanitized; an ASan serve build sanitizes
  both — matching the existing `CDBS_SANITIZE` workflow.
