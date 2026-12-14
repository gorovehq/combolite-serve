cmake_minimum_required(VERSION 3.16)
project(combolite_serve C)

set(CMAKE_C_STANDARD 11)          # <threads.h> / <stdatomic.h> are C11
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

# Serve warning policy. Applied PER SERVE TARGET (not at directory scope) so it
# never leaks into the combolite-core subbuild or its vendored third-party deps
# (ADR-0007: scoping -Werror/-Wpedantic to serve targets). A directory-scope
# add_compile_options() would impose serve's -Werror on core/mbedtls/xz and
# break their build (requirements §8 flag-leak risk).
set(CDBS_WARNINGS -Wall -Wextra -Wpedantic -Werror)

# Hardening flags (rule_0101 / @rules/lang-cpp.md): stack-protector-strong,
# stack-clash protection, control-flow protection, PIE at compile, and full
# RELRO + BIND_NOW + PIE at link. Applied PER SERVE TARGET with the same scoping
# rationale as CDBS_WARNINGS -- never leaked into the core/third-party subbuild.
# _FORTIFY_SOURCE needs optimization AND clashes with the sanitizer interceptors,
# so it is added (with an explicit -O2 -- NOT via CMAKE_BUILD_TYPE, which would
# also define NDEBUG and strip the tests' assert()s) only on non-sanitized builds
# (the sanitizer build already traps the overflows FORTIFY guards against).
set(CDBS_HARDEN_C
    -fstack-protector-strong
    -fstack-clash-protection
    -fcf-protection
    -fPIE)
set(CDBS_HARDEN_LINK
    -pie
    -Wl,-z,relro
    -Wl,-z,now)

# ASan (-DCDBS_SANITIZE=address), UBSan (undefined) or TSan (thread). TSan is the
# data-race gate for the threaded serving code (ADR-0010 gate 6). Scoped to serve
# targets; the core-linking smoke test inherits sanitizers from the core library
# instead (see CDB_SANITIZE propagation below), so flags are never doubled.
set(CDBS_SANITIZE "" CACHE STRING "address | undefined | thread | <empty>")
set(CDBS_SAN_FLAGS "")
if(CDBS_SANITIZE)
  set(CDBS_SAN_FLAGS -fsanitize=${CDBS_SANITIZE} -fno-omit-frame-pointer -g -O1)
else()
  # FORTIFY only on non-sanitized builds (see CDBS_HARDEN_C note above); -O2 makes
  # it effective without pulling in NDEBUG (which would void the tests' assert()s).
  list(APPEND CDBS_HARDEN_C -O2 -D_FORTIFY_SOURCE=2)
endif()

find_package(Threads REQUIRED)

# Red->green behavioral lever (ADR-0010 gate; SV2 design §10): when ON, the future
# completion latch is skipped so the poll/wait tests go RED -- proving the completion
# signal is load-bearing. OFF (default) = green.
option(CDBS_SV2_NO_COMPLETE_SIGNAL
       "Drop the future completion signal (red->green behavioral gate)" OFF)

# Red->green behavioral lever for the core<->serve coupling (ADR-0008): when ON,
# tests/test_core_link.c corrupts the recorded cost value so its exact-readback
# assertion FAILS -- proving the cdb_metrics round-trip is load-bearing, not a
# vacuous pass. OFF (default) = green. Mirrors the CDBS_SV2_NO_COMPLETE_SIGNAL
# pattern; it is serve-local and does NOT reuse core's own CDB_METRICS_CHAOS
# (the pinned core is never modified -- ADR-0006).
option(CDBS_CORE_LINK_CHAOS
       "Corrupt the recorded cost value in test_core_link (red->green gate)" OFF)

# Red->green behavioral lever for the core<->serve ABUSE battery (ADR-0008): when
# ON, tests/test_core_link_abuse.c slips ONE valid sample into the reject-battery
# series, so its "nothing appended" scan assertion (n == 0) FAILS -- proving that
# observation is load-bearing, not a vacuous pass. OFF (default) = green. Same
# serve-local pattern as CDBS_CORE_LINK_CHAOS; the pinned core is never touched.
option(CDBS_CORE_LINK_ABUSE_CHAOS
       "Inject a valid sample into test_core_link_abuse's reject series (red->green gate)" OFF)

# ---------------------------------------------------------------------------
# combolite-core: pinned git submodule, built at its CONCURRENT host profile
# (ADR-0006 pin-by-commit, ADR-0007 CMake coupling). third_party/combolite-core
# is a submodule pinned by commit; an isolated clone must first run
# `git submodule update --init --recursive`.
# ---------------------------------------------------------------------------
if(NOT EXISTS ${CMAKE_CURRENT_SOURCE_DIR}/third_party/combolite-core/CMakeLists.txt)
  message(FATAL_ERROR
    "third_party/combolite-core is empty -- run "
    "`git submodule update --init --recursive` in the repository root.")
endif()

# Force the core's build options before adding it: concurrent host profile, its
# own tests off (serve drives it), sanitizer mirrored from CDBS_SANITIZE.
set(CDB_PROFILE host CACHE STRING "combolite-core build profile (ADR-0007)" FORCE)
set(CDB_CONCURRENT ON CACHE BOOL "combolite-core concurrent profile (ADR-0007)" FORCE)
set(CDB_BUILD_TESTS OFF CACHE BOOL "core's own tests off in the serve build" FORCE)
if(CDBS_SANITIZE STREQUAL "address" OR CDBS_SANITIZE STREQUAL "undefined")
  set(CDB_SANITIZE ON CACHE BOOL "propagate serve sanitizer to the core subbuild" FORCE)
else()
  set(CDB_SANITIZE OFF CACHE BOOL "propagate serve sanitizer to the core subbuild" FORCE)
endif()
add_subdirectory(third_party/combolite-core EXCLUDE_FROM_ALL)

# ADR-0012: the core exposes src/ only as PRIVATE on the `combolite` target, so a
# serve TU that drives a cdb_db includes the core src/ headers (cdb_metrics.h,
# cdb_db.h, cdb_ts.h, cdb_faultenv.h, ...) directly, plus the public include/ dir.
set(CDBS_CORE_SRC ${CMAKE_CURRENT_SOURCE_DIR}/third_party/combolite-core/src)
set(CDBS_CORE_INC ${CMAKE_CURRENT_SOURCE_DIR}/third_party/combolite-core/include)

# ---------------------------------------------------------------------------
# serve library + SV1/SV2 tests (unchanged behavior; flags now target-scoped).
# ---------------------------------------------------------------------------
add_library(cdbs_serve STATIC src/cdbs_pool.c src/cdbs_future.c)
target_include_directories(cdbs_serve PUBLIC include)
target_compile_options(cdbs_serve PRIVATE ${CDBS_WARNINGS} ${CDBS_HARDEN_C} ${CDBS_SAN_FLAGS})
target_link_options(cdbs_serve PUBLIC ${CDBS_SAN_FLAGS})
target_link_libraries(cdbs_serve PUBLIC Threads::Threads)
if(CDBS_SV2_NO_COMPLETE_SIGNAL)
  target_compile_definitions(cdbs_serve PRIVATE CDBS_SV2_NO_COMPLETE_SIGNAL)
endif()

enable_testing()

add_executable(test_pool tests/test_pool.c)
target_compile_options(test_pool PRIVATE ${CDBS_WARNINGS} ${CDBS_HARDEN_C} ${CDBS_SAN_FLAGS})
target_link_options(test_pool PRIVATE ${CDBS_HARDEN_LINK})
target_link_libraries(test_pool PRIVATE cdbs_serve)
add_test(NAME test_pool COMMAND test_pool)

add_executable(test_future tests/test_future.c)
target_compile_options(test_future PRIVATE ${CDBS_WARNINGS} ${CDBS_HARDEN_C} ${CDBS_SAN_FLAGS})
target_link_options(test_future PRIVATE ${CDBS_HARDEN_LINK})
target_link_libraries(test_future PRIVATE cdbs_serve)
add_test(NAME test_future COMMAND test_future)

# ---------------------------------------------------------------------------
# core<->serve coupling smoke test (ADR-0008): proves the submodule is present +
# pinned, the concurrent build links, and the cdb_metrics API round-trips from a
# serve TU. Sanitizers are inherited from `combolite` (CDB_SANITIZE PUBLIC), so
# an ASan+UBSan serve build makes this test ASan+UBSan clean. serve's -Werror is
# deliberately NOT imposed here (this TU includes external core headers).
# ---------------------------------------------------------------------------
add_executable(test_core_link tests/test_core_link.c)
# Hardening is applied, but the sanitizer flags are NOT added here: this TU
# inherits -fsanitize from the `combolite` target (PUBLIC), so adding CDBS_SAN_FLAGS
# to compile-only (without the matching link flags) would break the TSan link.
target_include_directories(test_core_link PRIVATE ${CDBS_CORE_SRC} ${CDBS_CORE_INC})
target_compile_options(test_core_link PRIVATE -Wall -Wextra ${CDBS_HARDEN_C})
target_link_options(test_core_link PRIVATE ${CDBS_HARDEN_LINK})
target_link_libraries(test_core_link PRIVATE combolite Threads::Threads)
if(CDBS_CORE_LINK_CHAOS)
  target_compile_definitions(test_core_link PRIVATE CDBS_CORE_LINK_CHAOS)
endif()
add_test(NAME test_core_link COMMAND test_core_link)

# core<->serve coupling ABUSE battery (ADR-0008): the adversarial complement to
# the smoke test. Drives the pinned core's cdb_metrics Cost API from a serve TU
# with hostile/boundary inputs and asserts the documented fail-closed contract
# (typed rejection, nothing partially appended, read-side OK/0 + BUFFER_TOO_SMALL).
# Linked + instrumented exactly like test_core_link so it also runs under
# ASan+UBSan and contributes to the coverage profile.
add_executable(test_core_link_abuse tests/test_core_link_abuse.c)
target_include_directories(test_core_link_abuse PRIVATE ${CDBS_CORE_SRC} ${CDBS_CORE_INC})
target_compile_options(test_core_link_abuse PRIVATE -Wall -Wextra ${CDBS_HARDEN_C})
target_link_options(test_core_link_abuse PRIVATE ${CDBS_HARDEN_LINK})
target_link_libraries(test_core_link_abuse PRIVATE combolite Threads::Threads)
if(CDBS_CORE_LINK_ABUSE_CHAOS)
  target_compile_definitions(test_core_link_abuse PRIVATE CDBS_CORE_LINK_ABUSE_CHAOS)
endif()
add_test(NAME test_core_link_abuse COMMAND test_core_link_abuse)
