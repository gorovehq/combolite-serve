cmake_minimum_required(VERSION 3.16)
project(combolite_serve C)

set(CMAKE_C_STANDARD 11)          # <stdatomic.h> is C11
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

# Serve warning policy, applied PER SERVE TARGET (not directory scope) so it never
# leaks into the combolite-core subbuild or its vendored deps (ADR-0007). A
# directory-scope add_compile_options() would impose serve's -Werror on core and
# break its build. TUs that include core src/ headers (ADR-0012) use a relaxed
# CDBS_WARNINGS_CORE set, since the core headers are not built to serve's
# -Wpedantic.
set(CDBS_WARNINGS -Wall -Wextra -Wpedantic -Werror)
set(CDBS_WARNINGS_CORE -Wall -Wextra)

# ASan (-DCDBS_SANITIZE=address) or TSan (-DCDBS_SANITIZE=thread). TSan is the
# data-race gate for the threaded serving code (ADR-0010 gate 6). Scoped to serve
# targets; core-linking targets inherit the sanitizer from the `combolite` target
# (CDB_SANITIZE propagation below) instead, so flags are never doubled.
set(CDBS_SANITIZE "" CACHE STRING "address | undefined | thread | <empty>")
set(CDBS_SAN_FLAGS "")
if(CDBS_SANITIZE)
  set(CDBS_SAN_FLAGS -fsanitize=${CDBS_SANITIZE} -fno-omit-frame-pointer -g -O1)
endif()

# Source-based coverage for the ABI (gcov/gcc --coverage). OFF ships; the B0a
# coverage gate build turns it ON for cdbs_abi + test_abi only.
option(CDBS_COVERAGE "Instrument the B0a ABI + its test with gcov coverage" OFF)
set(CDBS_COV_FLAGS "")
if(CDBS_COVERAGE)
  set(CDBS_COV_FLAGS --coverage -O0 -g)
endif()

find_package(Threads REQUIRED)

# Red->green behavioral lever (SV2): when ON, the future completion latch is
# skipped so the poll/wait tests go RED, proving the completion signal is
# load-bearing. OFF (default) = green.
option(CDBS_SV2_NO_COMPLETE_SIGNAL
       "Drop the future completion signal (red->green behavioral gate)" OFF)

# Red->green behavioral lever for the B0a ABI (ADR-0011): when ON, cdbs_abi
# corrupts a returned byte and skips the length bound checks, so
# test_put_get_byte_exact and test_oversize_length_rejected go RED -- proving the
# byte-exact + bounds assertions are load-bearing. OFF (default) = green. The
# lever is serve-local; the pinned core is never modified.
option(CDBS_ABI_CHAOS
       "Corrupt returned bytes / skip the ABI bound checks (red->green gate)" OFF)

# ---------------------------------------------------------------------------
# combolite-core: pinned git submodule, built at its CONCURRENT host profile
# (ADR-0006 pin-by-commit, ADR-0007 CMake coupling, ADR-0012 direct src include).
# An isolated clone must first run `git submodule update --init --recursive`.
# ---------------------------------------------------------------------------
if(NOT EXISTS ${CMAKE_CURRENT_SOURCE_DIR}/third_party/combolite-core/CMakeLists.txt)
  message(FATAL_ERROR
    "third_party/combolite-core is empty -- run "
    "`git submodule update --init --recursive` in the repository root.")
endif()

# The B0a ABI ships as a SHARED library (B0b's cffi binds the .so). Embedding the
# static `combolite` AND its vendored static deps (mbedcrypto, liblzma) into a
# shared object needs every core object to be position-independent, so force PIC
# across the whole core subbuild BEFORE adding it. (Harmless for the serving host
# layer; the embeddable MCU core is unaffected -- this is the serve lane only.)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

set(CDB_PROFILE host CACHE STRING "combolite-core build profile (ADR-0007)" FORCE)
set(CDB_CONCURRENT ON CACHE BOOL "combolite-core concurrent profile (ADR-0007)" FORCE)
set(CDB_BUILD_TESTS OFF CACHE BOOL "core's own tests off in the serve build" FORCE)
if(CDBS_SANITIZE STREQUAL "address" OR CDBS_SANITIZE STREQUAL "undefined")
  set(CDB_SANITIZE ON CACHE BOOL "propagate serve sanitizer to the core subbuild" FORCE)
else()
  set(CDB_SANITIZE OFF CACHE BOOL "propagate serve sanitizer to the core subbuild" FORCE)
endif()
add_subdirectory(third_party/combolite-core EXCLUDE_FROM_ALL)

# ADR-0012: core exposes src/ only PRIVATE on `combolite`, so a serve TU that
# drives a cdb_db includes the core src/ + public include/ dirs directly.
set(CDBS_CORE_SRC ${CMAKE_CURRENT_SOURCE_DIR}/third_party/combolite-core/src)
set(CDBS_CORE_INC ${CMAKE_CURRENT_SOURCE_DIR}/third_party/combolite-core/include)

# ---------------------------------------------------------------------------
# serve library + SV1/SV2 tests (unchanged behavior; flags target-scoped).
# ---------------------------------------------------------------------------
add_library(cdbs_serve STATIC src/cdbs_pool.c src/cdbs_future.c)
target_include_directories(cdbs_serve PUBLIC include)
target_compile_options(cdbs_serve PRIVATE ${CDBS_WARNINGS} ${CDBS_SAN_FLAGS})
target_link_options(cdbs_serve PUBLIC ${CDBS_SAN_FLAGS})
target_link_libraries(cdbs_serve PUBLIC Threads::Threads)
if(CDBS_SV2_NO_COMPLETE_SIGNAL)
  target_compile_definitions(cdbs_serve PRIVATE CDBS_SV2_NO_COMPLETE_SIGNAL)
endif()

# ---------------------------------------------------------------------------
# B0a: the C ABI port over core cdb_doc (shared lib). Inherits the sanitizer
# from `combolite` (CDB_SANITIZE PUBLIC); its TU includes core src/ headers, so
# it uses CDBS_WARNINGS_CORE (not serve's -Wpedantic -Werror).
# ---------------------------------------------------------------------------
add_library(cdbs_abi SHARED src/cdbs_abi.c)
target_include_directories(cdbs_abi PUBLIC include PRIVATE ${CDBS_CORE_SRC} ${CDBS_CORE_INC})
target_compile_options(cdbs_abi PRIVATE ${CDBS_WARNINGS_CORE} ${CDBS_COV_FLAGS})
target_link_options(cdbs_abi PUBLIC ${CDBS_COV_FLAGS})
target_link_libraries(cdbs_abi PUBLIC combolite Threads::Threads)
if(CDBS_ABI_CHAOS)
  target_compile_definitions(cdbs_abi PRIVATE CDBS_ABI_CHAOS)
endif()

enable_testing()

add_executable(test_pool tests/test_pool.c)
target_compile_options(test_pool PRIVATE ${CDBS_WARNINGS} ${CDBS_SAN_FLAGS})
target_link_libraries(test_pool PRIVATE cdbs_serve)
add_test(NAME test_pool COMMAND test_pool)

add_executable(test_future tests/test_future.c)
target_compile_options(test_future PRIVATE ${CDBS_WARNINGS} ${CDBS_SAN_FLAGS})
target_link_libraries(test_future PRIVATE cdbs_serve)
add_test(NAME test_future COMMAND test_future)

# TSan gate preflight (serve#16, ADR-0013): a fail-closed guard that the TSan
# runtime can instrument this toolchain's threading BEFORE the data-race gate's
# verdict is trusted. Thread-build only; registered as a required SETUP FIXTURE for
# the threaded tests, so a TSan runtime that cannot instrument a cross-thread heap
# access fails the gate with a clear message (and leaves test_pool/test_future
# un-run) instead of a confusing mid-suite SEGV that reads like a data race.
if(CDBS_SANITIZE STREQUAL "thread")
  option(CDBS_TSAN_PREFLIGHT_CHAOS
         "Build the TSan preflight on C11 thrd_create (red->green: it SEGVs under TSan, proving the preflight detects an uninstrumentable toolchain)" OFF)
  add_executable(tsan_preflight tests/tsan_preflight.c)
  target_compile_options(tsan_preflight PRIVATE ${CDBS_WARNINGS} ${CDBS_SAN_FLAGS})
  target_link_options(tsan_preflight PRIVATE ${CDBS_SAN_FLAGS})
  target_link_libraries(tsan_preflight PRIVATE Threads::Threads)
  if(CDBS_TSAN_PREFLIGHT_CHAOS)
    target_compile_definitions(tsan_preflight PRIVATE CDBS_TSAN_PREFLIGHT_CHAOS)
  endif()
  add_test(NAME tsan_preflight COMMAND tsan_preflight)
  set_tests_properties(tsan_preflight PROPERTIES FIXTURES_SETUP TSAN_RUNTIME_OK)
  set_tests_properties(test_pool test_future PROPERTIES FIXTURES_REQUIRED TSAN_RUNTIME_OK)
endif()

# B0a adversarial C unit test: links the ABI shared lib (+ core via its PUBLIC
# deps). Does not add CDBS_SAN_FLAGS -- it inherits -fsanitize from `combolite`
# (PUBLIC) through cdbs_abi, so an ASan+UBSan serve build makes it ASan+UBSan.
add_executable(test_abi tests/test_abi.c)
target_compile_options(test_abi PRIVATE ${CDBS_WARNINGS} ${CDBS_COV_FLAGS})
target_link_options(test_abi PRIVATE ${CDBS_COV_FLAGS})
target_link_libraries(test_abi PRIVATE cdbs_abi)
add_test(NAME test_abi COMMAND test_abi)

# The compare-and-swap race, made deterministic: the ABI source is compiled into
# the test with cdb_tx_begin renamed, so the test can act just before it.
add_executable(test_cas_race tests/test_cas_race.c src/cdbs_abi.c)
target_compile_definitions(test_cas_race PRIVATE cdb_tx_begin=cdbs_test_tx_begin)
target_include_directories(test_cas_race PRIVATE include ${CDBS_CORE_SRC} ${CDBS_CORE_INC})
target_compile_options(test_cas_race PRIVATE ${CDBS_WARNINGS_CORE})
target_link_libraries(test_cas_race PRIVATE combolite Threads::Threads)
if(NOT CDBS_ABI_CHAOS)
  add_test(NAME test_cas_race COMMAND test_cas_race)
endif()

# The read-only inspection surface (issue #19) over relational models: compiles
# the ABI source in and links core directly to create relational tables the serve
# API cannot, then reads them back. Uses CDBS_WARNINGS_CORE (not -Wpedantic
# -Werror), as the core-linked tests do.
add_executable(test_read tests/test_read.c src/cdbs_abi.c)
target_include_directories(test_read PRIVATE include ${CDBS_CORE_SRC} ${CDBS_CORE_INC})
target_compile_options(test_read PRIVATE ${CDBS_WARNINGS_CORE})
target_link_libraries(test_read PRIVATE combolite Threads::Threads)
add_test(NAME test_read COMMAND test_read)

# Graph / link model over the ABI (0.6, issue #36): read + write. Links the ABI
# shared lib like test_abi (inherits -fsanitize from `combolite` PUBLIC).
add_executable(test_graph tests/test_graph.c)
target_compile_options(test_graph PRIVATE ${CDBS_WARNINGS} ${CDBS_COV_FLAGS})
target_link_options(test_graph PRIVATE ${CDBS_COV_FLAGS})
target_link_libraries(test_graph PRIVATE cdbs_abi)
add_test(NAME test_graph COMMAND test_graph)

# red->green chaos: the same test with the link_remove skipped, so the
# "one edge remains after remove" assertion must FAIL (proves it observes the
# removal). Test-local macro; the ABI/core are untouched.
add_executable(test_graph_chaos tests/test_graph.c)
target_compile_definitions(test_graph_chaos PRIVATE CDBS_GRAPH_CHAOS=1)
target_compile_options(test_graph_chaos PRIVATE ${CDBS_WARNINGS})
target_link_libraries(test_graph_chaos PRIVATE cdbs_abi)
add_test(NAME test_graph_chaos COMMAND test_graph_chaos)
set_tests_properties(test_graph_chaos PROPERTIES WILL_FAIL TRUE)

# Vector model over the ABI (ABI 0.7, issue #40).
add_executable(test_vector tests/test_vector.c)
target_compile_options(test_vector PRIVATE ${CDBS_WARNINGS} ${CDBS_COV_FLAGS})
target_link_options(test_vector PRIVATE ${CDBS_COV_FLAGS})
target_link_libraries(test_vector PRIVATE cdbs_abi)
add_test(NAME test_vector COMMAND test_vector)

# red->green chaos: the same test with the delete skipped, so the "two vectors
# remain after delete" assertion must FAIL (proves it observes the removal).
add_executable(test_vector_chaos tests/test_vector.c)
target_compile_definitions(test_vector_chaos PRIVATE CDBS_VEC_CHAOS=1)
target_compile_options(test_vector_chaos PRIVATE ${CDBS_WARNINGS})
target_link_libraries(test_vector_chaos PRIVATE cdbs_abi)
add_test(NAME test_vector_chaos COMMAND test_vector_chaos)
set_tests_properties(test_vector_chaos PROPERTIES WILL_FAIL TRUE)

# Single-arena store handle leak gate (refactor_serve-store-arena).
add_executable(test_store_arena tests/test_store_arena.c)
target_compile_options(test_store_arena PRIVATE ${CDBS_WARNINGS} ${CDBS_COV_FLAGS})
target_link_options(test_store_arena PRIVATE ${CDBS_COV_FLAGS})
target_link_libraries(test_store_arena PRIVATE cdbs_abi)
add_test(NAME test_store_arena COMMAND test_store_arena)

# red->green chaos: leak one store (skip its close), so "live arenas back to
# baseline" must FAIL (proves the counter observes a never-freed arena). Leak
# detection is disabled on this target so the deterministic assert is the failure,
# not an ASan abort.
add_executable(test_store_arena_chaos tests/test_store_arena.c)
target_compile_definitions(test_store_arena_chaos PRIVATE CDBS_ARENA_CHAOS=1)
target_compile_options(test_store_arena_chaos PRIVATE ${CDBS_WARNINGS})
target_link_libraries(test_store_arena_chaos PRIVATE cdbs_abi)
add_test(NAME test_store_arena_chaos COMMAND test_store_arena_chaos)
set_tests_properties(test_store_arena_chaos PROPERTIES WILL_FAIL TRUE
                     ENVIRONMENT "ASAN_OPTIONS=detect_leaks=0")

# Time-series metric lane over the ABI (ABI 0.8, issue #44).
add_executable(test_timeseries tests/test_timeseries.c)
target_compile_options(test_timeseries PRIVATE ${CDBS_WARNINGS} ${CDBS_COV_FLAGS})
target_link_options(test_timeseries PRIVATE ${CDBS_COV_FLAGS})
target_link_libraries(test_timeseries PRIVATE cdbs_abi)
add_test(NAME test_timeseries COMMAND test_timeseries)

# red->green chaos: skip the append, so "three points after append" must FAIL
# (proves the range read observes the writes).
add_executable(test_timeseries_chaos tests/test_timeseries.c)
target_compile_definitions(test_timeseries_chaos PRIVATE CDBS_TS_CHAOS=1)
target_compile_options(test_timeseries_chaos PRIVATE ${CDBS_WARNINGS})
target_link_libraries(test_timeseries_chaos PRIVATE cdbs_abi)
add_test(NAME test_timeseries_chaos COMMAND test_timeseries_chaos)
set_tests_properties(test_timeseries_chaos PROPERTIES WILL_FAIL TRUE)

# Relational table lane over the ABI (ABI 0.9, issue #46): write with 0.9, read
# back with the 0.5 scan surface.
add_executable(test_relational tests/test_relational.c)
target_compile_options(test_relational PRIVATE ${CDBS_WARNINGS} ${CDBS_COV_FLAGS})
target_link_options(test_relational PRIVATE ${CDBS_COV_FLAGS})
target_link_libraries(test_relational PRIVATE cdbs_abi)
add_test(NAME test_relational COMMAND test_relational)

# red->green chaos: skip the inserts, so "two rows scanned" must FAIL (proves the
# read observes the writes).
add_executable(test_relational_chaos tests/test_relational.c)
target_compile_definitions(test_relational_chaos PRIVATE CDBS_REL_CHAOS=1)
target_compile_options(test_relational_chaos PRIVATE ${CDBS_WARNINGS})
target_link_libraries(test_relational_chaos PRIVATE cdbs_abi)
add_test(NAME test_relational_chaos COMMAND test_relational_chaos)
set_tests_properties(test_relational_chaos PROPERTIES WILL_FAIL TRUE)

# Vector element types beyond f32 over the ABI (ABI 0.10, issue #48).
add_executable(test_vec_elems tests/test_vec_elems.c)
target_compile_options(test_vec_elems PRIVATE ${CDBS_WARNINGS} ${CDBS_COV_FLAGS})
target_link_options(test_vec_elems PRIVATE ${CDBS_COV_FLAGS})
target_link_libraries(test_vec_elems PRIVATE cdbs_abi)
add_test(NAME test_vec_elems COMMAND test_vec_elems)

# red->green chaos: skip the i8 inserts, so "i8 search finds three" must FAIL.
add_executable(test_vec_elems_chaos tests/test_vec_elems.c)
target_compile_definitions(test_vec_elems_chaos PRIVATE CDBS_VECELEM_CHAOS=1)
target_compile_options(test_vec_elems_chaos PRIVATE ${CDBS_WARNINGS})
target_link_libraries(test_vec_elems_chaos PRIVATE cdbs_abi)
add_test(NAME test_vec_elems_chaos COMMAND test_vec_elems_chaos)
set_tests_properties(test_vec_elems_chaos PROPERTIES WILL_FAIL TRUE)

# Enclave lane: confidential document stores over the ABI (ABI 0.11, issue #50).
add_executable(test_enclave tests/test_enclave.c)
target_compile_options(test_enclave PRIVATE ${CDBS_WARNINGS} ${CDBS_COV_FLAGS})
target_link_options(test_enclave PRIVATE ${CDBS_COV_FLAGS})
target_link_libraries(test_enclave PRIVATE cdbs_abi)
add_test(NAME test_enclave COMMAND test_enclave)

# red->green chaos: skip the document put, so "enclave get returns the body" FAILS.
add_executable(test_enclave_chaos tests/test_enclave.c)
target_compile_definitions(test_enclave_chaos PRIVATE CDBS_ENCLAVE_CHAOS=1)
target_compile_options(test_enclave_chaos PRIVATE ${CDBS_WARNINGS})
target_link_libraries(test_enclave_chaos PRIVATE cdbs_abi)
add_test(NAME test_enclave_chaos COMMAND test_enclave_chaos)
set_tests_properties(test_enclave_chaos PROPERTIES WILL_FAIL TRUE)
