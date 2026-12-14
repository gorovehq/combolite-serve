#!/usr/bin/env bash
# Single gate entrypoint for the B0b Python adapter: ensure the C ABI library is
# built, build the cffi extension in place, then run the hermetic pytest suite.
# Kept separate from the C `ctest` (this exercises the Python -> cffi -> C path).
#
# Usage:  python/run-pytest.sh
# Env:    CDBS_BUILD_DIR  (dir holding libcdbs_abi.so; default <repo>/build)
#         PYTHON          (interpreter; default python3)
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo_root="$(cd "${here}/.." && pwd)"
build_dir="${CDBS_BUILD_DIR:-${repo_root}/build}"
python_bin="${PYTHON:-python3}"

# 1. The merged C ABI shared library must exist (built by CMake, not here).
if [[ ! -f "${build_dir}/libcdbs_abi.so" ]]; then
  echo "error: ${build_dir}/libcdbs_abi.so not found." >&2
  echo "       Build the C library first, e.g. from ${repo_root}:" >&2
  echo "         git submodule update --init --recursive" >&2
  echo "         cmake -S . -B build && cmake --build build --target cdbs_abi" >&2
  exit 1
fi

export CDBS_BUILD_DIR="${build_dir}"

# 2. Compile the cffi API-mode extension in place.
( cd "${here}" && "${python_bin}" combolite_serve/_build.py )

# 3. Run the hermetic suite with the coverage gate from pyproject.toml.
( cd "${here}" && "${python_bin}" -m pytest )
