"""cffi API-mode build script for the combolite-serve ``_cdbs`` extension.

This is the make-or-break seam of slice B0b: it compiles a real C extension
against the *merged, pinned* C ABI header (``cdbs_abi.h``) and links it against
the ``cdbs_abi`` shared library that the CMake C build produced (which embeds
the static ``combolite`` core, PIC, with its vendored deps). API mode -- not
ctypes -- so the binding is type-checked against the real header at compile
time and signature drift fails the build (ADR-0012).

Build-dir discovery: the compiled ``libcdbs_abi.so`` is located via the
``CDBS_BUILD_DIR`` environment variable, defaulting to ``<repo>/build`` relative
to this file. An isolated clone must first run
``git submodule update --init --recursive`` and build the C library
(``cmake -S . -B build && cmake --build build --target cdbs_abi``) before this
extension can link. No network access occurs here.
"""

from __future__ import annotations

import os
from pathlib import Path

from cffi import FFI

# python/combolite_serve/_build.py -> parents[2] == repository root.
_REPO_ROOT = Path(__file__).resolve().parents[2]
_INCLUDE_DIR = _REPO_ROOT / "include"
_BUILD_DIR = Path(os.environ.get("CDBS_BUILD_DIR", str(_REPO_ROOT / "build")))

ffibuilder = FFI()

# The bound surface, transcribed verbatim from the merged cdbs_abi.h /
# cdbs_status.h. ``cdbs_store`` stays an incomplete (opaque) type -- it is never
# dereferenced in Python. ``#define ... = ...`` lets cffi read the real bound
# values from the compiled header (single source of truth with the ABI).
ffibuilder.cdef(
    r"""
    typedef enum cdbs_status {
        CDBS_OK = 0,
        CDBS_E_INVALID_ARG = -1,
        CDBS_E_NOMEM = -2,
        CDBS_E_SHUTDOWN = -3,
        CDBS_E_AGAIN = -4,
        CDBS_E_NOT_FOUND = -5,
        CDBS_E_BUFFER_TOO_SMALL = -6,
        CDBS_E_TOO_LARGE = -7,
        CDBS_E_OLD_LAYOUT = -8,
        CDBS_E_INTERNAL = -9,
        CDBS_E_DUPLICATE_KEYS = -10,
        CDBS_E_EXISTS = -11
    } cdbs_status;

    typedef struct cdbs_store cdbs_store;

    #define CDBS_MAX_KEY_LEN ...
    #define CDBS_MAX_VAL_LEN ...
    #define CDBS_MAX_NAMESPACE_LEN ...
    #define CDBS_MIGRATE_KEEP_READABLE ...
    #define CDBS_NOTE_DUPLICATE ...
    #define CDBS_NOTE_OTHER_STORE ...

    cdbs_status cdbs_store_open(cdbs_store **out, const char *path,
                                const char *namespace);
    cdbs_status cdbs_kv_put(cdbs_store *s, const uint8_t *key, size_t klen,
                            const uint8_t *val, size_t vlen);
    cdbs_status cdbs_kv_get(cdbs_store *s, const uint8_t *key, size_t klen,
                            uint8_t *buf, size_t cap, size_t *out_len);
    cdbs_status cdbs_kv_count(const cdbs_store *s, size_t *out_count);
    cdbs_status cdbs_kv_key_at(const cdbs_store *s, size_t i, uint8_t *buf,
                               size_t cap, size_t *out_klen);
    cdbs_status cdbs_kv_del(cdbs_store *s, const uint8_t *key, size_t klen);
    cdbs_status cdbs_kv_cas(cdbs_store *s, const uint8_t *key, size_t klen,
                            const uint8_t *expected, size_t elen,
                            const uint8_t *new_val, size_t nlen);
    cdbs_status cdbs_store_refresh(cdbs_store *s);
    cdbs_status cdbs_store_close(cdbs_store *s);

    typedef struct cdbs_migrate_note {
        int kind;
        const uint8_t *name;
        size_t name_len;
        size_t value_len;
        uint8_t value_sha256[32];
        int readable;
    } cdbs_migrate_note;
    typedef void (*cdbs_migrate_note_fn)(void *ctx, const cdbs_migrate_note *note);
    cdbs_status cdbs_store_migrate(const char *src_path, const char *dst_path,
                                   const char *namespace, unsigned flags,
                                   cdbs_migrate_note_fn note, void *ctx,
                                   size_t *out_copied);
    extern "Python" void _cdbs_take_note(void *ctx, const cdbs_migrate_note *note);
    """
)

# Include ``<repo>/include`` (not ``.../include/combolite_serve``) so that
# cdbs_abi.h's internal ``#include "combolite_serve/cdbs_status.h"`` also
# resolves from one path. Link only ``cdbs_abi``: the static core is
# PIC-embedded into libcdbs_abi.so, so its symbols are already present.
# ``runtime_library_dirs`` sets an RPATH so the loaded ``_cdbs`` finds the
# shared lib without LD_LIBRARY_PATH.
ffibuilder.set_source(
    "combolite_serve._cdbs",
    '#include "combolite_serve/cdbs_abi.h"',
    include_dirs=[str(_INCLUDE_DIR)],
    libraries=["cdbs_abi"],
    library_dirs=[str(_BUILD_DIR)],
    runtime_library_dirs=[str(_BUILD_DIR)],
)


if __name__ == "__main__":
    ffibuilder.compile(verbose=True)
