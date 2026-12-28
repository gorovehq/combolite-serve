"""combolite_serve -- the cffi Python adapter over the combolite-serve C ABI.

Slice B0b: a thin, synchronous, API-mode cffi binding of the merged C ABI port
(``cdbs_abi.h``). Exposes :class:`Store` (open/put/get/close, ``bytes`` I/O,
typed outcomes) and the typed exception hierarchy.

The compiled ``_cdbs`` extension must be built first (see ``_build.py`` and the
README): ``git submodule update --init --recursive`` then build the C
``cdbs_abi`` library, then build this extension.
"""

from __future__ import annotations

from combolite_serve.errors import (
    Again,
    AlreadyExists,
    CdbsError,
    DuplicateKeys,
    DuplicateValue,
    Internal,
    InvalidArg,
    NoMem,
    NotFound,
    OldLayout,
    Shutdown,
    StoreClosed,
    TooLarge,
)
from combolite_serve.store import Migration, Store

__all__ = [
    "Again",
    "AlreadyExists",
    "CdbsError",
    "DuplicateKeys",
    "DuplicateValue",
    "Internal",
    "InvalidArg",
    "Migration",
    "NoMem",
    "NotFound",
    "OldLayout",
    "Shutdown",
    "Store",
    "StoreClosed",
    "TooLarge",
]
