"""Synchronous :class:`Store` adapter over the merged combolite-serve C ABI.

``Store`` is the typed Python interface a consumer uses. It owns an **opaque**
``cdbs_store *`` handle (never dereferenced in Python), validates and bounds
every input *before* crossing the FFI boundary (defense in depth -- the C ABI
bounds again, fail-closed), and maps every ``cdbs_status`` to a precise typed
outcome: a value, ``None`` (not-found), or a typed :mod:`combolite_serve.errors`
exception. No bare status int or bool ever escapes.

Scope: synchronous only. The asyncio bridge is slice B4 and builds on this sync
adapter (ADR-0009/0012).
"""

from __future__ import annotations

import os
from collections.abc import Iterator
from dataclasses import dataclass
from enum import IntEnum
from types import TracebackType
from typing import Any

from combolite_serve._cdbs import ffi, lib
from combolite_serve.errors import (
    Again,
    CdbsError,
    InvalidArg,
    NoMem,
    NotFound,
    Security,
    Shutdown,
    StoreClosed,
    TooLarge,
    Unsupported,
)


class Model(IntEnum):
    """A store's native data model (mirrors the C ``cdbs_model`` enum)."""

    RELATIONAL = 1
    DOCUMENT = 2
    VECTOR = 3
    TIME_SERIES = 4
    GRAPH = 5


@dataclass(frozen=True)
class Collection:
    """One enumerable store, as reported by :meth:`Store.collections` (ABI 0.5).

    ``name`` is the store's name (UTF-8; a consumer that displays it must still
    sanitize dangerous Unicode -- see gorovehq/combolite-core#187). ``model`` is
    a :class:`Model` (or the raw int for an unknown future model). ``store_id``
    is the stable core object id to pass to :meth:`Store.scan_rows`.
    """

    name: str
    model: Model | int
    store_id: int
    full_text: bool


def _as_model(value: int) -> Model | int:
    """Map a model id to :class:`Model`, or keep the int if unrecognized."""
    try:
        return Model(value)
    except ValueError:
        return value

# Initial caller-owned buffer for ``get``. Most values fit; a larger value
# triggers a single bounded grow-and-retry on the exact needed length.
_INITIAL_GET_CAP = 256

# Initial caller-owned buffer for a row read; grows once to the exact needed
# length on CDBS_E_BUFFER_TOO_SMALL (bounded by CDBS_MAX_ROW_LEN).
_INITIAL_ROW_CAP = 4096

# A defensive ceiling on an enumeration so a malformed catalog that fails to
# advance the cursor cannot hang the caller (the C contract advances it).
_MAX_ENUM = 1 << 20

# Every ABI error status the adapter may surface -> its typed exception.
# ``CDBS_OK`` returns, ``CDBS_E_NOT_FOUND`` -> ``None`` and
# ``CDBS_E_BUFFER_TOO_SMALL`` -> internal grow-and-retry are handled by the
# callers and are deliberately absent here. An unknown code falls back to the
# ``CdbsError`` base (fail-closed; no bare int escapes).
_STATUS_EXC: dict[int, type[CdbsError]] = {
    int(lib.CDBS_E_INVALID_ARG): InvalidArg,
    int(lib.CDBS_E_NOMEM): NoMem,
    int(lib.CDBS_E_SHUTDOWN): Shutdown,
    int(lib.CDBS_E_AGAIN): Again,
    int(lib.CDBS_E_TOO_LARGE): TooLarge,
    int(lib.CDBS_E_UNSUPPORTED): Unsupported,
    int(lib.CDBS_E_SECURITY): Security,
}


def _status_to_exc(status: int) -> CdbsError:
    """Map a non-OK ``cdbs_status`` to its typed exception instance.

    An unrecognized status maps to the :class:`~combolite_serve.errors.CdbsError`
    base rather than being swallowed -- fail-closed, no bare status escapes.
    """
    exc_cls = _STATUS_EXC.get(int(status), CdbsError)
    return exc_cls(f"combolite-serve C ABI error: status={int(status)}")


def _validate_bytes(name: str, value: object) -> bytes:
    """Return ``value`` if it is ``bytes``; otherwise raise ``TypeError``.

    The FFI boundary accepts only ``bytes`` for keys and values; a wrong Python
    type is rejected here, before crossing, as a clean ``TypeError``.
    """
    if not isinstance(value, bytes):
        raise TypeError(f"{name} must be bytes, not {type(value).__name__}")
    return value


class Store:
    """A synchronous KV store bound to the combolite-serve C ABI.

    Open with :meth:`open` (also usable as a context manager). Keys and values
    are ``bytes``. Not thread-safe: one ``Store`` per thread (the async/shared
    model is a later slice).
    """

    __slots__ = ("_s",)

    def __init__(self, handle: Any) -> None:
        """Wrap an already-opened opaque handle. Use :meth:`open` instead."""
        self._s = handle

    @classmethod
    def open(cls, path: str, namespace: str) -> Store:
        """Open (creating if absent) a store at ``path`` under ``namespace``.

        ``path`` is a filesystem base path whose parent directory must exist;
        ``namespace`` is an (unauthenticated, B0b) label naming the core
        document pool. Raises a typed :mod:`combolite_serve.errors` exception on
        failure.
        """
        if not isinstance(path, str):
            raise TypeError(f"path must be str, not {type(path).__name__}")
        if not isinstance(namespace, str):
            raise TypeError(f"namespace must be str, not {type(namespace).__name__}")
        out = ffi.new("cdbs_store **")
        status = lib.cdbs_store_open(out, path.encode("utf-8"), namespace.encode("utf-8"))
        if int(status) != int(lib.CDBS_OK):
            raise _status_to_exc(status)
        return cls(out[0])

    def _check_open(self) -> Any:
        """Return the live handle or raise :class:`StoreClosed` (fail-closed)."""
        handle = self._s
        if handle is None:
            raise StoreClosed("operation on a closed Store")
        return handle

    def put(self, key: bytes, value: bytes) -> None:
        """Store ``value`` under ``key`` (upsert; a second put replaces).

        Both must be ``bytes`` within the ABI bounds; a wrong type raises
        ``TypeError`` and an out-of-bounds length raises a typed
        :mod:`combolite_serve.errors` exception -- all before crossing the FFI.
        """
        handle = self._check_open()
        key = _validate_bytes("key", key)
        value = _validate_bytes("value", value)
        if len(key) == 0:
            raise InvalidArg("key must be non-empty")
        if len(key) > int(lib.CDBS_MAX_KEY_LEN):
            raise TooLarge(f"key length {len(key)} exceeds bound {int(lib.CDBS_MAX_KEY_LEN)}")
        if len(value) > int(lib.CDBS_MAX_VAL_LEN):
            raise TooLarge(f"value length {len(value)} exceeds bound {int(lib.CDBS_MAX_VAL_LEN)}")
        status = lib.cdbs_kv_put(handle, key, len(key), value, len(value))
        if int(status) != int(lib.CDBS_OK):
            raise _status_to_exc(status)

    def get(self, key: bytes) -> bytes | None:
        """Return the value stored under ``key``, or ``None`` if absent.

        Uses a caller-owned buffer; on ``CDBS_E_BUFFER_TOO_SMALL`` it re-calls
        once with exactly the needed length (a single bounded grow-and-retry).
        A wrong-typed or out-of-bounds key raises a typed exception.
        """
        handle = self._check_open()
        key = _validate_bytes("key", key)
        if len(key) == 0:
            raise InvalidArg("key must be non-empty")
        if len(key) > int(lib.CDBS_MAX_KEY_LEN):
            raise TooLarge(f"key length {len(key)} exceeds bound {int(lib.CDBS_MAX_KEY_LEN)}")

        out_len = ffi.new("size_t *")
        cap = _INITIAL_GET_CAP
        buf = ffi.new("uint8_t[]", cap)
        status = lib.cdbs_kv_get(handle, key, len(key), buf, cap, out_len)

        if int(status) == int(lib.CDBS_E_BUFFER_TOO_SMALL):
            # *out_len holds the needed length; grow to exactly that and retry
            # once. The ABI bounds cap, so this cannot loop unboundedly.
            cap = int(out_len[0])
            buf = ffi.new("uint8_t[]", cap)
            status = lib.cdbs_kv_get(handle, key, len(key), buf, cap, out_len)

        if int(status) == int(lib.CDBS_OK):
            return self._materialize(buf, int(out_len[0]))
        if int(status) == int(lib.CDBS_E_NOT_FOUND):
            return None
        raise _status_to_exc(status)

    def delete(self, key: bytes) -> bool:
        """Delete ``key``; True if it existed, False if already absent (ABI 0.3 / #10).

        Maps the ABI ``CDBS_E_NOT_FOUND`` to ``False`` so a repeated delete is a safe no-op -- the
        idempotent ``DocStorePort.delete`` contract. A wrong-typed or out-of-bounds key raises a
        typed :mod:`combolite_serve.errors` exception before crossing the FFI.
        """
        handle = self._check_open()
        key = _validate_bytes("key", key)
        if len(key) == 0:
            raise InvalidArg("key must be non-empty")
        if len(key) > int(lib.CDBS_MAX_KEY_LEN):
            raise TooLarge(f"key length {len(key)} exceeds bound {int(lib.CDBS_MAX_KEY_LEN)}")
        status = lib.cdbs_kv_del(handle, key, len(key))
        if int(status) == int(lib.CDBS_OK):
            return True
        if int(status) == int(lib.CDBS_E_NOT_FOUND):
            return False
        raise _status_to_exc(status)

    def cas(self, key: bytes, expected: bytes, new_value: bytes) -> bool:
        """Atomic compare-and-swap (ABI 0.4 / #10) -- the no-lost-update primitive.

        Replaces the value under ``key`` with ``new_value`` only if the current value equals
        ``expected`` byte-for-byte, in one uninterruptible call. Returns ``True`` if it swapped,
        ``False`` if the precondition failed -- the key is absent or its current value differs, so
        the caller should re-read and retry. Wrong-typed or out-of-bounds arguments raise a typed
        :mod:`combolite_serve.errors` exception before crossing the FFI.
        """
        handle = self._check_open()
        key = _validate_bytes("key", key)
        expected = _validate_bytes("expected", expected)
        new_value = _validate_bytes("new_value", new_value)
        if len(key) == 0:
            raise InvalidArg("key must be non-empty")
        if len(key) > int(lib.CDBS_MAX_KEY_LEN):
            raise TooLarge(f"key length {len(key)} exceeds bound {int(lib.CDBS_MAX_KEY_LEN)}")
        if len(expected) > int(lib.CDBS_MAX_VAL_LEN):
            raise TooLarge(f"expected length {len(expected)} exceeds bound")
        if len(new_value) > int(lib.CDBS_MAX_VAL_LEN):
            raise TooLarge(f"new_value length {len(new_value)} exceeds bound")
        status = lib.cdbs_kv_cas(
            handle, key, len(key), expected, len(expected), new_value, len(new_value)
        )
        if int(status) == int(lib.CDBS_OK):
            return True
        if int(status) in (int(lib.CDBS_E_AGAIN), int(lib.CDBS_E_NOT_FOUND)):
            return False
        raise _status_to_exc(status)

    def keys(self) -> list[bytes]:
        """Return every key currently stored (the enumeration primitive, ABI 0.2 / #10).

        Walks ``cdbs_kv_count`` + ``cdbs_kv_key_at`` over one reused buffer (keys are bounded by
        ``CDBS_MAX_KEY_LEN``, so no grow-and-retry is needed). The result is a **snapshot**:
        consistent only while the handle is not mutated concurrently (a concurrent put/delete shifts
        the enumeration) — the jev-storage ``DocStorePort.query`` path serializes the handle. Order
        is the store's internal order (unspecified); callers filter/sort.
        """
        handle = self._check_open()
        out_count = ffi.new("size_t *")
        status = lib.cdbs_kv_count(handle, out_count)
        if int(status) != int(lib.CDBS_OK):
            raise _status_to_exc(status)
        out: list[bytes] = []
        out_klen = ffi.new("size_t *")
        cap = int(lib.CDBS_MAX_KEY_LEN)
        buf = ffi.new("uint8_t[]", cap)
        for i in range(int(out_count[0])):
            st = lib.cdbs_kv_key_at(handle, i, buf, cap, out_klen)
            if int(st) == int(lib.CDBS_E_NOT_FOUND):
                break  # the store shrank under us (concurrent delete): stop at the snapshot edge
            if int(st) != int(lib.CDBS_OK):
                raise _status_to_exc(st)
            out.append(bytes(ffi.buffer(buf, int(out_klen[0]))))
        return out

    def collections(self) -> list[Collection]:
        """Enumerate the database's stores (collections) in store-id order (ABI 0.5 / #19).

        Returns one :class:`Collection` per public, live store (enclave and dropped
        stores are skipped by the C ABI). The result is a snapshot of a small set;
        callers sort/filter it. Raises a typed :mod:`combolite_serve.errors`
        exception on an ABI error, or :class:`StoreClosed` on a closed handle.
        """
        handle = self._check_open()
        out = ffi.new("cdbs_collection *")
        done = ffi.new("int *")
        after = 0
        result: list[Collection] = []
        for _ in range(_MAX_ENUM):
            status = lib.cdbs_catalog_next(handle, after, out, done)
            if int(status) != int(lib.CDBS_OK):
                raise _status_to_exc(status)
            if int(done[0]):
                return result
            name = bytes(ffi.buffer(out.name, int(out.name_len))).decode("utf-8")
            store_id = int(out.store_id)
            result.append(
                Collection(
                    name=name,
                    model=_as_model(int(out.model)),
                    store_id=store_id,
                    full_text=bool(out.full_text),
                )
            )
            after = store_id  # the C ABI guarantees this strictly ascends
        raise CdbsError("catalog enumeration did not terminate")  # defensive; unreachable

    def scan_rows(self, store_id: int) -> Iterator[tuple[int, bytes]]:
        """Yield ``(entry_id, row_bytes)`` for each live row of ``store_id`` (ABI 0.5 / #19).

        ``store_id`` comes from :meth:`collections`. Rows are yielded in entry-id
        order; ``row_bytes`` is the row's raw canonical ``cdb_value`` (decode it
        with :func:`combolite_serve.value.decode`). Document and row-layout
        relational stores are supported. Raises :class:`~combolite_serve.errors.NotFound`
        if the store id is unknown/dropped, :class:`~combolite_serve.errors.Unsupported`
        for a columnar / vector / time-series / graph store, or
        :class:`~combolite_serve.errors.Security` for an enclave store.

        The row bytes are untrusted content: a consumer that displays a decoded
        string must sanitize dangerous Unicode itself (combolite-core#187).
        """
        handle = self._check_open()
        if not isinstance(store_id, int):
            raise TypeError(f"store_id must be int, not {type(store_id).__name__}")
        entry_out = ffi.new("uint64_t *")
        len_out = ffi.new("size_t *")
        done = ffi.new("int *")
        cap = _INITIAL_ROW_CAP
        buf = ffi.new("uint8_t[]", cap)
        after = 0
        while True:
            status = lib.cdbs_row_scan_next(
                handle, store_id, after, entry_out, buf, cap, len_out, done
            )
            if int(status) == int(lib.CDBS_E_BUFFER_TOO_SMALL):
                cap = int(len_out[0])  # grow to exactly the needed length, retry once
                buf = ffi.new("uint8_t[]", cap)
                status = lib.cdbs_row_scan_next(
                    handle, store_id, after, entry_out, buf, cap, len_out, done
                )
            if int(status) == int(lib.CDBS_E_NOT_FOUND):
                raise NotFound(f"no store with id {store_id}")
            if int(status) != int(lib.CDBS_OK):
                raise _status_to_exc(status)
            if int(done[0]):
                return
            entry = int(entry_out[0])
            yield entry, self._materialize(buf, int(len_out[0]))
            after = entry

    @staticmethod
    def _materialize(buf: Any, length: int) -> bytes:
        """Copy ``length`` bytes out of the caller buffer into a Python ``bytes``.

        Honors a red->green chaos lever (``CDBS_PY_CHAOS``): when set, flips the
        first returned byte so the byte-exact round-trip assertion is proven
        load-bearing. The pinned C ABI is never touched by this test-only lever.
        """
        data = bytes(ffi.buffer(buf, length))
        if os.environ.get("CDBS_PY_CHAOS") and data:
            data = bytes([data[0] ^ 0xFF]) + data[1:]
        return data

    def close(self) -> None:
        """Close the store, releasing the handle exactly once (idempotent)."""
        handle = self._s
        if handle is not None:
            self._s = None
            lib.cdbs_store_close(handle)

    def __enter__(self) -> Store:
        """Enter a context-managed store (returns ``self``)."""
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        """Close the store on context exit."""
        self.close()
