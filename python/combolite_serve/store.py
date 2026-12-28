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
from dataclasses import dataclass
from types import TracebackType
from typing import Any

from combolite_serve._cdbs import ffi, lib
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

# Initial caller-owned buffer for ``get``. Most values fit; a larger value
# triggers a single bounded grow-and-retry on the exact needed length.
_INITIAL_GET_CAP = 256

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
    int(lib.CDBS_E_OLD_LAYOUT): OldLayout,
    int(lib.CDBS_E_INTERNAL): Internal,
    int(lib.CDBS_E_DUPLICATE_KEYS): DuplicateKeys,
    int(lib.CDBS_E_EXISTS): AlreadyExists,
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


@dataclass(frozen=True)
class Migration:
    """What :meth:`Store.migrate` did."""

    copied: int
    """How many keys the new store holds."""
    duplicates: tuple[DuplicateValue, ...]
    """Every value of the keys stored more than once; only the readable ones were copied."""
    other_stores: tuple[str, ...]
    """Names of the other stores in the source file, which were not copied."""


class _Notes:
    """Collects what the C side reports during one migration."""

    def __init__(self) -> None:
        self.duplicates: list[DuplicateValue] = []
        self.other_stores: list[str] = []


@ffi.def_extern()  # type: ignore[untyped-decorator]
def _cdbs_take_note(ctx: Any, note: Any) -> None:
    notes: _Notes = ffi.from_handle(ctx)
    name = bytes(ffi.buffer(note.name, note.name_len))
    if note.kind == lib.CDBS_NOTE_DUPLICATE:
        digest = bytes(ffi.buffer(note.value_sha256))
        notes.duplicates.append(
            DuplicateValue(name, int(note.value_len), digest, bool(note.readable))
        )
    elif note.kind == lib.CDBS_NOTE_OTHER_STORE:
        notes.other_stores.append(name.decode("utf-8", "backslashreplace"))


class Store:
    """A synchronous KV store bound to the combolite-serve C ABI.

    Open with :meth:`open` (also usable as a context manager). Keys and values
    are ``bytes``; a key may hold any bytes. Not thread-safe: one ``Store`` per
    thread (the async/shared model is a later slice).

    Several ``Store`` objects, in one process or several, may use one store.
    Writes are always checked against the others' writes. Reads (:meth:`get`,
    :meth:`keys`) can lag behind them, with no upper limit for a ``Store`` that
    only reads. Call :meth:`refresh` to catch up, and :meth:`cas` to change a
    value only if it is still the one that was read.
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
        table. Raises a typed :mod:`combolite_serve.errors` exception on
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

    @staticmethod
    def migrate(
        src_path: str, dst_path: str, namespace: str, *, keep_readable: bool = False
    ) -> Migration:
        """Copy a store written by ABI 0.4 or earlier into a new store at ``dst_path``.

        Close every handle on the source first, in every process. The copy is checked against the
        source, every key and value, before it appears at ``dst_path``; after a failure nothing is
        there. The source's data is not changed, so it can be kept as a backup. Only the current
        values of this ``namespace`` are copied.

        An old store can hold a key more than once. That raises
        :class:`~combolite_serve.errors.DuplicateKeys`, unless ``keep_readable`` is true: then the
        value that ABI 0.4 returned is copied, and the result lists the others.

        Also raises :class:`~combolite_serve.errors.NotFound` (no such source),
        :class:`~combolite_serve.errors.AlreadyExists` (something is at ``dst_path``),
        :class:`~combolite_serve.errors.Again` (the source is in use), and
        :class:`~combolite_serve.errors.InvalidArg` (not an old store).
        """
        args = {"src_path": src_path, "dst_path": dst_path, "namespace": namespace}
        for name, value in args.items():
            if not isinstance(value, str):
                raise TypeError(f"{name} must be str, not {type(value).__name__}")
        notes = _Notes()
        ctx = ffi.new_handle(notes)
        copied = ffi.new("size_t *")
        status = lib.cdbs_store_migrate(
            src_path.encode("utf-8"),
            dst_path.encode("utf-8"),
            namespace.encode("utf-8"),
            lib.CDBS_MIGRATE_KEEP_READABLE if keep_readable else 0,
            lib._cdbs_take_note,
            ctx,
            copied,
        )
        if int(status) == int(lib.CDBS_E_DUPLICATE_KEYS):
            raise DuplicateKeys(
                f"the store holds keys more than once ({len(notes.duplicates)} values)",
                tuple(notes.duplicates),
            )
        if int(status) == int(lib.CDBS_E_NOT_FOUND):
            raise NotFound("no such store at the source")
        if int(status) != int(lib.CDBS_OK):
            raise _status_to_exc(status)
        return Migration(int(copied[0]), tuple(notes.duplicates), tuple(notes.other_stores))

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

    def refresh(self) -> None:
        """Bring this store up to date with every other handle's writes (ABI 0.5).

        Afterwards, reads show everything committed before this call began. It writes to disk and
        can wait for other processes, so call it when current data matters, not before every read.
        Raises :class:`~combolite_serve.errors.Again` if other processes kept the store busy; the
        call may then be repeated.
        """
        handle = self._check_open()
        status = lib.cdbs_store_refresh(handle)
        if int(status) != int(lib.CDBS_OK):
            raise _status_to_exc(status)

    def keys(self) -> list[bytes]:
        """Return every key currently stored (the enumeration primitive, ABI 0.2 / #10).

        Walks ``cdbs_kv_count`` + ``cdbs_kv_key_at`` over one reused buffer (keys are bounded by
        ``CDBS_MAX_KEY_LEN``, so no grow-and-retry is needed). The result is a **snapshot** taken at
        the start of the call; it reads the whole store. The order is unspecified; callers
        filter/sort.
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
            if int(st) != int(lib.CDBS_OK):
                raise _status_to_exc(st)
            out.append(bytes(ffi.buffer(buf, int(out_klen[0]))))
        return out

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
