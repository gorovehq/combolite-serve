"""Typed exception hierarchy for the combolite-serve Python adapter.

This module is the *strict typed boundary* (standing mandate): every non-OK
``cdbs_status`` the C ABI can report is mapped to a precise Python type, never a
bare error int or bool. ``CDBS_OK`` is the return path; ``CDBS_E_NOT_FOUND``
maps to ``None`` (not an exception) and ``CDBS_E_BUFFER_TOO_SMALL`` is handled
internally by grow-and-retry -- neither reaches a consumer as one of these
classes.

No exception carries key or value payload bytes: messages describe the status
and class only, so sensitive content never leaks into logs or tracebacks
(master section 5 redaction).
"""

from __future__ import annotations

from dataclasses import dataclass, field


class CdbsError(Exception):
    """Base class for every error raised across the combolite-serve C ABI.

    A consumer may catch ``CdbsError`` to handle any adapter-reported failure,
    or a specific subclass for a specific ABI status.
    """


class InvalidArg(CdbsError):
    """A NULL / zero-length / misused argument (``CDBS_E_INVALID_ARG``)."""


class NoMem(CdbsError):
    """An allocation failed (``CDBS_E_NOMEM``)."""


class TooLarge(CdbsError):
    """A key/value length exceeded its ABI bound (``CDBS_E_TOO_LARGE``)."""


class Shutdown(CdbsError):
    """A submit arrived after shutdown began (``CDBS_E_SHUTDOWN``).

    Defensive: not expected on the synchronous KV path, but mapped so no bare
    status can escape untyped.
    """


class Again(CdbsError):
    """Other processes kept winning or kept the store busy (``CDBS_E_AGAIN``).

    Nothing was changed, and the call may be repeated.
    """


class OldLayout(CdbsError):
    """The store was written by ABI 0.4 or earlier (``CDBS_E_OLD_LAYOUT``).

    Nothing was read or changed. Copy the store with
    :meth:`combolite_serve.Store.migrate`, then open the copy.
    """


@dataclass(frozen=True)
class DuplicateValue:
    """One value of a key that an ABI 0.4 store holds more than once.

    ``readable`` marks the value that ABI 0.4 returns for the key. The key is left out
    of the ``repr``, so that it doesn't end up in logs.
    """

    key: bytes = field(repr=False)
    value_len: int
    value_sha256: bytes
    readable: bool


class DuplicateKeys(CdbsError):
    """The store to migrate holds a key more than once (``CDBS_E_DUPLICATE_KEYS``).

    Nothing was written. ``duplicates`` lists every value of every such key, a key's
    values together and the readable one first; the message doesn't name them.
    """

    def __init__(self, message: str, duplicates: tuple[DuplicateValue, ...] = ()) -> None:
        """Keep the duplicates beside the message."""
        super().__init__(message)
        self.duplicates = duplicates


class AlreadyExists(CdbsError):
    """Something exists at a migration's destination (``CDBS_E_EXISTS``).

    It was left alone.
    """


class NotFound(CdbsError):
    """There is no store to migrate at the source (``CDBS_E_NOT_FOUND``).

    Looking up a missing key never raises this: it returns ``None``.
    """


class Internal(CdbsError):
    """The core reported an unexpected failure (``CDBS_E_INTERNAL``).

    Examples are an I/O error, a missing directory or a damaged row. After a failed
    write, the change may still have been stored.
    """


class StoreClosed(CdbsError):
    """A method was called on an already-closed :class:`Store`.

    Raised entirely Python-side (the opaque handle is never crossed after
    close), turning a use-after-close into a clean typed error rather than
    dereferencing a freed handle.
    """
