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


class CdbsError(Exception):
    """Base class for every error raised across the combolite-serve C ABI.

    A consumer may catch ``CdbsError`` to handle any adapter-reported failure,
    or a specific subclass for a specific ABI status.
    """


class InvalidArg(CdbsError):
    """A NULL / zero-length / misused argument (``CDBS_E_INVALID_ARG``)."""


class NoMem(CdbsError):
    """An allocation or core write failed (``CDBS_E_NOMEM``)."""


class TooLarge(CdbsError):
    """A key/value length exceeded its ABI bound (``CDBS_E_TOO_LARGE``)."""


class Shutdown(CdbsError):
    """A submit arrived after shutdown began (``CDBS_E_SHUTDOWN``).

    Defensive: not expected on the synchronous KV path, but mapped so no bare
    status can escape untyped.
    """


class Again(CdbsError):
    """A bounded queue was full (``CDBS_E_AGAIN``).

    Defensive: not expected on the synchronous KV path (see ``Shutdown``).
    """


class NotFound(CdbsError):
    """A named store does not exist (``CDBS_E_NOT_FOUND`` in a scan context).

    The KV path maps not-found to ``None`` / ``False``; the inspection path
    (:meth:`Store.scan_rows`) raises this when the store id itself is unknown or
    dropped, distinct from "no more rows" (which ends the iteration cleanly).
    """


class Unsupported(CdbsError):
    """The store's model has no row shape at this ABI (``CDBS_E_UNSUPPORTED``).

    Returned by the 0.5 inspection surface for a columnar relational table or a
    vector / time-series / graph store (ABI 0.5 / #19).
    """


class Security(CdbsError):
    """A read was refused on a confidentiality boundary (``CDBS_E_SECURITY``).

    The 0.5 inspection surface reports this for an enclave (encrypted-domain)
    store, which is never exposed (ABI 0.5 / #19).
    """


class StoreClosed(CdbsError):
    """A method was called on an already-closed :class:`Store`.

    Raised entirely Python-side (the opaque handle is never crossed after
    close), turning a use-after-close into a clean typed error rather than
    dereferencing a freed handle.
    """
