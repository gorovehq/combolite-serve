"""The compiled cffi extension imports and resolves every bound symbol (AC1)."""

from __future__ import annotations


def test_cdbs_extension_imports() -> None:
    """``combolite_serve._cdbs`` imports with no unresolved-symbol error."""
    from combolite_serve._cdbs import ffi, lib

    # The four bound functions resolved against the merged shared lib.
    for name in ("cdbs_store_open", "cdbs_kv_put", "cdbs_kv_get", "cdbs_store_close"):
        assert hasattr(lib, name), f"missing bound function {name}"

    # The bound constants came through from the real header (single source).
    assert int(lib.CDBS_MAX_KEY_LEN) == 512
    assert int(lib.CDBS_MAX_VAL_LEN) == 64 * 1024
    assert int(lib.CDBS_OK) == 0
    assert int(lib.CDBS_E_NOT_FOUND) == -5
    assert ffi is not None
