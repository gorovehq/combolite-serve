"""Hermetic pytest fixtures for the combolite_serve adapter.

Every store is opened under ``tmp_path`` -- no network, no shared mutable state,
order-independent (master section 4 test hygiene).
"""

from __future__ import annotations

import os
from collections.abc import Iterator
from pathlib import Path

import pytest

from combolite_serve import Store


@pytest.fixture(autouse=True)
def _no_chaos() -> Iterator[None]:
    """Ensure the red->green chaos lever is off unless a test opts in."""
    os.environ.pop("CDBS_PY_CHAOS", None)
    yield
    os.environ.pop("CDBS_PY_CHAOS", None)


@pytest.fixture
def store(tmp_path: Path) -> Iterator[Store]:
    """Yield an open, hermetic store rooted in a temp dir; close it after."""
    s = Store.open(str(tmp_path / "db"), "test-ns")
    try:
        yield s
    finally:
        s.close()
