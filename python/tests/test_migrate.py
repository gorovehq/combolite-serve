"""``Store.migrate`` on a store that the real ABI 0.4 library wrote.

``data/kv-abi-0.4.cdbarch.gz`` was made with the library built from commit 80b8f29. It holds
two namespaces: ``kv`` (``a``, put twice; ``empty``; and ``gone``, deleted) and ``dups``, where two
open handles each put ``k``.
"""

from __future__ import annotations

import gzip
import hashlib
from pathlib import Path

import pytest

from combolite_serve import (
    Again,
    AlreadyExists,
    DuplicateKeys,
    InvalidArg,
    Migration,
    NotFound,
    OldLayout,
    Store,
)

DATA = Path(__file__).parent / "data" / "kv-abi-0.4.cdbarch.gz"


@pytest.fixture
def old(tmp_path: Path) -> str:
    """The base path of a fresh copy of the old store."""
    (tmp_path / "old.cdbarch").write_bytes(gzip.decompress(DATA.read_bytes()))
    return str(tmp_path / "old")


def _pairs(path: str, namespace: str) -> dict[bytes, bytes | None]:
    with Store.open(path, namespace) as s:
        keys = s.keys()
        return {k: s.get(k) for k in keys}


def test_old_store_has_to_be_migrated(old: str) -> None:
    with pytest.raises(OldLayout):
        Store.open(old, "kv")


def test_migrate_copies_current_values(old: str, tmp_path: Path) -> None:
    dst = str(tmp_path / "new")
    assert Store.migrate(old, dst, "kv") == Migration(2, (), ("dups",))
    assert _pairs(dst, "kv") == {b"a": b"one again", b"empty": b""}
    assert sorted(p.name for p in tmp_path.iterdir()) == ["new.cdbarch", "old.cdbarch"]
    # The source is as it was: still old, still complete.
    assert Store.migrate(old, str(tmp_path / "again"), "kv").copied == 2


def test_duplicate_keys_stop_it_and_are_listed(old: str, tmp_path: Path) -> None:
    dst = str(tmp_path / "new")
    with pytest.raises(DuplicateKeys) as e:
        Store.migrate(old, dst, "dups")
    assert [(d.key, d.value_len, d.value_sha256, d.readable) for d in e.value.duplicates] == [
        (b"k", 5, hashlib.sha256(b"first").digest(), True),
        (b"k", 7, hashlib.sha256(b"second!").digest(), False),
    ]
    assert not list(tmp_path.glob("new*"))

    done = Store.migrate(old, dst, "dups", keep_readable=True)
    assert (done.copied, len(done.duplicates)) == (2, 2)
    assert _pairs(dst, "dups") == {b"k": b"first", b"other": b"1"}


def test_error_text_does_not_contain_the_key(old: str, tmp_path: Path) -> None:
    with pytest.raises(DuplicateKeys) as e:
        Store.migrate(old, str(tmp_path / "new"), "dups")
    text = f"{e.value} {e.value!r} {e.value.duplicates!r}"
    assert "b'k'" not in text
    assert "key=" not in text


def test_refusals(old: str, tmp_path: Path) -> None:
    dst = str(tmp_path / "new")
    with pytest.raises(NotFound):
        Store.migrate(str(tmp_path / "missing"), dst, "kv")
    with pytest.raises(NotFound):
        Store.migrate(old, dst, "missing")
    with pytest.raises(TypeError):
        Store.migrate(old, dst, b"kv")  # type: ignore[arg-type]
    Store.migrate(old, dst, "kv")
    with pytest.raises(AlreadyExists):
        Store.migrate(old, dst, "kv")
    with pytest.raises(InvalidArg):
        Store.migrate(dst, str(tmp_path / "newer"), "kv")
    with Store.open(old, "unrelated"), pytest.raises(Again):
        Store.migrate(old, str(tmp_path / "newer"), "kv")
