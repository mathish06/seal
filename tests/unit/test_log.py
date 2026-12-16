# SPDX-License-Identifier: AGPL-3.0-or-later
"""The SQLite log: append-only, atomic, and able to prove it never rewrote its past."""

import sqlite3
import subprocess
import sys
import threading
from datetime import UTC, datetime
from pathlib import Path

import pytest

from seal.core.merkle import (
    leaf_hash,
    merkle_root,
    verify_consistency,
    verify_inclusion,
)
from seal.log.errors import InconsistentLogError, LogError
from seal.log.log import Log
from seal.log.store import LogStore

NOW = datetime(2026, 12, 16, 9, 30, tzinfo=UTC)


def leaves(count: int, start: int = 0) -> list[bytes]:
    return [leaf_hash(index.to_bytes(4, "big")) for index in range(start, start + count)]


@pytest.fixture
def path(tmp_path: Path) -> Path:
    return tmp_path / "data" / "log.db"


def filled(path: Path, count: int) -> Log:
    log = Log.open(path, create=True)
    for leaf in leaves(count):
        log.append(leaf, NOW)
    return log


def raw(path: Path) -> sqlite3.Connection:
    return sqlite3.connect(path, isolation_level=None)


def test_a_new_log_is_empty(path: Path) -> None:
    with Log.open(path, create=True) as log:
        assert log.head() is None


def test_opening_a_missing_log_without_creating_it_fails(path: Path) -> None:
    with pytest.raises(LogError, match="no log"):
        Log.open(path, create=False)
    assert not path.exists()


def test_each_append_publishes_the_head_of_the_new_tree(path: Path) -> None:
    with Log.open(path, create=True) as log:
        for index, leaf in enumerate(leaves(9)):
            entry = log.append(leaf, NOW)
            head = entry.tree_head

            assert entry.leaf_index == index
            assert head.tree_size == index + 1
            assert head.root_hash == merkle_root(leaves(index + 1))
            verify_inclusion(leaf, index, head.tree_size, entry.inclusion_path, head.root_hash)


def test_the_log_survives_closing(path: Path) -> None:
    filled(path, 5).close()

    with Log.open(path, create=False) as log:
        head = log.head()
        assert head is not None
        assert head.tree_size == 5
        assert head.root_hash == merkle_root(leaves(5))
        assert head.timestamp == NOW


def test_every_old_head_stays_available_and_consistent(path: Path) -> None:
    with filled(path, 12) as log:
        latest = log.head()
        assert latest is not None
        for size in range(1, 13):
            old = log.head(size)
            assert old is not None
            verify_consistency(
                size,
                latest.tree_size,
                old.root_hash,
                latest.root_hash,
                log.consistency_proof(size, latest.tree_size),
            )


def test_no_head_for_a_size_the_log_never_had(path: Path) -> None:
    with filled(path, 3) as log:
        assert log.head(4) is None


def test_a_consistency_proof_cannot_go_backwards(path: Path) -> None:
    with filled(path, 3) as log, pytest.raises(LogError):
        log.consistency_proof(3, 2)


@pytest.mark.parametrize(
    "statement",
    [
        "UPDATE leaves SET leaf_hash = zeroblob(32) WHERE leaf_index = 0",
        "DELETE FROM leaves WHERE leaf_index = 2",
        "UPDATE tree_heads SET timestamp = '2000-01-01T00:00:00Z'",
        "DELETE FROM tree_heads",
        "INSERT INTO leaves (leaf_index, leaf_hash) VALUES (7, zeroblob(32))",
        "INSERT INTO tree_heads (tree_size, root_hash, timestamp) "
        "VALUES (9, zeroblob(32), '2026-12-16T09:30:00Z')",
    ],
    ids=["update leaf", "delete leaf", "update head", "delete head", "gap", "head ahead"],
)
def test_the_database_refuses_anything_but_appends(path: Path, statement: str) -> None:
    filled(path, 3).close()

    with raw(path) as db, pytest.raises(sqlite3.DatabaseError):
        db.execute(statement)


def test_a_failed_append_leaves_no_trace(path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    log = filled(path, 2)

    def fail(*_: object) -> None:
        raise RuntimeError("crash between the leaf and its tree head")

    monkeypatch.setattr(LogStore, "add_head", fail)
    with pytest.raises(RuntimeError):
        log.append(leaves(1, start=99)[0], NOW)
    monkeypatch.undo()

    head = log.head()
    assert head is not None
    assert head.tree_size == 2
    assert log.append(leaves(1, start=99)[0], NOW).leaf_index == 2


def test_a_process_killed_in_the_middle_of_an_append_leaves_no_trace(path: Path) -> None:
    """os._exit skips every cleanup, like a power cut: only SQLite's journal remains."""
    filled(path, 2).close()
    script = (
        "import os, sys; from pathlib import Path; from datetime import UTC, datetime\n"
        "from seal.log.log import Log; from seal.log.store import LogStore\n"
        "LogStore.add_head = lambda *a: os._exit(3)\n"
        "log = Log.open(Path(sys.argv[1]), create=False)\n"
        "log.append(bytes(32), datetime(2026, 1, 1, tzinfo=UTC))\n"
    )

    result = subprocess.run([sys.executable, "-c", script, str(path)], check=False)  # noqa: S603

    assert result.returncode == 3
    with Log.open(path, create=False) as log:
        head = log.head()
        assert head is not None
        assert head.tree_size == 2
        assert log.consistency_proof(2, 2) == ()


def test_concurrent_appends_get_distinct_positions(path: Path) -> None:
    filled(path, 0).close()
    positions: list[int] = []
    lock = threading.Lock()

    def writer(start: int) -> None:
        with Log.open(path, create=False) as log:
            for leaf in leaves(15, start=start):
                index = log.append(leaf, NOW).leaf_index
                with lock:
                    positions.append(index)

    threads = [threading.Thread(target=writer, args=(1000 * n,)) for n in range(4)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    assert sorted(positions) == list(range(60))
    with Log.open(path, create=False) as log:
        latest = log.head()
        assert latest is not None
        assert latest.tree_size == 60
        log.check(1, _root_at(log, 1))


def _root_at(log: Log, size: int) -> bytes:
    head = log.head(size)
    assert head is not None
    return head.root_hash


def test_check_accepts_a_log_that_only_grew(path: Path) -> None:
    with filled(path, 5) as log:
        kept = log.head()
        assert kept is not None
        for leaf in leaves(4, start=50):
            log.append(leaf, NOW)

        assert log.check(kept.tree_size, kept.root_hash).tree_size == 9
        assert log.check(0, merkle_root([])).tree_size == 9


def test_check_detects_a_rewritten_entry(path: Path) -> None:
    """Milestone 2 criterion: rewriting the past is detected from a head kept elsewhere."""
    with filled(path, 6) as log:
        kept = log.head(4)
        assert kept is not None

    with raw(path) as db:
        # The owner of the file can do anything: drop the guard, rewrite, recompute heads.
        db.execute("DROP TRIGGER leaves_are_final_update")
        db.execute("DROP TRIGGER heads_are_final_update")
        db.execute("UPDATE leaves SET leaf_hash = ? WHERE leaf_index = 1", (bytes(32),))
        forged = [*leaves(1), bytes(32), *leaves(4, start=2)]
        db.execute(
            "UPDATE tree_heads SET root_hash = ? WHERE tree_size = 6", (merkle_root(forged),)
        )

    with Log.open(path, create=False) as log, pytest.raises(InconsistentLogError):
        log.check(kept.tree_size, kept.root_hash)


def test_check_detects_leaves_that_no_longer_match_the_latest_head(path: Path) -> None:
    filled(path, 4).close()
    with raw(path) as db:
        db.execute("DROP TRIGGER leaves_are_final_update")
        db.execute("UPDATE leaves SET leaf_hash = ? WHERE leaf_index = 3", (bytes(32),))

    with (
        Log.open(path, create=False) as log,
        pytest.raises(InconsistentLogError, match="latest tree head"),
    ):
        log.check(2, merkle_root(leaves(2)))


def test_check_detects_a_log_rebuilt_from_scratch(path: Path, tmp_path: Path) -> None:
    with filled(path, 5) as log:
        kept = log.head()
        assert kept is not None
    path.unlink()
    with Log.open(path, create=True) as log:
        for leaf in leaves(7, start=500):
            log.append(leaf, NOW)

        with pytest.raises(InconsistentLogError):
            log.check(kept.tree_size, kept.root_hash)


@pytest.mark.parametrize("size", [6, 100])
def test_check_detects_a_log_smaller_than_the_kept_head(path: Path, size: int) -> None:
    with filled(path, 5) as log, pytest.raises(InconsistentLogError, match="smaller"):
        log.check(size, merkle_root(leaves(5)))


def test_check_of_an_empty_log(path: Path) -> None:
    with Log.open(path, create=True) as log, pytest.raises(InconsistentLogError):
        log.check(0, merkle_root([]))


def test_a_log_from_an_unknown_version_is_refused(path: Path) -> None:
    filled(path, 1).close()
    with raw(path) as db:
        db.execute("UPDATE meta SET value = '2' WHERE key = 'schema'")

    with pytest.raises(LogError, match="unknown version"):
        Log.open(path, create=False)


def test_a_malformed_stored_timestamp_is_refused(path: Path) -> None:
    filled(path, 0).close()
    with raw(path) as db:
        db.execute("INSERT INTO leaves VALUES (0, zeroblob(32))")
        db.execute("INSERT INTO tree_heads VALUES (1, zeroblob(32), 'yesterday')")

    with Log.open(path, create=False) as log, pytest.raises(LogError, match="timestamp"):
        log.head()


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX permissions")
def test_the_log_directory_is_private(path: Path) -> None:
    filled(path, 0).close()

    assert path.parent.stat().st_mode & 0o777 == 0o700
