# SPDX-License-Identifier: AGPL-3.0-or-later
"""The SQLite log: append-only, atomic, and able to prove it never rewrote its past."""

import sqlite3
import subprocess
import sys
import threading
from collections.abc import Callable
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
from seal.log.store import LogStore, file_uri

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
        "from seal.log.log import Log; from seal.log.store import LogStore, file_uri\n"
        "LogStore.add_head = lambda *a: os._exit(3)\n"
        "log = Log.open(Path(sys.argv[1]), create=True)\n"
        "log.append(bytes(32), datetime(2027, 1, 1, tzinfo=UTC))\n"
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
        with Log.open(path, create=True) as log:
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

        for size, root in ((kept.tree_size, kept.root_hash), (0, merkle_root([]))):
            current = log.check(size, root)
            assert current is not None
            assert current.tree_size == 9


def test_check_detects_a_rewritten_entry(path: Path, tamper: Callable[..., None]) -> None:
    """Milestone 2 criterion: rewriting the past is detected from a head kept elsewhere."""
    with filled(path, 6) as log:
        kept = log.head(4)
        assert kept is not None
    forged = [*leaves(1), bytes(32), *leaves(4, start=2)]
    roots = [merkle_root(forged[:size]) for size in range(1, 7)]
    # The forger rewrites a leaf and every head after it, so that the log agrees with itself.
    tamper(
        path,
        ("UPDATE leaves SET leaf_hash = ? WHERE leaf_index = 1", (bytes(32),)),
        *(
            ("UPDATE tree_heads SET root_hash = ? WHERE tree_size = ?", (roots[size - 1], size))
            for size in range(2, 7)
        ),
    )

    with Log.open(path, create=False) as log, pytest.raises(InconsistentLogError):
        log.check(kept.tree_size, kept.root_hash)


def test_check_detects_leaves_that_no_longer_match_the_latest_head(
    path: Path, tamper: Callable[..., None]
) -> None:
    filled(path, 4).close()
    tamper(path, ("UPDATE leaves SET leaf_hash = ? WHERE leaf_index = 3", (bytes(32),)))

    with (
        Log.open(path, create=False) as log,
        pytest.raises(InconsistentLogError, match="size 4"),
    ):
        log.check(2, merkle_root(leaves(2)))


def test_check_detects_a_rewritten_intermediate_head(
    path: Path, tamper: Callable[..., None]
) -> None:
    """A head rewritten in the middle must be caught, even with no kept head of its size."""
    with filled(path, 3) as log:
        latest = log.head()
        assert latest is not None
    forged = merkle_root([leaves(1)[0], leaf_hash(b"forged")])
    tamper(path, ("UPDATE tree_heads SET root_hash = ? WHERE tree_size = 2", (forged,)))

    with Log.open(path, create=False) as log:
        with pytest.raises(InconsistentLogError, match="size 2"):
            log.check(latest.tree_size, latest.root_hash)
        with pytest.raises(InconsistentLogError, match="no longer matches"):
            log.trusted_head(2)


def test_a_backdated_head_is_caught_when_it_breaks_the_order(
    path: Path, tamper: Callable[..., None]
) -> None:
    with filled(path, 3) as log:
        latest = log.head()
        assert latest is not None
    tamper(
        path,
        ("UPDATE tree_heads SET timestamp = '2026-12-17T00:00:00Z' WHERE tree_size = 2", ()),
    )

    with Log.open(path, create=False) as log:
        with pytest.raises(InconsistentLogError, match="older"):
            log.check(latest.tree_size, latest.root_hash)
        with pytest.raises(InconsistentLogError, match="older"):
            log.trusted_head(2)


@pytest.mark.parametrize("index", [0, 2, 4])
def test_check_detects_a_deleted_leaf(path: Path, index: int, tamper: Callable[..., None]) -> None:
    with filled(path, 5) as log:
        latest = log.head()
        assert latest is not None
    tamper(path, ("DELETE FROM leaves WHERE leaf_index = ?", (index,)))

    with Log.open(path, create=False) as log, pytest.raises(InconsistentLogError):
        log.check(latest.tree_size, latest.root_hash)


def test_check_detects_a_leaf_beyond_the_latest_head(
    path: Path, tamper: Callable[..., None]
) -> None:
    with filled(path, 3) as log:
        latest = log.head()
        assert latest is not None
    tamper(path, ("INSERT INTO leaves VALUES (3, ?)", (bytes(32),)))

    with Log.open(path, create=False) as log, pytest.raises(InconsistentLogError):
        log.check(latest.tree_size, latest.root_hash)


def test_trusted_head_of_a_genuine_log(path: Path) -> None:
    with filled(path, 6) as log:
        for size in range(1, 7):
            head = log.trusted_head(size)
            assert head is not None
            assert head.root_hash == merkle_root(leaves(size))
        assert log.trusted_head(7) is None


def test_removed_safeguards_are_reported_as_tampering(path: Path) -> None:
    filled(path, 2).close()
    with raw(path) as db:
        db.execute("DROP TRIGGER leaves_are_final_update")

    with pytest.raises(InconsistentLogError, match="safeguards"):
        Log.open(path, create=False)
    with pytest.raises(InconsistentLogError, match="safeguards"):
        Log.open(path, create=True)


def test_a_weakened_table_is_reported_as_tampering(path: Path) -> None:
    filled(path, 1).close()
    with raw(path) as db:
        db.executescript(
            "DROP TRIGGER leaves_without_gaps; DROP TRIGGER leaves_are_final_update;"
            "DROP TRIGGER leaves_are_final_delete; DROP TRIGGER heads_follow_leaves;"
            "ALTER TABLE leaves RENAME TO old;"
            "CREATE TABLE leaves (leaf_index INTEGER PRIMARY KEY, leaf_hash BLOB) STRICT;"
            "INSERT INTO leaves SELECT * FROM old; DROP TABLE old;"
        )

    with pytest.raises(InconsistentLogError, match="safeguards"):
        Log.open(path, create=False)


def test_reading_never_writes_to_the_file(path: Path, tmp_path: Path) -> None:
    foreign = tmp_path / "foreign.db"
    with raw(foreign) as db:
        db.execute("CREATE TABLE notes (text TEXT)")
    db.close()
    before = foreign.read_bytes()
    empty = tmp_path / "empty.db"
    empty.touch()

    for target in (foreign, empty):
        with pytest.raises(LogError, match="not a seal log"):
            Log.open(target, create=False)
    assert foreign.read_bytes() == before
    assert empty.read_bytes() == b""


def test_a_foreign_database_is_not_turned_into_a_log(tmp_path: Path) -> None:
    foreign = tmp_path / "foreign.db"
    with raw(foreign) as db:
        db.execute("CREATE TABLE notes (text TEXT)")
    db.close()
    before = foreign.read_bytes()

    with pytest.raises(LogError, match="not a seal log"):
        Log.open(foreign, create=True)
    assert foreign.read_bytes() == before


def test_appends_never_go_back_in_time(path: Path) -> None:
    with filled(path, 2) as log, pytest.raises(LogError, match="clock"):
        log.append(leaves(1, start=9)[0], NOW.replace(year=2025))


def test_the_database_refuses_a_head_older_than_the_previous_one(path: Path) -> None:
    filled(path, 2).close()
    with raw(path) as db:
        db.execute("BEGIN")
        db.execute("INSERT INTO leaves VALUES (2, zeroblob(32))")
        with pytest.raises(sqlite3.DatabaseError, match="older"):
            db.execute("INSERT INTO tree_heads VALUES (3, zeroblob(32), '2025-01-01T00:00:00Z')")
        db.execute("ROLLBACK")


def test_the_time_of_an_append_is_read_under_the_lock(path: Path) -> None:
    before = datetime.now(UTC).replace(microsecond=0)
    with Log.open(path, create=True) as log:
        entry = log.append(leaves(1)[0])
    after = datetime.now(UTC)

    assert before <= entry.tree_head.timestamp <= after
    assert entry.tree_head.timestamp.microsecond == 0


def test_an_error_after_sqlite_rolled_back_is_not_hidden(path: Path) -> None:
    def fail_after_sqlite_rolled_back(store: LogStore) -> None:
        with store.transaction():
            store._db.execute("ROLLBACK")  # what SQLite does by itself on a full disk
            raise ValueError("original")

    store = LogStore(path, create=True)
    try:
        with pytest.raises(ValueError, match="original"):
            fail_after_sqlite_rolled_back(store)
        with store.transaction():  # the connection is still usable
            store.add_leaf(0, bytes(32))
    finally:
        store.close()


def test_a_head_older_than_the_previous_one_is_caught(
    path: Path, tamper: Callable[..., None]
) -> None:
    with filled(path, 3) as log:
        latest = log.head()
        assert latest is not None
    tamper(
        path,
        ("UPDATE tree_heads SET timestamp = '2026-12-16T10:00:00Z' WHERE tree_size = 1", ()),
    )

    with Log.open(path, create=False) as log:
        with pytest.raises(InconsistentLogError, match="older"):
            log.trusted_head(3)
        with pytest.raises(InconsistentLogError, match="older"):
            log.check(latest.tree_size, latest.root_hash)


def test_a_gap_hidden_by_an_extra_leaf_is_caught(path: Path, tamper: Callable[..., None]) -> None:
    """Same number of leaves, but one is missing in the middle and one is past the end."""
    with filled(path, 5) as log:
        latest = log.head()
        assert latest is not None
    tamper(
        path,
        ("DELETE FROM leaves WHERE leaf_index = 1", ()),
        ("INSERT INTO leaves VALUES (5, ?)", (bytes(32),)),
    )

    with Log.open(path, create=False) as log:
        with pytest.raises(InconsistentLogError, match="removed"):
            log.check(latest.tree_size, latest.root_hash)
        with pytest.raises(InconsistentLogError, match="removed"):
            log.trusted_head(2)


def test_a_missing_head_is_caught(path: Path, tamper: Callable[..., None]) -> None:
    with filled(path, 5) as log:
        latest = log.head()
        assert latest is not None
    tamper(path, ("DELETE FROM tree_heads WHERE tree_size = 3", ()))

    with Log.open(path, create=False) as log:
        with pytest.raises(InconsistentLogError, match="size 3 is missing"):
            log.check(latest.tree_size, latest.root_hash)
        with pytest.raises(InconsistentLogError, match="missing"):
            log.trusted_head(2)


def test_a_reader_cannot_write(path: Path) -> None:
    filled(path, 1).close()
    before = path.read_bytes()

    with Log.open(path, create=False) as log, pytest.raises(sqlite3.OperationalError):
        log._store._db.execute("INSERT INTO meta VALUES ('x', 'y')")
    assert path.read_bytes() == before


def test_a_read_only_log_file_can_still_be_read(path: Path) -> None:
    filled(path, 2).close()
    path.chmod(0o444)
    try:
        with Log.open(path, create=False) as log:
            head = log.trusted_head(2)
            assert head is not None
    finally:
        path.chmod(0o644)


def test_a_reader_recovers_from_a_crash_that_left_a_journal(path: Path) -> None:
    """A crash after SQLite spilled the append to disk leaves a hot journal to roll back."""
    filled(path, 2).close()
    script = (
        "import os, sqlite3, sys\n"
        "db = sqlite3.connect(sys.argv[1], isolation_level=None)\n"
        "db.execute('PRAGMA cache_size = 1')\n"
        "db.execute('BEGIN IMMEDIATE')\n"
        "for index in range(2, 3000):\n"
        "    db.execute('INSERT INTO leaves VALUES (?, randomblob(32))', (index,))\n"
        "os._exit(3)\n"
    )

    result = subprocess.run([sys.executable, "-c", script, str(path)], check=False)  # noqa: S603

    assert result.returncode == 3
    assert path.with_name(path.name + "-journal").exists()
    with Log.open(path, create=False) as log:
        latest = log.head()
        assert latest is not None
        assert latest.tree_size == 2
        assert log.check(2, merkle_root(leaves(2))) == latest


def test_statistics_tables_are_not_tampering(path: Path) -> None:
    filled(path, 3).close()
    with raw(path) as db:
        db.execute("ANALYZE")
    db.close()

    with Log.open(path, create=False) as log:
        assert log.trusted_head(3) is not None


def test_the_time_is_read_once_the_lock_is_held(path: Path) -> None:
    """A writer that waited for another one must not stamp its head with an older time."""
    filled(path, 0).close()
    released = threading.Event()
    calls: list[bool] = []

    def clock() -> datetime:
        calls.append(released.is_set())
        return datetime.now(UTC).replace(microsecond=0)

    holder = LogStore(path, create=True)
    with holder.transaction():
        waiter = threading.Thread(
            target=lambda: Log(LogStore(path, create=True), clock).append(leaves(1)[0])
        )
        waiter.start()
        waiter.join(timeout=0.5)
        assert waiter.is_alive()  # blocked on the lock
        released.set()
    waiter.join()
    holder.close()

    assert calls == [True]


@pytest.mark.parametrize(
    ("posix_path", "expected"),
    [
        ("/srv/a b#c%?.db", "file:/srv/a%20b%23c%25%3F.db"),
        ("C:/My Logs/log.db", "file:/C:/My%20Logs/log.db"),
        ("//server/share/log.db", "file:////server/share/log.db"),
    ],
)
def test_file_uris_keep_every_path_a_path(posix_path: str, expected: str) -> None:
    assert file_uri(posix_path) == expected
