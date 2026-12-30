# SPDX-License-Identifier: AGPL-3.0-or-later
"""The SQLite log: append-only, atomic, and able to prove it never rewrote its past."""

import os
import sqlite3
import subprocess
import sys
import threading
from collections.abc import Callable
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from fake_keys import KEYS, OTHER_KEYS, SUBPROCESS_PRELUDE, Ed25519Signer, MemoryKeys

from seal.core.merkle import (
    leaf_hash,
    merkle_root,
    verify_consistency,
    verify_inclusion,
)
from seal.core.proof import Signature, TreeHead
from seal.core.signature import TrustedKey, check_head_signature, sign_head
from seal.log import rows as rows_module
from seal.log import store as store_module
from seal.log.errors import InconsistentLogError, LogError
from seal.log.log import Log, _same_head
from seal.log.schema import SCHEMA
from seal.log.store import LogStore, file_uri

# Every log of these tests is signed with Ed25519 (fake_keys.KEYS): fast, and enough to
# test what the log signs and checks. CLI tests use the real SLH-DSA key file.
pytestmark = pytest.mark.usefixtures("ed25519")

NOW = datetime(2026, 12, 16, 9, 30, tzinfo=UTC)


def leaves(count: int, start: int = 0) -> list[bytes]:
    return [leaf_hash(index.to_bytes(4, "big")) for index in range(start, start + count)]


@pytest.fixture
def path(tmp_path: Path) -> Path:
    return tmp_path / "data" / "log.db"


def filled(path: Path, count: int, keys: MemoryKeys = KEYS) -> Log:
    log = Log.open(path, create=True, keys=keys)
    for leaf in leaves(count):
        log.append(leaf, NOW)
    return log


def raw(path: Path) -> sqlite3.Connection:
    return sqlite3.connect(path, isolation_level=None)


def test_a_new_log_is_empty(path: Path) -> None:
    with Log.open(path, create=True, keys=KEYS) as log:
        assert log.head() is None


def test_opening_a_missing_log_without_creating_it_fails(path: Path) -> None:
    with pytest.raises(LogError, match="no log"):
        Log.open(path, create=False, keys=KEYS)
    assert not path.exists()


def test_each_append_publishes_the_head_of_the_new_tree(path: Path) -> None:
    with Log.open(path, create=True, keys=KEYS) as log:
        for index, leaf in enumerate(leaves(9)):
            entry = log.append(leaf, NOW)
            head = entry.tree_head

            assert entry.leaf_index == index
            assert head.tree_size == index + 1
            assert head.root_hash == merkle_root(leaves(index + 1))
            verify_inclusion(leaf, index, head.tree_size, entry.inclusion_path, head.root_hash)


def test_the_log_survives_closing(path: Path) -> None:
    filled(path, 5).close()

    with Log.open(path, create=False, keys=KEYS) as log:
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
            path_between = log.consistency_proof(size, latest.tree_size)
            assert path_between is not None
            verify_consistency(
                size, latest.tree_size, old.root_hash, latest.root_hash, path_between
            )


def test_no_head_for_a_size_the_log_never_had(path: Path) -> None:
    with filled(path, 3) as log:
        assert log.head(4) is None


def test_a_consistency_proof_cannot_go_backwards(path: Path) -> None:
    with filled(path, 3) as log, pytest.raises(LogError):
        log.consistency_proof(3, 2)


def test_no_consistency_proof_for_a_size_the_log_never_had(path: Path) -> None:
    with filled(path, 3) as log:
        assert log.consistency_proof(3, 4) is None


def test_no_consistency_proof_from_a_rewritten_log(path: Path, tamper: Callable[..., None]) -> None:
    filled(path, 3).close()
    tamper(path, ("UPDATE leaves SET leaf_hash = ? WHERE leaf_index = 0", (bytes(32),)))

    with Log.open(path, create=False, keys=KEYS) as log, pytest.raises(InconsistentLogError):
        log.consistency_proof(1, 2)


@pytest.mark.parametrize(
    "statement",
    [
        "UPDATE leaves SET leaf_hash = zeroblob(32) WHERE leaf_index = 0",
        "DELETE FROM leaves WHERE leaf_index = 2",
        "UPDATE tree_heads SET timestamp = '2000-01-01T00:00:00Z'",
        "DELETE FROM tree_heads",
        "INSERT INTO leaves (leaf_index, leaf_hash) VALUES (7, zeroblob(32))",
        "INSERT INTO tree_heads (tree_size, root_hash, timestamp, signature) "
        "VALUES (9, zeroblob(32), '2026-12-16T09:30:00Z', zeroblob(64))",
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

    with monkeypatch.context() as patched:
        patched.setattr(LogStore, "add_head", fail)
        with pytest.raises(RuntimeError):
            log.append(leaves(1, start=99)[0], NOW)

    head = log.head()
    assert head is not None
    assert head.tree_size == 2
    assert log.append(leaves(1, start=99)[0], NOW).leaf_index == 2


def test_a_process_killed_in_the_middle_of_an_append_leaves_no_trace(path: Path) -> None:
    """os._exit skips every cleanup, like a power cut: only SQLite's journal remains."""
    filled(path, 2).close()
    script = SUBPROCESS_PRELUDE + (
        "import os, sys; from pathlib import Path; from datetime import UTC, datetime\n"
        "from seal.log.log import Log; from seal.log.store import LogStore\n"
        "LogStore.add_head = lambda *a: os._exit(3)\n"
        "log = Log.open(Path(sys.argv[1]), create=True, keys=KEYS)\n"
        "log.append(bytes(32), datetime(2027, 1, 1, tzinfo=UTC))\n"
    )

    result = subprocess.run([sys.executable, "-c", script, str(path)], check=False)  # noqa: S603

    assert result.returncode == 3
    with Log.open(path, create=False, keys=KEYS) as log:
        head = log.head()
        assert head is not None
        assert head.tree_size == 2
        assert log.consistency_proof(2, 2) == ()


def test_concurrent_appends_get_distinct_positions(path: Path) -> None:
    filled(path, 0).close()
    positions: list[int] = []
    lock = threading.Lock()

    def writer(start: int) -> None:
        with Log.open(path, create=True, keys=KEYS) as log:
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
    with Log.open(path, create=False, keys=KEYS) as log:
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

    with Log.open(path, create=False, keys=KEYS) as log, pytest.raises(InconsistentLogError):
        log.check(kept.tree_size, kept.root_hash)


def test_check_detects_leaves_that_no_longer_match_the_latest_head(
    path: Path, tamper: Callable[..., None]
) -> None:
    filled(path, 4).close()
    tamper(path, ("UPDATE leaves SET leaf_hash = ? WHERE leaf_index = 3", (bytes(32),)))

    with (
        Log.open(path, create=False, keys=KEYS) as log,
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

    with Log.open(path, create=False, keys=KEYS) as log:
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

    with Log.open(path, create=False, keys=KEYS) as log:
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

    with Log.open(path, create=False, keys=KEYS) as log, pytest.raises(InconsistentLogError):
        log.check(latest.tree_size, latest.root_hash)


def test_check_detects_a_leaf_beyond_the_latest_head(
    path: Path, tamper: Callable[..., None]
) -> None:
    with filled(path, 3) as log:
        latest = log.head()
        assert latest is not None
    tamper(path, ("INSERT INTO leaves VALUES (3, ?)", (bytes(32),)))

    with Log.open(path, create=False, keys=KEYS) as log, pytest.raises(InconsistentLogError):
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
        Log.open(path, create=False, keys=KEYS)
    with pytest.raises(InconsistentLogError, match="safeguards"):
        Log.open(path, create=True, keys=KEYS)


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
        Log.open(path, create=False, keys=KEYS)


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
            Log.open(target, create=False, keys=KEYS)
    assert foreign.read_bytes() == before
    assert empty.read_bytes() == b""


def test_a_foreign_database_is_not_turned_into_a_log(tmp_path: Path) -> None:
    foreign = tmp_path / "foreign.db"
    with raw(foreign) as db:
        db.execute("CREATE TABLE notes (text TEXT)")
    db.close()
    before = foreign.read_bytes()

    with pytest.raises(LogError, match="not a seal log"):
        Log.open(foreign, create=True, keys=KEYS)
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
            db.execute(
                "INSERT INTO tree_heads VALUES (3, zeroblob(32), '2025-01-01T00:00:00Z', x'00')"
            )
        db.execute("ROLLBACK")


def test_the_time_of_an_append_is_read_under_the_lock(path: Path) -> None:
    before = datetime.now(UTC).replace(microsecond=0)
    with Log.open(path, create=True, keys=KEYS) as log:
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

    with Log.open(path, create=False, keys=KEYS) as log:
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

    with Log.open(path, create=False, keys=KEYS) as log:
        with pytest.raises(InconsistentLogError, match="removed"):
            log.check(latest.tree_size, latest.root_hash)
        with pytest.raises(InconsistentLogError, match="removed"):
            log.trusted_head(2)


def test_a_missing_head_is_caught(path: Path, tamper: Callable[..., None]) -> None:
    with filled(path, 5) as log:
        latest = log.head()
        assert latest is not None
    tamper(path, ("DELETE FROM tree_heads WHERE tree_size = 3", ()))

    with Log.open(path, create=False, keys=KEYS) as log:
        with pytest.raises(InconsistentLogError, match="size 3 is missing"):
            log.check(latest.tree_size, latest.root_hash)
        with pytest.raises(InconsistentLogError, match="missing"):
            log.trusted_head(2)


def test_a_reader_cannot_write(path: Path) -> None:
    filled(path, 1).close()
    before = path.read_bytes()

    with Log.open(path, create=False, keys=KEYS) as log, pytest.raises(sqlite3.OperationalError):
        log._store._db.execute("INSERT INTO meta VALUES ('x', 'y')")
    assert path.read_bytes() == before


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
    with Log.open(path, create=False, keys=KEYS) as log:
        latest = log.head()
        assert latest is not None
        assert latest.tree_size == 2
        assert log.check(2, merkle_root(leaves(2))) == latest


def test_statistics_tables_are_not_tampering(path: Path) -> None:
    filled(path, 3).close()
    with raw(path) as db:
        db.execute("ANALYZE")
    db.close()

    with Log.open(path, create=False, keys=KEYS) as log:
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
            target=lambda: Log(LogStore(path, create=True), KEYS, clock).append(leaves(1)[0])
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


def test_check_detects_a_log_rebuilt_from_scratch(path: Path) -> None:
    with filled(path, 5) as log:
        kept = log.head()
        assert kept is not None
    path.unlink()
    with Log.open(path, create=True, keys=KEYS) as log:
        for leaf in leaves(7, start=500):
            log.append(leaf, NOW)

        with pytest.raises(InconsistentLogError):
            log.check(kept.tree_size, kept.root_hash)


def test_only_a_kept_key_exposes_a_log_signed_again_with_another_key(path: Path) -> None:
    """Whoever can write the log can replace its key too, sign the same leaves again and
    move their dates: the root is the same, since dates are not part of the tree."""
    with filled(path, 5) as log:
        kept, key = log.head(), log.public_key()
    assert kept is not None
    assert key is not None
    path.unlink()
    with Log(LogStore(path, create=True), OTHER_KEYS) as forged:
        for leaf in leaves(5):
            forged.append(leaf, datetime(2001, 1, 1, tzinfo=UTC))

        assert forged.check(5, kept.root_hash) is not None  # nothing shows without the key
        with pytest.raises(InconsistentLogError, match="not the key you kept"):
            forged.check(5, kept.root_hash, key)


def test_check_accepts_the_kept_key_of_the_log(path: Path) -> None:
    with filled(path, 5) as log:
        kept = log.head(3)
        assert kept is not None

        assert log.check(3, kept.root_hash, KEYS.load_signer().public_key) == log.head()


def test_a_log_without_key_is_not_the_log_of_a_kept_key(path: Path) -> None:
    """An emptied log extends the empty tree, but it is not the log the key comes from."""
    with Log(LogStore(path, create=True), KEYS) as log:
        assert log.check(0, merkle_root(())) is None
        with pytest.raises(InconsistentLogError, match="not the key you kept"):
            log.check(0, merkle_root(()), KEYS.load_signer().public_key)


@pytest.mark.parametrize("size", [6, 100])
def test_check_detects_a_log_smaller_than_the_kept_head(path: Path, size: int) -> None:
    with filled(path, 5) as log, pytest.raises(InconsistentLogError, match="smaller"):
        log.check(size, merkle_root(leaves(5)))


def test_check_of_an_empty_log(path: Path) -> None:
    with Log.open(path, create=True, keys=KEYS) as log:
        assert log.check(0, merkle_root([])) is None
        with pytest.raises(InconsistentLogError, match="smaller"):
            log.check(1, merkle_root(leaves(1)))
        with pytest.raises(InconsistentLogError, match="empty tree"):
            log.check(0, bytes(32))


def test_a_log_with_leaves_but_no_head_is_tampering(
    path: Path, tamper: Callable[..., None]
) -> None:
    filled(path, 3).close()
    tamper(path, ("DELETE FROM tree_heads", ()))

    with Log.open(path, create=False, keys=KEYS) as log:
        with pytest.raises(InconsistentLogError, match="no tree head"):
            log.check(0, merkle_root([]))
        with pytest.raises(InconsistentLogError, match="no tree head"):
            log.trusted_head(1)


def test_a_deleted_latest_head_is_tampering_not_a_foreign_proof(
    path: Path, tamper: Callable[..., None]
) -> None:
    """The entry under dispute is the last one: its head must not just vanish."""
    filled(path, 4).close()
    tamper(path, ("DELETE FROM tree_heads WHERE tree_size = 4", ()))

    with Log.open(path, create=False, keys=KEYS) as log, pytest.raises(InconsistentLogError):
        log.trusted_head(4)


@pytest.mark.parametrize(
    ("version", "message"), [("3", "unknown version"), ("1", "earlier version")]
)
def test_a_log_from_another_version_is_refused(
    path: Path, tamper: Callable[..., None], version: str, message: str
) -> None:
    """A version 1 log has unsigned heads: signing them now would date them to now."""
    filled(path, 1).close()
    tamper(path, ("UPDATE meta SET value = ? WHERE key = 'schema'", (version,)))

    for create in (False, True):
        with pytest.raises(LogError, match=message):
            Log.open(path, create=create, keys=KEYS)


@pytest.mark.parametrize(
    ("column", "value"),
    [
        ("timestamp", "yesterday"),
        ("timestamp", "2026-02-30T00:00:00Z"),
        ("timestamp", 7),
        ("tree_size", 2**63 - 1),
    ],
)
def test_a_head_row_seal_never_writes_is_tampering(
    path: Path, tamper: Callable[..., None], column: str, value: object
) -> None:
    filled(path, 2).close()
    tamper(path, (f"UPDATE tree_heads SET {column} = ? WHERE tree_size = 1", (value,)))  # noqa: S608

    with Log.open(path, create=False, keys=KEYS) as log, pytest.raises(InconsistentLogError):
        log.check(0, merkle_root([]))


def test_a_trigger_hidden_under_a_statistics_name_is_tampering(path: Path) -> None:
    filled(path, 2).close()
    # A name starting with sqlite_ is reserved: only a direct edit of the schema gets it.
    with raw(path) as db:
        db.execute("PRAGMA writable_schema = ON")
        db.execute(
            "INSERT INTO sqlite_master VALUES ('trigger', 'sqlite_stat1', 'tree_heads', 0, "
            "'CREATE TRIGGER sqlite_stat1 BEFORE INSERT ON tree_heads "
            "BEGIN SELECT RAISE(IGNORE); END')"
        )
    db.close()

    with pytest.raises(InconsistentLogError, match="safeguards"):
        Log.open(path, create=True, keys=KEYS)


def test_an_append_whose_head_is_dropped_fails(path: Path) -> None:
    store = LogStore(path, create=True)
    store._db.execute(
        "CREATE TEMP TRIGGER drop_heads BEFORE INSERT ON main.tree_heads "
        "BEGIN SELECT RAISE(IGNORE); END"
    )
    log = Log(store, KEYS)

    with pytest.raises(InconsistentLogError, match="did not keep"):
        log.append(leaves(1)[0], NOW)
    assert store.size() == 0  # the leaf was rolled back with it
    log.close()


def test_a_wal_log_is_refused(path: Path) -> None:
    filled(path, 1).close()
    with raw(path) as db:
        db.execute("PRAGMA journal_mode = WAL")
    db.close()

    with pytest.raises(LogError, match="journal mode"):
        Log.open(path, create=False, keys=KEYS)


def test_audits_see_one_state_while_another_process_appends(path: Path) -> None:
    """An honest log being appended to must never look rewritten to a reader."""
    with Log.open(path, create=True, keys=KEYS) as log:  # real times: the writer appends after them
        for leaf in leaves(3):
            log.append(leaf)
    script = SUBPROCESS_PRELUDE + (
        "import sys; from pathlib import Path\n"
        "from seal.log.log import Log\n"
        "log = Log.open(Path(sys.argv[1]), create=True, keys=KEYS)\n"
        "for n in range(200):\n"
        "    log.append(n.to_bytes(32, 'big'))\n"
    )
    writer = subprocess.Popen([sys.executable, "-c", script, str(path)])  # noqa: S603
    audits = 0
    try:
        with Log.open(path, create=False, keys=KEYS) as log:
            while writer.poll() is None or audits < 20:
                assert log.trusted_head(1) is not None
                log.check(1, merkle_root(leaves(1)))
                audits += 1
    finally:
        writer.wait()
    assert writer.returncode == 0
    assert audits >= 20


@pytest.mark.parametrize(
    ("name", "message"),
    [
        ("SQLITE_READONLY_ROLLBACK", "can write the log and its folder"),
        ("SQLITE_READONLY_RECOVERY", "can write the log and its folder"),
        ("SQLITE_READONLY_DIRECTORY", "permissions"),
        ("SQLITE_BUSY", "busy"),
        ("SQLITE_NOTADB", "not a seal log"),
    ],
)
def test_sqlite_errors_are_named(name: str, message: str) -> None:
    error = sqlite3.OperationalError("details")
    error.sqlite_errorname = name

    assert message in store_module._describe(error)


def test_the_read_only_fallback_opens_the_log(path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """When rw cannot open at all (read-only file system), ro still reads the log."""
    filled(path, 2).close()
    real_connect = sqlite3.connect

    def no_rw(database: str, **options: Any) -> sqlite3.Connection:  # noqa: ANN401
        if "mode=rw" in database:
            raise sqlite3.OperationalError("unable to open database file")
        connection: sqlite3.Connection = real_connect(database, **options)
        return connection

    monkeypatch.setattr(sqlite3, "connect", no_rw)
    with Log.open(path, create=False, keys=KEYS) as log:
        assert log.trusted_head(2) is not None


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX permissions")
def test_the_log_directory_is_private(path: Path) -> None:
    filled(path, 0).close()

    assert path.parent.stat().st_mode & 0o777 == 0o700


LOOSE = {
    "leaves": "CREATE TABLE leaves (leaf_index INTEGER PRIMARY KEY, leaf_hash ANY) STRICT",
    "tree_heads": (
        "CREATE TABLE tree_heads (tree_size INTEGER PRIMARY KEY, root_hash ANY, timestamp ANY,"
        " signature ANY) STRICT"
    ),
}


def plant(path: Path, table: str, statement: str, value: object) -> None:
    """Loosen a table, store a value seal never writes, then restore the schema.

    Only an edit of the schema itself gets such a value past STRICT and the triggers.
    """
    with raw(path) as db:
        (original,) = db.execute(
            "SELECT sql FROM sqlite_master WHERE name = ?", (table,)
        ).fetchone()
        db.execute("PRAGMA writable_schema = ON")
        db.execute("UPDATE sqlite_master SET sql = ? WHERE name = ?", (LOOSE[table], table))
    db.close()
    with raw(path) as db:
        for (trigger,) in db.execute(
            "SELECT name FROM sqlite_master WHERE type = 'trigger'"
        ).fetchall():
            db.execute(f"DROP TRIGGER {trigger}")
        db.execute(statement, (value,))
        db.execute("PRAGMA writable_schema = ON")
        db.execute("UPDATE sqlite_master SET sql = ? WHERE name = ?", (original, table))
    db.close()
    with raw(path) as db:
        db.executescript(SCHEMA)
    db.close()


def plant_leaf(path: Path, value: object) -> None:
    plant(path, "leaves", "UPDATE leaves SET leaf_hash = ? WHERE leaf_index = 1", value)


@pytest.mark.parametrize(
    ("column", "value"),
    [
        ("root_hash", "x" * 32),
        ("root_hash", 7),
        ("timestamp", 7),
        ("timestamp", b"2026-12-16T09:30:00Z"),
        ("root_hash", b"\x00" * 33),
        ("timestamp", "2026-12-16T09:30:00Z" * 2),
        ("signature", b"\x00" * 63),
        ("signature", b"\x00" * 65),
        ("signature", "x" * 64),
        ("signature", 7),
    ],
)
def test_a_planted_head_value_is_tampering(path: Path, column: str, value: object) -> None:
    filled(path, 2).close()
    plant(path, "tree_heads", f"UPDATE tree_heads SET {column} = ? WHERE rowid = 1", value)  # noqa: S608

    with Log.open(path, create=False, keys=KEYS) as log, pytest.raises(InconsistentLogError):
        log.trusted_head(2)


@pytest.mark.parametrize(
    "value",
    ["text", "x" * 32, 3_000_000_000, 32, b"\x00" * 33],
    ids=["text", "32 characters", "huge int", "int", "33 bytes"],
)
def test_a_leaf_seal_never_writes_is_tampering(path: Path, value: object) -> None:
    filled(path, 3).close()
    plant_leaf(path, value)

    with Log.open(path, create=False, keys=KEYS) as log:
        with pytest.raises(InconsistentLogError, match="leaf"):
            log.trusted_head(2)
        with pytest.raises(InconsistentLogError, match="leaf"):
            log.check(0, merkle_root([]))
    with Log.open(path, create=True, keys=KEYS) as log, pytest.raises(InconsistentLogError):
        log.append(leaves(1, start=9)[0], NOW)


def test_an_append_refuses_a_log_with_a_gap(path: Path, tamper: Callable[..., None]) -> None:
    filled(path, 2).close()
    tamper(path, ("INSERT INTO leaves VALUES (?, zeroblob(32))", (2**63 - 1,)))

    with (
        Log.open(path, create=True, keys=KEYS) as log,
        pytest.raises(InconsistentLogError, match="removed"),
    ):
        log.append(leaves(1, start=9)[0], NOW)


def test_the_audited_head_refuses_a_log_that_contradicts_itself(
    path: Path, tamper: Callable[..., None]
) -> None:
    filled(path, 4).close()
    tamper(path, ("UPDATE leaves SET leaf_hash = zeroblob(32) WHERE leaf_index = 3", ()))

    with Log.open(path, create=False, keys=KEYS) as log, pytest.raises(InconsistentLogError):
        log.audited_head()


@pytest.mark.skipif(
    sys.platform == "win32" or os.geteuid() == 0, reason="POSIX permissions, not as root"
)
def test_a_write_protected_log_can_still_be_read(path: Path) -> None:
    filled(path, 2).close()
    path.chmod(0o444)
    try:
        with Log.open(path, create=False, keys=KEYS) as log:
            assert log.trusted_head(2) is not None
    finally:
        path.chmod(0o644)


@pytest.mark.parametrize(
    "statement",
    [
        "UPDATE leaves SET leaf_hash = zeroblob(32) WHERE leaf_index = 0",
        "INSERT INTO tree_heads VALUES (4, zeroblob(32), '2026-12-17T00:00:00Z', zeroblob(64))",
    ],
    ids=["rewritten leaf", "head ahead of the leaves"],
)
def test_an_append_never_extends_a_log_that_contradicts_itself(
    path: Path, tamper: Callable[..., None], statement: str
) -> None:
    filled(path, 3).close()
    tamper(path, (statement, ()))

    with Log.open(path, create=True, keys=KEYS) as log, pytest.raises(InconsistentLogError):
        log.append(leaves(1, start=9)[0], NOW + timedelta(days=2))
    with raw(path) as db:
        assert db.execute("SELECT count(*) FROM leaves").fetchone() == (3,)
    db.close()


def test_an_append_refuses_leaves_without_a_head(path: Path, tamper: Callable[..., None]) -> None:
    filled(path, 1).close()
    tamper(path, ("DELETE FROM tree_heads", ()))

    with (
        Log.open(path, create=True, keys=KEYS) as log,
        pytest.raises(InconsistentLogError, match="no tree"),
    ):
        log.append(leaves(1, start=9)[0], NOW)


def test_the_audited_head_refuses_leaves_without_a_head(
    path: Path, tamper: Callable[..., None]
) -> None:
    filled(path, 1).close()
    tamper(path, ("DELETE FROM tree_heads", ()))

    with (
        Log.open(path, create=False, keys=KEYS) as log,
        pytest.raises(InconsistentLogError, match="no tree"),
    ):
        log.audited_head()


def test_a_head_dated_in_the_future_blocks_appends_with_a_clear_message(path: Path) -> None:
    filled(path, 1).close()

    with (
        Log.open(path, create=True, keys=KEYS) as log,
        pytest.raises(LogError, match="clock is wrong"),
    ):
        log.append(leaves(1, start=9)[0], NOW - timedelta(days=400))


def test_a_corrupted_schema_is_not_a_seal_log(path: Path) -> None:
    """A flipped byte can make SQLite's own error message invalid UTF-8."""
    filled(path, 1).close()
    data = bytearray(path.read_bytes())
    at = data.index(b"leaf_index >= 0")
    data[at + 3] = 0xE1
    path.write_bytes(bytes(data))

    with pytest.raises(LogError, match="not a seal log"):
        Log.open(path, create=False, keys=KEYS)


def test_a_head_read_back_must_match_the_one_written() -> None:
    written = sign_head(Ed25519Signer(bytes(32)), TreeHead(1, bytes(32), NOW))
    other_signature = Signature(alg="ed25519", value=bytes(64))

    assert _same_head(written, written)
    assert not _same_head(None, written)
    assert not _same_head(replace(written, signature=None), written)
    assert not _same_head(replace(written, signature=other_signature), written)
    assert not _same_head(replace(written, root_hash=b"\x01" * 32), written)
    assert not _same_head(replace(written, timestamp=NOW + timedelta(seconds=1)), written)
    assert not _same_head(replace(written, tree_size=2), written)


@pytest.mark.parametrize("size", [0, -1])
def test_an_append_refuses_a_planted_head_of_impossible_size(path: Path, size: int) -> None:
    filled(path, 3).close()
    plant(
        path,
        "tree_heads",
        "INSERT INTO tree_heads VALUES (?, zeroblob(32), '2026-01-01T00:00:00Z', zeroblob(64))",
        size,
    )

    with Log.open(path, create=True, keys=KEYS) as log, pytest.raises(InconsistentLogError):
        log.append(leaves(1, start=9)[0], NOW + timedelta(days=2))


def test_a_refused_head_does_not_keep_the_log_locked(path: Path) -> None:
    filled(path, 2).close()
    # Well formed for SQL, refused only once read: the cursor is open when the error comes.
    plant(
        path,
        "tree_heads",
        "UPDATE tree_heads SET timestamp = ? WHERE rowid = 1",
        "2026-02-30T00:00:00Z",
    )

    log = Log.open(path, create=False, keys=KEYS)
    with pytest.raises(InconsistentLogError) as refused:
        log.trusted_head(2)
    log.close()

    # The exception, and its traceback, are still referenced here.
    assert refused.value is not None
    with sqlite3.connect(path, timeout=0.1, isolation_level=None) as db:
        db.execute("BEGIN EXCLUSIVE")
        db.execute("ROLLBACK")
    db.close()


def test_a_planted_head_is_refused_before_its_values_are_loaded(
    path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    filled(path, 2).close()
    plant(path, "tree_heads", "UPDATE tree_heads SET root_hash = ? WHERE rowid = 1", b"\x00" * 33)

    def loaded(*_: object) -> None:
        raise AssertionError("a planted head was loaded")

    monkeypatch.setattr(rows_module, "head_from_row", loaded)
    with Log.open(path, create=False, keys=KEYS) as log, pytest.raises(InconsistentLogError):
        log.trusted_head(2)


def trusted(keys: MemoryKeys = KEYS) -> TrustedKey:
    return TrustedKey(key=keys.load_signer().public_key, verify=keys.verify)


def test_every_head_is_signed_by_the_key_of_the_log(path: Path) -> None:
    with Log.open(path, create=True, keys=KEYS) as log:
        assert log.public_key() == KEYS.load_signer().public_key
        entry = log.append(leaves(1)[0], NOW)
        stored = log.head(1)

    assert entry.log_id == KEYS.load_signer().public_key.log_id
    assert stored == entry.tree_head
    check_head_signature(entry.tree_head, entry.log_id, trusted())


def test_a_new_log_records_its_key_before_any_entry(path: Path) -> None:
    Log.open(path, create=True, keys=KEYS).close()

    with Log.open(path, create=False, keys=KEYS) as log:
        assert log.public_key() == KEYS.load_signer().public_key
        assert log.head() is None


def test_a_log_is_never_written_with_another_key(path: Path) -> None:
    """One key, one log: changing keys means starting a new log."""
    filled(path, 2).close()

    with pytest.raises(LogError, match="not the key of this log"):
        Log.open(path, create=True, keys=OTHER_KEYS)
    with Log.open(path, create=False, keys=KEYS) as log:
        assert log.public_key() == KEYS.load_signer().public_key


def test_a_key_left_without_its_log_is_not_reused(path: Path) -> None:
    @dataclass(frozen=True)
    class KeptKeys(MemoryKeys):
        def create_signer(self) -> Ed25519Signer:
            raise FileExistsError

    with pytest.raises(LogError, match="already there"):
        Log.open(path, create=True, keys=KeptKeys())


def test_the_key_of_a_log_cannot_be_changed(path: Path) -> None:
    filled(path, 1).close()

    with raw(path) as db:
        for statement in (
            "UPDATE meta SET value = 'x' WHERE key = 'public_key'",
            "DELETE FROM meta WHERE key = 'alg'",
        ):
            with pytest.raises(sqlite3.DatabaseError, match="never changes"):
                db.execute(statement)
    db.close()


def test_a_log_rewritten_coherently_is_caught_by_its_signatures(
    path: Path, tamper: Callable[..., None]
) -> None:
    """Milestone 3: no kept head needed. Leaves and heads agree, but the forger, who
    lacks the private key, could not sign the heads again."""
    filled(path, 4).close()
    forged = [*leaves(1), bytes(32), *leaves(2, start=2)]
    tamper(
        path,
        ("UPDATE leaves SET leaf_hash = ? WHERE leaf_index = 1", (bytes(32),)),
        *(
            (
                "UPDATE tree_heads SET root_hash = ? WHERE tree_size = ?",
                (merkle_root(forged[:n]), n),
            )
            for n in range(2, 5)
        ),
    )

    with Log.open(path, create=False, keys=KEYS) as log:
        for audit in (log.audited_head, lambda: log.trusted_head(1)):
            with pytest.raises(InconsistentLogError, match="size 4 is not signed"):
                audit()
        with pytest.raises(InconsistentLogError, match="size 4 is not signed"):
            log.check(1, merkle_root(leaves(1)))
    with Log.open(path, create=True, keys=KEYS) as log, pytest.raises(InconsistentLogError):
        log.append(leaves(1, start=9)[0], NOW)


def test_a_head_signed_by_another_key_is_caught(path: Path, tamper: Callable[..., None]) -> None:
    filled(path, 3).close()
    with Log.open(path, create=False, keys=KEYS) as log:
        head = log.head(2)
    assert head is not None
    resigned = sign_head(OTHER_KEYS.load_signer(), head)
    assert resigned.signature is not None
    tamper(
        path,
        ("UPDATE tree_heads SET signature = ? WHERE tree_size = 2", (resigned.signature.value,)),
    )

    with Log.open(path, create=False, keys=KEYS) as log:
        with pytest.raises(InconsistentLogError, match="size 2 is not signed"):
            log.trusted_head(2)
        with pytest.raises(InconsistentLogError, match="size 2 is not signed"):
            log.check(3, merkle_root(leaves(3)))
        assert log.trusted_head(3) is not None  # the other heads are still genuine


def test_a_replaced_key_is_caught(path: Path, tamper: Callable[..., None]) -> None:
    filled(path, 2).close()
    other = OTHER_KEYS.load_signer().public_key.key.hex()
    tamper(path, ("UPDATE meta SET value = ? WHERE key = 'public_key'", (other,)))

    with (
        Log.open(path, create=False, keys=KEYS) as log,
        pytest.raises(InconsistentLogError, match="not signed"),
    ):
        log.audited_head()
    with pytest.raises(LogError, match="not the key of this log"):
        Log.open(path, create=True, keys=KEYS)


@pytest.mark.parametrize(
    ("statement", "value"),
    [
        ("DELETE FROM meta WHERE key IN ('alg', 'public_key')", None),
        ("DELETE FROM meta WHERE key = 'alg'", None),
        ("UPDATE meta SET value = ? WHERE key = 'alg'", "ed448"),
        ("UPDATE meta SET value = ? WHERE key = 'public_key'", "AB" * 32),
        ("UPDATE meta SET value = ? WHERE key = 'public_key'", "ab" * 31),
    ],
    ids=["no key", "no alg", "unknown alg", "uppercase", "short"],
)
def test_a_missing_or_planted_key_is_tampering(
    path: Path, tamper: Callable[..., None], statement: str, value: str | None
) -> None:
    filled(path, 2).close()
    tamper(path, (statement, () if value is None else (value,)))

    with Log.open(path, create=False, keys=KEYS) as log, pytest.raises(InconsistentLogError):
        log.trusted_head(1)


def test_an_audit_of_the_structure_leaves_the_signatures_unread(path: Path) -> None:
    """Nearly 8 KB each with SLH-DSA: every command would read them all, for nothing."""
    filled(path, 3).close()

    with LogStore(path, create=False) as store:
        assert [head.signature for head in store.heads()] == [None] * 3
        signed = list(store.heads(signed=True))
    assert all(head.signature is not None for head in signed)
    for head in signed:
        check_head_signature(head, KEYS.load_signer().public_key.log_id, trusted())


def test_an_entry_can_be_read_back_as_it_was_appended(tmp_path: Path) -> None:
    with Log.open(tmp_path / "log.db", create=True, keys=KEYS) as log:
        appended = [log.append(bytes([number]) * 32) for number in range(6)]

        assert [log.entry(index) for index in range(6)] == appended
        assert log.entry(6) is None
        assert log.entry(-1) is None


def test_an_empty_log_has_no_entry(tmp_path: Path) -> None:
    with Log.open(tmp_path / "log.db", create=True, keys=KEYS) as log:
        assert log.entry(0) is None


def test_an_entry_whose_own_head_was_signed_by_another_is_refused(
    path: Path, tamper: Callable[..., None]
) -> None:
    """The audit checks the signature of the latest head only: entry checks its own."""
    with filled(path, 2) as log:
        head = log.head(1)
    assert head is not None
    assert head.signature is not None
    flipped = bytes([head.signature.value[0] ^ 1]) + head.signature.value[1:]
    tamper(path, ("UPDATE tree_heads SET signature = ? WHERE tree_size = 1", (flipped,)))

    with Log.open(path, create=False, keys=KEYS) as log:
        assert log.entry(1) is not None
        with pytest.raises(InconsistentLogError, match="size 1 is not signed"):
            log.entry(0)


def test_writing_to_a_log_that_does_not_exist_creates_nothing(path: Path) -> None:
    with pytest.raises(LogError):
        Log.open(path, create=False, write=True, keys=KEYS)

    assert not path.exists()


def test_a_log_opened_to_write_can_be_appended_to(path: Path) -> None:
    filled(path, 2).close()

    with Log.open(path, create=False, write=True, keys=KEYS) as log:
        assert log.append(bytes(32)).leaf_index == 2
