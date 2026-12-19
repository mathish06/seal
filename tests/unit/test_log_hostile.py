# SPDX-License-Identifier: AGPL-3.0-or-later
"""A log file handed to seal is untrusted input, like a proof.

SQLite trusts the files it opens: before the first query it replays a journal found next
to the database, follows links, and walks pages wherever they point. Opening a crafted log
must never delete or change another file, hang, or load a huge value into memory.
"""

import os
import sqlite3
import struct
import subprocess
import sys
import tracemalloc
from collections.abc import Callable
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path

import pytest
from fake_keys import KEYS, SUBPROCESS_PRELUDE
from typer.testing import CliRunner

from seal.cli import app
from seal.core.merkle import leaf_hash, prefix_roots
from seal.core.proof import TreeHead
from seal.core.signature import sign_head
from seal.log import guard
from seal.log.errors import LogError
from seal.log.log import Log
from seal.log.store import LogStore

# Logs built here are signed with Ed25519 (fake_keys.KEYS); the CLI uses SLH-DSA.
pytestmark = pytest.mark.usefixtures("ed25519")

NOW = datetime(2026, 12, 19, 9, 30, tzinfo=UTC)
LEAVES = [leaf_hash(bytes([index])) for index in range(4)]
PAGE_SIZE = 4096
HOT_JOURNAL_MAGIC = bytes.fromhex("d9d505f920a163d7")
POSIX_ONLY = pytest.mark.skipif(os.name == "nt", reason="POSIX file types and locks")


def append(path: Path, leaf: bytes) -> None:
    with Log.open(path, create=True, keys=KEYS) as log:
        log.append(leaf, NOW)


def head_of(path: Path) -> TreeHead | None:
    with Log.open(path, create=False, keys=KEYS) as log:
        return log.audited_head()


ACTIONS: dict[str, Callable[[Path], object]] = {
    "read": head_of,
    "append": lambda path: append(path, LEAVES[3]),
}


@pytest.fixture
def log(tmp_path: Path) -> Path:
    path = tmp_path / "log.db"
    for leaf in LEAVES[:3]:
        append(path, leaf)
    return path


def run_cli(*args: object, timeout: float = 10) -> subprocess.CompletedProcess[bytes]:
    """Run seal in its own process: a hang becomes a TimeoutExpired, not a stuck suite."""
    command = [sys.executable, "-m", "seal.cli", *map(str, args)]
    return subprocess.run(command, check=False, timeout=timeout, capture_output=True)  # noqa: S603


def journal(pages: int, *records: tuple[int, bytes]) -> bytes:
    """A rollback journal that SQLite replays: old pages, and the size to go back to."""
    nonce = 1
    raw = HOT_JOURNAL_MAGIC + struct.pack(">IIIII", len(records), nonce, pages, 512, PAGE_SIZE)
    raw = raw.ljust(512, b"\0")
    for number, page in records:
        checksum = nonce + sum(page[PAGE_SIZE - 200 : 0 : -200])  # SQLite's pager checksum
        raw += struct.pack(">I", number) + page + struct.pack(">I", checksum)
    return raw


def journal_deleting(log: Path, victim: Path) -> bytes:
    """A journal that names a "super-journal": SQLite deletes that file once replayed."""
    name = os.fsencode(victim)
    checksum = sum(byte if byte < 128 else byte - 256 for byte in name) & 0xFFFFFFFF
    locking_page = 0x40000000 // PAGE_SIZE + 1
    trailer = struct.pack(">I", locking_page) + name + struct.pack(">II", len(name), checksum)
    return journal(log.stat().st_size // PAGE_SIZE) + trailer + HOT_JOURNAL_MAGIC


@POSIX_ONLY
@pytest.mark.parametrize("action", ACTIONS)
@pytest.mark.parametrize("through_a_link", [False, True])
def test_a_planted_journal_never_deletes_another_file(
    log: Path, tmp_path: Path, action: str, through_a_link: bool
) -> None:
    victim, link = tmp_path / "thesis.pdf", tmp_path / "link.db"
    victim.write_bytes(b"precious")
    Path(f"{log}-journal").write_bytes(journal_deleting(log, victim))
    link.symlink_to(log)

    with pytest.raises(LogError, match="targets another file"):
        ACTIONS[action](link if through_a_link else log)

    assert victim.read_bytes() == b"precious"


@pytest.mark.parametrize("action", ACTIONS)
def test_a_file_named_like_the_journal_is_not_deleted(log: Path, action: str) -> None:
    """SQLite would take it for the journal of a crash, find it invalid, and delete it."""
    notes = Path(f"{log}-journal")
    notes.write_bytes(b"my notes about the case")

    with pytest.raises(LogError, match="is not one"):
        ACTIONS[action](log)

    assert notes.read_bytes() == b"my notes about the case"


@pytest.mark.parametrize("action", ACTIONS)
@pytest.mark.parametrize(
    "content",
    [
        b"",
        bytes(512),
        # SQLite writes zeros in place of the magic until the journal reaches the disk.
        bytes(8) + struct.pack(">IIIII", 0, 1, 2, 512, PAGE_SIZE).ljust(504, b"\0"),
    ],
    ids=["empty", "zeros", "unsynced-header"],
)
def test_the_journal_left_by_a_crash_is_accepted(log: Path, action: str, content: bytes) -> None:
    Path(f"{log}-journal").write_bytes(content)

    ACTIONS[action](log)

    assert head_of(log) is not None


@pytest.mark.parametrize("action", ACTIONS)
@pytest.mark.parametrize(
    "content",
    [
        bytes(8) + b"user data that happens to start with zeros",
        b"\x01",
        b"NOTMAGIC" + struct.pack(">IIIII", 0, 1, 2, 512, PAGE_SIZE),
        HOT_JOURNAL_MAGIC + struct.pack(">IIIII", 0, 1, 2, 1000, PAGE_SIZE),  # sector size
        HOT_JOURNAL_MAGIC + struct.pack(">IIIII", 0, 1, 2, 512, 3000),  # page size
    ],
    ids=["zeros-then-data", "short", "other-magic", "sector-size", "page-size"],
)
def test_a_file_shaped_unlike_a_journal_is_not_deleted(
    log: Path, action: str, content: bytes
) -> None:
    notes = Path(f"{log}-journal")
    notes.write_bytes(content)

    with pytest.raises(LogError, match="is not one"):
        ACTIONS[action](log)

    assert notes.read_bytes() == content


def to_wal_mode(log: Path) -> None:
    with closing(sqlite3.connect(log)) as connection:
        connection.execute("PRAGMA journal_mode = WAL")


@POSIX_ONLY
@pytest.mark.parametrize("action", ACTIONS)
@pytest.mark.parametrize(
    "case",
    [
        ("-wal", "link", "WAL"),
        ("-shm", "link", "WAL"),
        ("-wal", "file", "WAL"),
        ("-shm", "file", "WAL"),
        ("-journal", "link", "not a regular file"),
        ("-journal", "pipe", "not a regular file"),
    ],
    ids="-".join,
)
def test_unexpected_files_next_to_the_log_are_refused(
    log: Path, tmp_path: Path, action: str, case: tuple[str, str, str]
) -> None:
    """In WAL mode SQLite writes to -shm and -wal, wherever a link leads."""
    suffix, kind, reason = case
    to_wal_mode(log)
    side_file, target = Path(f"{log}{suffix}"), tmp_path / "target"
    target.write_bytes(b"precious")
    if kind == "link":
        side_file.symlink_to(target)
    elif kind == "pipe":
        os.mkfifo(side_file)
    else:
        side_file.write_bytes(b"precious")

    with pytest.raises(LogError, match=reason):
        ACTIONS[action](log)

    assert os.path.lexists(side_file)
    assert target.read_bytes() == b"precious"


@pytest.mark.parametrize("action", ACTIONS)
def test_a_journal_cannot_bring_back_the_wal_mode(log: Path, action: str) -> None:
    raw = log.read_bytes()
    page = raw[:18] + b"\x02\x02" + raw[20:PAGE_SIZE]  # bytes 18 and 19: WAL mode
    Path(f"{log}-journal").write_bytes(journal(len(raw) // PAGE_SIZE, (1, page)))

    with pytest.raises(LogError, match="journal mode"):
        ACTIONS[action](log)


@pytest.mark.parametrize("action", ACTIONS)
@pytest.mark.parametrize("extra_pages", [1, 1 << 26])
def test_a_journal_cannot_inflate_the_log(log: Path, action: str, extra_pages: int) -> None:
    """Replaying sets the size of the log: 2**26 more pages would be 256 GiB."""
    size = log.stat().st_size
    Path(f"{log}-journal").write_bytes(journal(size // PAGE_SIZE + extra_pages))

    with pytest.raises(LogError, match="would resize it"):
        ACTIONS[action](log)

    assert log.stat().st_size == size


def test_a_log_longer_than_its_pages_is_refused(log: Path) -> None:
    """Whatever made it so: the journal check above, or something not foreseen."""
    with log.open("ab") as stream:
        stream.write(bytes(PAGE_SIZE))

    with pytest.raises(LogError, match="unexpected file size"):
        head_of(log)


def interior_page(child: int, offset: int, cells: int) -> bytes:
    """A b-tree page whose cells all lead to the same child."""
    cell = struct.pack(">I", child) + b"\x01"
    start = PAGE_SIZE - len(cell)
    header = struct.pack(">BHHHBI", 5, 0, cells, start, 0, child)
    pointers = struct.pack(">H", start) * cells
    return (bytes(offset) + header + pointers).ljust(start, b"\0") + cell


def schema_leaf() -> bytes:
    """A page with one schema row, that SQLite accepts any number of times."""
    values = [b"table", b"x", b"x", b"\x02", b"CREATE TABLE IF NOT EXISTS x(a)"]
    types = bytes([23, 15, 15, 1, 13 + 2 * len(values[4])])
    body = bytes([len(types) + 1]) + types + b"".join(values)
    cell = bytes([len(body), 1]) + body
    start = PAGE_SIZE - len(cell)
    header = struct.pack(">BHHHBH", 13, 0, 1, start, 0, start)
    return header.ljust(start, b"\0") + cell


@POSIX_ONLY
@pytest.mark.parametrize("command", ["log head", "file", "verify"])
def test_pages_that_repeat_endlessly_do_not_hang(log: Path, tmp_path: Path, command: str) -> None:
    """300 pointers to the same page, on 17 levels: SQLite alone would never finish."""
    document = tmp_path / "a.txt"
    document.write_bytes(b"x")
    assert run_cli("file", document, "--log", tmp_path / "other.db").returncode == 0
    depth, raw = 18, log.read_bytes()
    header = raw[:28] + struct.pack(">I", depth + 1) + bytes(8) + raw[40:100]
    first = header + interior_page(2, 100, 100)[100:]
    others = [interior_page(number + 1, 0, 300) for number in range(2, depth + 1)]
    log.write_bytes(b"".join([first, *others, schema_leaf()]))
    if command == "file":  # seal file refuses to replace a proof, before opening the log
        document.with_name("a.txt.seal.json").unlink()

    arguments = [] if command == "log head" else [document]
    result = run_cli(*command.split(), *arguments, "--log", log)

    assert result.returncode == 2
    assert b"far too much work" in result.stderr


def build_log(path: Path, count: int) -> None:
    """A genuine log of `count` entries, written in one transaction."""
    leaves = [leaf_hash(index.to_bytes(4, "big")) for index in range(count)]
    signer = KEYS.load_signer()
    with LogStore(path, create=True) as store, store.transaction():
        store._db.set_progress_handler(None, 0)  # building the log is not under test
        store.set_public_key(signer.public_key)
        for index, (leaf, root) in enumerate(zip(leaves, prefix_roots(leaves), strict=True)):
            store.add_leaf(index, leaf)
            head = TreeHead(tree_size=index + 1, root_hash=root, timestamp=NOW)
            store.add_head(sign_head(signer, head))


def test_the_work_limit_leaves_room_for_a_large_log(tmp_path: Path) -> None:
    path, count = tmp_path / "large.db", 20_000
    build_log(path, count)

    append(path, LEAVES[0])

    head = head_of(path)
    assert head is not None
    assert head.tree_size == count + 1


def test_the_work_limit_is_renewed_for_each_operation(tmp_path: Path) -> None:
    """One connection kept open for many appends must not run out of budget."""
    with Log.open(tmp_path / "log.db", create=True, keys=KEYS) as log:
        for index in range(400):  # about 4 times the budget of one operation, in total
            log.append(leaf_hash(index.to_bytes(4, "big")), NOW)
        assert log.audited_head() is not None


@pytest.mark.parametrize(
    "exhausted",
    [
        {"_BASE_STEPS": 0, "_STEPS_PER_BYTE": 0},
        # One instruction can do much work on a crafted file: time is the backstop.
        {"_BASE_SECONDS": -1.0},
    ],
    ids=["steps", "deadline"],
)
def test_every_operation_on_the_log_is_bounded(
    log: Path, monkeypatch: pytest.MonkeyPatch, exhausted: dict[str, float]
) -> None:
    """Pages that loop can hide in any table, not only in the schema."""
    path = log.with_name("large.db")
    build_log(path, 2000)
    for name, value in exhausted.items():
        monkeypatch.setattr(guard, name, value)

    with pytest.raises(sqlite3.OperationalError, match="interrupted"):
        head_of(path)


HOLD_THE_LOCK = """
import sqlite3, sys, time
db = sqlite3.connect(sys.argv[1], isolation_level=None)
db.execute("BEGIN IMMEDIATE")
print("locked", flush=True)
time.sleep(float(sys.argv[2]))
db.execute("COMMIT")
"""


def test_waiting_for_another_writer_is_not_work(log: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """An honest append may wait up to the busy timeout, longer than the deadline."""
    path = log.with_name("large.db")
    build_log(path, 2000)  # large enough for the audit to call the progress handler
    monkeypatch.setattr(guard, "_BASE_SECONDS", 1.0)
    monkeypatch.setattr(guard, "_SECONDS_PER_BYTE", 0.0)
    command = [sys.executable, "-c", HOLD_THE_LOCK, str(path), "2"]
    with subprocess.Popen(command, stdout=subprocess.PIPE, text=True) as holder:  # noqa: S603
        assert holder.stdout is not None
        assert holder.stdout.readline() == "locked\n"

        append(path, LEAVES[0])

    head = head_of(path)
    assert head is not None
    assert head.tree_size == 2001


def test_sqlite_is_hardened_for_untrusted_files(log: Path) -> None:
    with Log.open(log, create=False, keys=KEYS) as opened:
        db = opened._store._db
        assert db.execute("PRAGMA trusted_schema").fetchone() == (0,)
        assert db.execute("PRAGMA cell_size_check").fetchone() == (1,)
        assert db.getconfig(sqlite3.SQLITE_DBCONFIG_DEFENSIVE)
        assert db.getlimit(sqlite3.SQLITE_LIMIT_SQL_LENGTH) == guard.MAX_SQL_SIZE


# Run in their own processes: parsing the views takes as much memory to build them as to
# read them, and the peak of the test process would hide the one under test.
ADD_VIEWS = """
import sqlite3, sys
from contextlib import closing
views, terms = int(sys.argv[2]), int(sys.argv[3])
columns = ", ".join(f"{'+'.join(['1'] * terms)} AS c{n}" for n in range(30))
with closing(sqlite3.connect(sys.argv[1])) as connection:
    for number in range(views):
        connection.execute(f"CREATE VIEW v{number} AS SELECT {columns}")
    connection.commit()
"""
OPEN_AND_MEASURE = (
    SUBPROCESS_PRELUDE
    + """
import re, sys
from pathlib import Path
from seal.log.errors import LogError
from seal.log.log import Log
try:
    Log.open(Path(sys.argv[1]), create=False, keys=KEYS)
    print("opened")
except LogError as error:
    print(error)
# VmHWM, unlike ru_maxrss, starts again from zero when a process executes a program.
status = Path("/proc/self/status").read_text()
print(re.search(r"VmHWM:\\s+(\\d+) kB", status).group(1))
"""
)


def python(script: str, *args: object) -> str:
    command = [sys.executable, "-c", script, *map(str, args)]
    done = subprocess.run(command, check=True, timeout=120, capture_output=True, text=True)  # noqa: S603
    return done.stdout


@pytest.mark.skipif(not Path("/proc/self/status").exists(), reason="Linux memory accounting")
@pytest.mark.parametrize(("views", "terms"), [(70, 1000), (1200, 100)], ids=["large", "many"])
def test_a_schema_full_of_views_does_not_exhaust_the_memory(
    log: Path, views: int, terms: int
) -> None:
    """SQLite keeps every view parsed in memory: each case takes over 100 MB unchecked.

    70 views of 60 KB fit in the budget of the schema, and are stopped by the length
    limit of a statement; 1200 views of 6 KB fit in that limit, and exceed the budget.
    """
    python(ADD_VIEWS, log, views, terms)

    message, peak_kib = python(OPEN_AND_MEASURE, log).splitlines()

    assert message != "opened"
    assert int(peak_kib) < 100_000


def make_directory(path: Path) -> None:
    path.mkdir()


def make_pipe(path: Path) -> None:
    os.mkfifo(path)


def make_loop(path: Path) -> None:
    path.symlink_to(path)


@POSIX_ONLY
@pytest.mark.parametrize("command", ["log head", "file"])
@pytest.mark.parametrize("make", [make_directory, make_pipe, make_loop])
def test_a_log_must_be_a_regular_file(
    tmp_path: Path, make: Callable[[Path], None], command: str
) -> None:
    path, document = tmp_path / "log.db", tmp_path / "a.txt"
    document.write_bytes(b"x")
    make(path)

    arguments = [] if command == "log head" else [document]
    result = run_cli(*command.split(), *arguments, "--log", path)

    assert result.returncode == 2
    assert b"not a regular file" in result.stderr


def test_a_huge_schema_is_not_loaded(log: Path) -> None:
    with closing(sqlite3.connect(log)) as connection:
        connection.execute(f"CREATE TABLE junk (a TEXT DEFAULT '{'x' * 20_000_000}')")

    tracemalloc.start()
    try:
        with pytest.raises(LogError, match="far larger"):
            head_of(log)
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()

    assert peak < 5_000_000


@pytest.mark.parametrize("suffix", ["-journal", "-wal", "-shm", "-JOURNAL", "-journal."])
def test_a_proof_is_never_written_next_to_the_log_as_its_side_file(
    tmp_path: Path, suffix: str
) -> None:
    """SQLite would replay or delete the proof, and its salt with it."""
    log, document = tmp_path / "log.db", tmp_path / "a.txt"
    document.write_bytes(b"x")
    target = Path(f"{log}{suffix}")

    result = CliRunner().invoke(app, ["file", str(document), "-o", str(target), "--log", str(log)])

    assert result.exit_code == 2
    assert "next to the log" in result.output
    assert not target.exists()
    assert not log.exists()
