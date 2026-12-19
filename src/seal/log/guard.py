# SPDX-License-Identifier: AGPL-3.0-or-later
"""Protections around SQLite, for a log file that may come from an attacker.

SQLite trusts the files it opens. Before the first query it replays a journal found next
to the database, which may resize the log or name another file to delete; in WAL mode it
writes to -wal and -shm wherever a link leads; it walks pages wherever they point, even
in circles; and it keeps in memory the parsed text of every view and trigger. These checks
refuse anything that seal never creates, before or while SQLite opens the log.

The log itself is never opened here, only examined with stat. On POSIX, closing any file
descriptor of a file drops every lock the process holds on it, including those that
another connection of SQLite holds in the same process.
"""

import os
import sqlite3
import stat
import struct
import time
from pathlib import Path

from seal.log.errors import LogError

JOURNAL_SUFFIX = "-journal"
WAL_SUFFIXES = ("-wal", "-shm")
# Every file that SQLite may create, replay or delete next to a database.
SIDE_FILE_SUFFIXES = (JOURNAL_SUFFIX, *WAL_SUFFIXES)

# Bytes. Far above any value or statement seal writes; far below the memory.
MAX_VALUE_SIZE = 64 * 1024
MAX_SQL_SIZE = 8 * 1024

# Journal header: magic, record count, checksum nonce, original size of the database in
# pages, sector size, page size. The magic is followed at the very end of the file by a
# "super-journal" record naming a file to delete: only transactions over several
# databases write one, and seal never makes such a transaction.
_JOURNAL_MAGIC = bytes.fromhex("d9d505f920a163d7")
_JOURNAL_HEADER = struct.Struct(">8sIIIII")
_MIN_PAGE_SIZE, _MAX_PAGE_SIZE = 512, 65536
_OPEN_FLAGS = (
    os.O_RDONLY
    | getattr(os, "O_NOFOLLOW", 0)  # a link swapped in after lstat is refused, not followed
    | getattr(os, "O_NONBLOCK", 0)  # a named pipe swapped in does not block the open
    | getattr(os, "O_BINARY", 0)  # Windows would translate line endings otherwise
)

# SQLite calls a progress handler every so many virtual machine instructions.
_STEPS_PER_CALL = 1000
_BASE_STEPS = 1_000_000
_STEPS_PER_BYTE = 10  # reading a row takes a few instructions, for a row of 40 bytes or more
_BASE_SECONDS = 10.0  # a backstop: one instruction can do much work on a crafted file
_SECONDS_PER_BYTE = 1e-6
# Loading the schema of a seal log takes under 200 instructions (measured, statistics
# tables included); this budget stops a schema at about 90 objects.
_SCHEMA_STEPS_PER_CALL = 100
_SCHEMA_CALLS = 10


def check_files(path: Path) -> None:
    """Refuse a log that SQLite could not even open safely. `path` must be the real path.

    A file swapped between this check and the opening is not caught: that takes an
    attacker already able to write next to the log while seal runs.
    """
    try:
        if os.path.lexists(path) and not path.is_file():
            raise LogError("the log is not a regular file")  # a named pipe would block
        if any(os.path.lexists(f"{path}{suffix}") for suffix in WAL_SUFFIXES):
            raise LogError("the log comes with a WAL file, which seal never creates")
        _check_journal(Path(f"{path}{JOURNAL_SUFFIX}"), path)
    except OSError as error:
        raise LogError(f"the log cannot be examined ({error.strerror})") from None


def _check_journal(journal: Path, log: Path) -> None:
    """Accept only the journal of an interrupted append, which SQLite needs to undo it."""
    try:
        if not stat.S_ISREG(journal.lstat().st_mode):  # SQLite would follow a link
            raise LogError("the journal of the log is not a regular file")
        descriptor = os.open(journal, _OPEN_FLAGS)
    except FileNotFoundError:  # the usual case, or another writer has just committed
        return
    try:
        status = os.fstat(descriptor)
        if not stat.S_ISREG(status.st_mode):  # swapped in since lstat
            raise LogError("the journal of the log is not a regular file")
        size = status.st_size
        header = os.read(descriptor, _JOURNAL_HEADER.size)
        os.lseek(descriptor, max(0, size - len(_JOURNAL_MAGIC)), os.SEEK_SET)
        end = os.read(descriptor, len(_JOURNAL_MAGIC))
    finally:
        os.close(descriptor)
    # Measured after reading the journal: the log only grows, so a journal written since
    # by an honest writer never records a size larger than this one.
    log_size = log.stat().st_size if log.is_file() else 0
    if header.strip(b"\0"):
        _check_journal_header(header, log_size)
    if size > len(_JOURNAL_MAGIC) and end == _JOURNAL_MAGIC:
        raise LogError("the journal of the log targets another file")


def _check_journal_header(header: bytes, log_size: int) -> None:
    """Accept the header SQLite writes, its magic still zeros if it never reached the disk.

    Anything else is a file that happens to bear this name: SQLite would delete it.
    """
    if len(header) < _JOURNAL_HEADER.size:
        raise LogError("the file named like the journal of the log is not one")
    magic, _, _, pages, sector_size, page_size = _JOURNAL_HEADER.unpack(header)
    if magic not in {_JOURNAL_MAGIC, bytes(8)} or not (
        _power_of_two(sector_size) and _power_of_two(page_size)
    ):
        raise LogError("the file named like the journal of the log is not one")
    # Replaying resizes the log to the size it had before the append. Seal only appends,
    # so that size is never larger than the log is now.
    if magic == _JOURNAL_MAGIC and pages * page_size > log_size:
        raise LogError("the journal of the log would resize it")


def _power_of_two(size: int) -> bool:
    """Sector and page sizes that SQLite accepts: a power of two from 512 to 65536."""
    return _MIN_PAGE_SIZE <= size <= _MAX_PAGE_SIZE and size & (size - 1) == 0


def harden(connection: sqlite3.Connection) -> None:
    """Apply the settings SQLite recommends for files that may come from an attacker."""
    connection.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, MAX_VALUE_SIZE)
    connection.setlimit(sqlite3.SQLITE_LIMIT_SQL_LENGTH, MAX_SQL_SIZE)
    connection.setconfig(sqlite3.SQLITE_DBCONFIG_DEFENSIVE, True)
    connection.setconfig(sqlite3.SQLITE_DBCONFIG_TRUSTED_SCHEMA, False)
    connection.execute("PRAGMA cell_size_check = ON")  # reads nothing from the file


def limit_schema(connection: sqlite3.Connection) -> None:
    """Give the first statement, which loads the schema, a budget for a seal schema only.

    SQLite keeps every view and trigger in memory once parsed: thousands of them would
    exhaust the memory long before the budget of limit_work.
    """
    calls = iter(range(_SCHEMA_CALLS))
    connection.set_progress_handler(lambda: next(calls, None) is None, _SCHEMA_STEPS_PER_CALL)


def limit_work(connection: sqlite3.Connection, path: Path) -> None:
    """Interrupt SQLite if it works far more than the size of the log justifies.

    Pages that point to each other make a few kilobytes take centuries to walk. Call this
    before each transaction: the budget is spent across statements.
    """
    size = path.stat().st_size if path.is_file() else 0
    calls = iter(range((_BASE_STEPS + _STEPS_PER_BYTE * size) // _STEPS_PER_CALL))
    seconds = _BASE_SECONDS + _SECONDS_PER_BYTE * size
    # Started at the first call, once the lock is held: waiting for another writer, up to
    # the busy timeout, is not work.
    deadline: list[float] = []

    def exhausted() -> bool:  # true makes SQLite stop the statement with SQLITE_INTERRUPT
        if not deadline:
            deadline.append(time.monotonic() + seconds)
        return next(calls, None) is None or time.monotonic() > deadline[0]

    connection.set_progress_handler(exhausted, _STEPS_PER_CALL)


def check_opened(connection: sqlite3.Connection, path: Path) -> None:
    """Check, inside a read transaction, that the log is exactly as long as its pages."""
    (pages,) = connection.execute("PRAGMA page_count").fetchone()
    (page_size,) = connection.execute("PRAGMA page_size").fetchone()
    if path.stat().st_size != pages * page_size:
        raise LogError("the log is damaged: unexpected file size")
