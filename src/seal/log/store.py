# SPDX-License-Identifier: AGPL-3.0-or-later
"""SQLite storage of the log. It only ever appends, and each append is one transaction.

The triggers refuse updates, deletions and gaps. They stop mistakes, not the owner of the
file, who can drop them: rewrites are caught by consistency proofs, not by SQLite.
"""

import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from types import TracebackType
from typing import Self

from seal.core.proof import TreeHead
from seal.log.errors import InconsistentLogError, LogError

SCHEMA_VERSION = "1"
# Seconds a writer waits for another one to finish, before giving up.
BUSY_TIMEOUT = 30.0

_SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS leaves (
    leaf_index INTEGER PRIMARY KEY CHECK (leaf_index >= 0),
    leaf_hash BLOB NOT NULL CHECK (length(leaf_hash) = 32)
) STRICT;

CREATE TABLE IF NOT EXISTS tree_heads (
    tree_size INTEGER PRIMARY KEY CHECK (tree_size > 0),
    root_hash BLOB NOT NULL CHECK (length(root_hash) = 32),
    timestamp TEXT NOT NULL
) STRICT;

CREATE TRIGGER IF NOT EXISTS leaves_without_gaps BEFORE INSERT ON leaves
WHEN NEW.leaf_index != coalesce((SELECT max(leaf_index) + 1 FROM leaves), 0)
BEGIN SELECT RAISE(ABORT, 'leaves are appended in order'); END;

CREATE TRIGGER IF NOT EXISTS heads_follow_leaves BEFORE INSERT ON tree_heads
WHEN NEW.tree_size != coalesce((SELECT max(leaf_index) + 1 FROM leaves), 0)
BEGIN SELECT RAISE(ABORT, 'a tree head describes the current tree'); END;

CREATE TRIGGER IF NOT EXISTS heads_never_go_back_in_time BEFORE INSERT ON tree_heads
WHEN NEW.timestamp < (SELECT timestamp FROM tree_heads ORDER BY tree_size DESC LIMIT 1)
BEGIN SELECT RAISE(ABORT, 'a tree head cannot be older than the previous one'); END;

CREATE TRIGGER IF NOT EXISTS leaves_are_final_update BEFORE UPDATE ON leaves
BEGIN SELECT RAISE(ABORT, 'the log is append-only'); END;
CREATE TRIGGER IF NOT EXISTS leaves_are_final_delete BEFORE DELETE ON leaves
BEGIN SELECT RAISE(ABORT, 'the log is append-only'); END;
CREATE TRIGGER IF NOT EXISTS heads_are_final_update BEFORE UPDATE ON tree_heads
BEGIN SELECT RAISE(ABORT, 'the log is append-only'); END;
CREATE TRIGGER IF NOT EXISTS heads_are_final_delete BEFORE DELETE ON tree_heads
BEGIN SELECT RAISE(ABORT, 'the log is append-only'); END;
"""


class LogStore:
    """One open SQLite log file."""

    def __init__(self, path: Path, *, create: bool) -> None:
        """Open a log. Without `create`, the file is opened read-only and never changed."""
        if create:
            path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            self._db = sqlite3.connect(path, timeout=BUSY_TIMEOUT, isolation_level=None)
        else:
            # mode=ro: no file is created and nothing is written, not even a missing table.
            uri = f"{path.resolve().as_uri()}?mode=ro"
            try:
                self._db = sqlite3.connect(
                    uri, uri=True, timeout=BUSY_TIMEOUT, isolation_level=None
                )
            except sqlite3.OperationalError:
                raise LogError("there is no log at this path") from None
        try:
            self._prepare(create=create)
        except Exception:
            self._db.close()
            raise

    def _prepare(self, *, create: bool) -> None:
        try:
            if create and not self._objects():
                self._create_schema()
            self._check_schema()
        except sqlite3.DatabaseError:
            raise LogError("this file is not a seal log") from None
        if create:
            # FULL: a transaction reported as committed survives a power cut.
            self._db.execute("PRAGMA synchronous = FULL")

    def _create_schema(self) -> None:
        # executescript commits any open transaction first, so the script carries its own.
        # IF NOT EXISTS: another process may be creating the same log at the same moment.
        script = (
            f"BEGIN IMMEDIATE;\n{_SCHEMA}\n"
            "INSERT OR IGNORE INTO meta (key, value) VALUES ('schema', "
            f"'{SCHEMA_VERSION}');\nCOMMIT;"
        )
        try:
            self._db.executescript(script)
        except sqlite3.Error:
            if self._db.in_transaction:
                self._db.execute("ROLLBACK")
            raise

    def _check_schema(self) -> None:
        """Refuse any file whose tables and triggers are not exactly those of a v1 log.

        A same-named table without its CHECK constraints, or a trigger emptied of its
        body, would pass a check on names alone; the SQL itself is compared.
        """
        objects = self._objects()
        if ("table", "meta", _META_SQL) not in objects:
            raise LogError("this file is not a seal log")
        row = self._db.execute("SELECT value FROM meta WHERE key = 'schema'").fetchone()
        if row is None or row[0] != SCHEMA_VERSION:
            raise LogError("this log was written by an unknown version of seal")
        if objects != _expected_objects():
            # A seal log whose tables or triggers differ: someone changed its safeguards.
            raise InconsistentLogError("the safeguards of the log were removed or changed")

    def _objects(self) -> set[tuple[str, str, str | None]]:
        rows = self._db.execute("SELECT type, name, sql FROM sqlite_master").fetchall()
        return {(str(kind), str(name), sql) for kind, name, sql in rows}

    @contextmanager
    def transaction(self) -> Iterator[None]:
        """Run a block atomically: after an error or a crash, none of it happened.

        IMMEDIATE takes the write lock at once, so that two writers cannot both read the
        same size and then both try to append at the same index.
        """
        self._db.execute("BEGIN IMMEDIATE")
        try:
            yield
            self._db.execute("COMMIT")
        except BaseException:
            # SQLite may already have rolled back by itself (disk full, out of memory):
            # a second ROLLBACK would fail and hide the original error.
            if self._db.in_transaction:
                self._db.execute("ROLLBACK")
            raise

    def size(self) -> int:
        row = self._db.execute("SELECT coalesce(max(leaf_index) + 1, 0) FROM leaves").fetchone()
        return int(row[0])

    def leaf_count(self) -> int:
        """Count the stored leaves: fewer than size() means some were deleted."""
        return int(self._db.execute("SELECT count(*) FROM leaves").fetchone()[0])

    def leaf_hashes(self, count: int) -> list[bytes]:
        """Return the first `count` leaf hashes, in log order."""
        rows = self._db.execute(
            "SELECT leaf_hash FROM leaves WHERE leaf_index < ? ORDER BY leaf_index", (count,)
        ).fetchall()
        if len(rows) != count:
            raise LogError("the log has fewer entries than requested")
        return [bytes(row[0]) for row in rows]

    def add_leaf(self, index: int, leaf_hash: bytes) -> None:
        self._db.execute(
            "INSERT INTO leaves (leaf_index, leaf_hash) VALUES (?, ?)", (index, leaf_hash)
        )

    def add_head(self, head: TreeHead) -> None:
        self._db.execute(
            "INSERT INTO tree_heads (tree_size, root_hash, timestamp) VALUES (?, ?, ?)",
            (head.tree_size, head.root_hash, _format_timestamp(head.timestamp)),
        )

    def head(self, tree_size: int) -> TreeHead | None:
        """Return the tree head published at this size, if there is one."""
        row = self._db.execute(
            "SELECT tree_size, root_hash, timestamp FROM tree_heads WHERE tree_size = ?",
            (tree_size,),
        ).fetchone()
        return None if row is None else _head_from_row(row)

    def heads(self) -> Iterator[TreeHead]:
        """Every stored tree head, smallest first."""
        rows = self._db.execute(
            "SELECT tree_size, root_hash, timestamp FROM tree_heads ORDER BY tree_size"
        )
        for row in rows:
            yield _head_from_row(row)

    def latest_head(self) -> TreeHead | None:
        row = self._db.execute(
            "SELECT tree_size, root_hash, timestamp FROM tree_heads ORDER BY tree_size DESC LIMIT 1"
        ).fetchone()
        return None if row is None else _head_from_row(row)

    def close(self) -> None:
        self._db.close()

    def __enter__(self) -> Self:
        return self

    def __exit__(
        self,
        kind: type[BaseException] | None,
        error: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        self.close()


_META_SQL = "CREATE TABLE meta (\n    key TEXT PRIMARY KEY,\n    value TEXT NOT NULL\n) STRICT"


def _expected_objects() -> set[tuple[str, str, str | None]]:
    """The tables and triggers a v1 log must have, as SQLite itself records them."""
    reference = sqlite3.connect(":memory:")
    try:
        reference.executescript(_SCHEMA)
        rows = reference.execute("SELECT type, name, sql FROM sqlite_master").fetchall()
    finally:
        reference.close()
    return {(str(kind), str(name), sql) for kind, name, sql in rows}


def _format_timestamp(moment: datetime) -> str:
    return moment.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _head_from_row(row: tuple[object, ...]) -> TreeHead:
    tree_size, root_hash, timestamp = row
    if not isinstance(tree_size, int) or not isinstance(root_hash, bytes):
        raise LogError("the log holds a malformed tree head")
    if not isinstance(timestamp, str):
        raise LogError("the log holds a malformed tree head")
    try:
        moment = datetime.strptime(timestamp, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)
    except ValueError:
        raise LogError("the log holds a malformed timestamp") from None
    return TreeHead(tree_size=tree_size, root_hash=root_hash, timestamp=moment)
