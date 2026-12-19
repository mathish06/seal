# SPDX-License-Identifier: AGPL-3.0-or-later
"""SQLite storage of the log. It only ever appends, and each append is one transaction.

The schema, and the triggers that refuse anything else, are in seal.log.schema.
"""

import os
import re
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from types import TracebackType
from typing import Self
from urllib.parse import quote

from seal.core.errors import InvalidProofError
from seal.core.merkle import HASH_SIZE
from seal.core.proof import SIGNATURE_ALGORITHMS, Signature, TreeHead
from seal.core.signature import PublicKey
from seal.log.errors import InconsistentLogError, LogError
from seal.log.guard import check_files, check_opened, harden, limit_schema, limit_work
from seal.log.schema import SCHEMA, SCHEMA_VERSION, STATISTICS_TABLES, Objects, check_schema

# Seconds a writer waits for another one to finish, before giving up.
BUSY_TIMEOUT = 30.0

_HEX = re.compile(r"[0-9a-f]*")


class LogStore:
    """One open SQLite log file."""

    def __init__(self, path: Path, *, create: bool) -> None:
        """Open a log. Without `create`, no file is created and nothing is ever written.

        Reading uses a connection made query-only: no SQL can change the log, but SQLite
        can still roll back the journal of an append interrupted by a crash.
        """
        # The checked path is the one SQLite opens: links resolved here, on every platform,
        # so that the journal checked is the journal SQLite replays.
        self._path = Path(os.path.realpath(path))
        check_files(self._path)
        if create:
            self._path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            self._db = sqlite3.connect(self._path, timeout=BUSY_TIMEOUT, isolation_level=None)
        else:
            self._db = _connect_existing(self._path)
        try:
            # Before the first statement, which replays the journal and loads the schema.
            harden(self._db)
            limit_schema(self._db)
            self._prepare(create=create)
        except Exception:
            self._db.close()
            raise

    def _prepare(self, *, create: bool) -> None:
        try:
            objects = self._objects()  # loads the schema, within the budget of limit_schema
            limit_work(self._db, self._path)
            if create and not objects:
                self._create_schema()
            self._check_schema()
            with self.snapshot():  # no writer can change the file during the check
                check_opened(self._db, self._path)
        except sqlite3.DatabaseError as error:
            raise LogError(_describe(error)) from None
        except UnicodeDecodeError:
            # A corrupted schema can make SQLite's own error message invalid UTF-8.
            raise LogError("this file is not a seal log") from None
        # FULL: a transaction reported as committed survives a power cut.
        self._db.execute("PRAGMA synchronous = FULL")
        if not create:
            self._db.execute("PRAGMA query_only = ON")

    def _create_schema(self) -> None:
        # executescript commits any open transaction first, so the script carries its own.
        # IF NOT EXISTS: another process may be creating the same log at the same moment.
        script = (
            f"BEGIN IMMEDIATE;\n{SCHEMA}\n"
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
        check_schema(self._db, self._objects())

    def _objects(self) -> Objects:
        """The tables, indexes and triggers of the file, as SQLite records them.

        Statistics tables that SQLite creates by itself (ANALYZE, PRAGMA optimize) are left
        out: they change no behaviour, and must not look like tampering.
        """
        rows = self._db.execute("SELECT type, name, sql FROM sqlite_master").fetchall()
        return {
            (str(kind), str(name), sql)
            for kind, name, sql in rows
            if not (kind == "table" and name in STATISTICS_TABLES)
        }

    @contextmanager
    def transaction(self) -> Iterator[None]:
        """Run a block atomically: after an error or a crash, none of it happened.

        IMMEDIATE takes the write lock at once, so that two writers cannot both read the
        same size and then both try to append at the same index.
        """
        limit_work(self._db, self._path)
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

    @contextmanager
    def snapshot(self) -> Iterator[None]:
        """Read a consistent state: appends made meanwhile by others stay invisible.

        Without it, each query of an audit could see a different log, and an honest log
        being appended to would look rewritten.
        """
        limit_work(self._db, self._path)
        self._db.execute("BEGIN")
        try:
            yield
        finally:
            if self._db.in_transaction:
                self._db.execute("ROLLBACK")  # nothing to keep: a snapshot only reads

    def size(self) -> int:
        row = self._db.execute("SELECT coalesce(max(leaf_index) + 1, 0) FROM leaves").fetchone()
        return int(row[0])

    def leaf_count(self) -> int:
        """Count the stored leaves: fewer than size() means some were deleted."""
        return int(self._db.execute("SELECT count(*) FROM leaves").fetchone()[0])

    def leaf_hashes(self, count: int) -> list[bytes]:
        """Return the first `count` leaf hashes, in log order."""
        # seal only writes 32-byte blobs; anything else was planted with the schema loosened.
        # Checked in SQL first, so that a planted huge value is never loaded.
        (planted,) = self._db.execute(
            "SELECT count(*) FROM leaves "
            "WHERE typeof(leaf_hash) != 'blob' OR length(leaf_hash) != ?",
            (HASH_SIZE,),
        ).fetchone()
        if planted:
            raise InconsistentLogError("the log holds a leaf that seal never wrote")
        rows = self._db.execute(
            "SELECT leaf_hash FROM leaves WHERE leaf_index < ? ORDER BY leaf_index", (count,)
        ).fetchall()
        if len(rows) != count:
            raise LogError("the log has fewer entries than requested")
        return [row[0] for row in rows]

    def add_leaf(self, index: int, leaf_hash: bytes) -> None:
        self._db.execute(
            "INSERT INTO leaves (leaf_index, leaf_hash) VALUES (?, ?)", (index, leaf_hash)
        )

    def public_key(self) -> PublicKey | None:
        """The key of the log, None until the log has one. Every head is signed by it."""
        rows = self._db.execute(
            "SELECT key, value FROM meta WHERE key IN ('alg', 'public_key')"
        ).fetchall()
        if not rows:
            return None
        values = dict(rows)
        alg, key = values.get("alg"), values.get("public_key")
        if alg not in SIGNATURE_ALGORITHMS or not isinstance(key, str):
            raise InconsistentLogError("the log holds a key that seal never wrote")
        if len(key) != 2 * SIGNATURE_ALGORITHMS[alg][0] or not _HEX.fullmatch(key):
            raise InconsistentLogError("the log holds a key that seal never wrote")
        return PublicKey(alg=alg, key=bytes.fromhex(key))

    def set_public_key(self, key: PublicKey) -> None:
        """Record the key of a new log. The triggers refuse to change it afterwards."""
        self._db.executemany(
            "INSERT INTO meta (key, value) VALUES (?, ?)",
            (("alg", key.alg), ("public_key", key.key.hex())),
        )

    def add_head(self, head: TreeHead) -> None:
        if head.signature is None:
            raise LogError("a log only stores signed tree heads")
        self._db.execute(
            "INSERT INTO tree_heads (tree_size, root_hash, timestamp, signature) "
            "VALUES (?, ?, ?, ?)",
            (
                head.tree_size,
                head.root_hash,
                _format_timestamp(head.timestamp),
                head.signature.value,
            ),
        )

    def _signature_alg(self) -> str | None:
        """Find in SQL any head seal never wrote, before a planted huge value is loaded.

        Returns the algorithm of the signatures, None for a log without heads or key.
        """
        key = self.public_key()
        if key is None:
            (heads,) = self._db.execute("SELECT count(*) FROM tree_heads").fetchone()
            if heads:
                raise InconsistentLogError("the log has tree heads but no key")
            return None
        (planted,) = self._db.execute(
            "SELECT count(*) FROM tree_heads WHERE typeof(root_hash) != 'blob' "
            "OR length(root_hash) != ? OR typeof(timestamp) != 'text' OR length(timestamp) != ? "
            "OR typeof(signature) != 'blob' OR length(signature) != ?",
            (HASH_SIZE, _TIMESTAMP_LENGTH, SIGNATURE_ALGORITHMS[key.alg][1]),
        ).fetchone()
        if planted:
            raise InconsistentLogError("the log holds a tree head that seal never wrote")
        return key.alg

    def head(self, tree_size: int) -> TreeHead | None:
        """Return the tree head published at this size, if there is one."""
        alg = self._signature_alg()
        row = self._db.execute(
            "SELECT tree_size, root_hash, timestamp, signature FROM tree_heads WHERE tree_size = ?",
            (tree_size,),
        ).fetchone()
        return None if row is None or alg is None else _head_from_row(row, alg)

    def heads(self) -> Iterator[TreeHead]:
        """Every stored tree head, smallest first."""
        alg = self._signature_alg()
        if alg is None:
            return
        rows = self._db.execute(
            "SELECT tree_size, root_hash, timestamp, signature FROM tree_heads ORDER BY tree_size"
        )
        # Close the cursor even if a row is refused: an unfinished statement would keep the
        # file open and locked after close(), as long as the exception is referenced.
        try:
            for row in rows:
                yield _head_from_row(row, alg)
        finally:
            rows.close()

    def latest_head(self) -> TreeHead | None:
        alg = self._signature_alg()
        row = self._db.execute(
            "SELECT tree_size, root_hash, timestamp, signature FROM tree_heads "
            "ORDER BY tree_size DESC LIMIT 1"
        ).fetchone()
        return None if row is None or alg is None else _head_from_row(row, alg)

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


def _connect_existing(path: Path) -> sqlite3.Connection:
    """Open an existing log without ever creating one: mode=rw refuses a missing file."""
    if not path.is_file():
        raise LogError("there is no log at this path")
    # rw already falls back to read-only by itself for a write-protected file; ro remains
    # for the rare cases where rw cannot open at all (a read-only file system, for instance).
    for mode in ("rw", "ro"):
        try:
            return sqlite3.connect(
                f"{_file_uri(path)}?mode={mode}",
                uri=True,
                timeout=BUSY_TIMEOUT,
                isolation_level=None,
            )
        except sqlite3.OperationalError:
            continue
    raise LogError("the log cannot be opened")


def _file_uri(path: Path) -> str:
    return file_uri(path.resolve().as_posix())


def file_uri(posix_path: str) -> str:
    """Build a file: URI that SQLite accepts for any absolute local or network path.

    Path.as_uri() turns a Windows share //server/share into file://server/share, an
    authority that SQLite refuses; file:// followed by the whole path keeps it a path.
    """
    prefix = "file://" if posix_path.startswith("//") else "file:"
    if not posix_path.startswith("/"):
        prefix += "/"  # C:/folder/log.db becomes file:/C:/folder/log.db
    return prefix + quote(posix_path, safe="/:")


def _describe(error: sqlite3.DatabaseError) -> str:
    """Name the problem: an interrupted write is not the same thing as a foreign file."""
    name = getattr(error, "sqlite_errorname", "")
    if name in {"SQLITE_READONLY_ROLLBACK", "SQLITE_READONLY_RECOVERY"}:
        return (
            "the log must first finish a write interrupted by a crash: open it once, for "
            "instance with seal log head, as a user who can write the log and its folder"
        )
    if name.startswith("SQLITE_READONLY"):
        return "the log cannot be read with these permissions"
    if name in {"SQLITE_BUSY", "SQLITE_LOCKED"}:
        return "the log is busy, try again"
    if name == "SQLITE_INTERRUPT":  # see guard.limit_work
        return "the log is damaged: reading it takes far too much work"
    if name == "SQLITE_TOOBIG":
        return "the log holds a value far larger than any seal writes"
    return "this file is not a seal log"


_TIMESTAMP_LENGTH = len("2026-01-01T00:00:00Z")


def _format_timestamp(moment: datetime) -> str:
    return moment.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _head_from_row(row: tuple[object, ...], alg: str) -> TreeHead:
    """Read a stored head. seal never writes a malformed one: it can only be tampering."""
    tree_size, root_hash, timestamp, signature = row
    if not isinstance(tree_size, int) or not isinstance(root_hash, bytes):
        raise InconsistentLogError("the log holds a tree head that seal never wrote")
    if not isinstance(timestamp, str) or not isinstance(signature, bytes):
        raise InconsistentLogError("the log holds a tree head that seal never wrote")
    try:
        moment = datetime.strptime(timestamp, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)
    except ValueError:
        raise InconsistentLogError("the log holds a timestamp that seal never wrote") from None
    try:
        return TreeHead(
            tree_size=tree_size,
            root_hash=root_hash,
            timestamp=moment,
            signature=Signature(alg=alg, value=signature),
        )
    except InvalidProofError:
        raise InconsistentLogError("the log holds a tree head that seal never wrote") from None
