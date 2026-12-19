# SPDX-License-Identifier: AGPL-3.0-or-later
"""The SQL schema of a log, and the check that a file holds exactly that schema.

The triggers refuse updates, deletions and gaps. They stop mistakes, not the owner of the
file, who can drop them: rewrites are caught by signatures and consistency proofs.
"""

import sqlite3
from typing import Final

from seal.log.errors import InconsistentLogError, LogError

# 2: every tree head is signed, and meta holds the public key of the log.
SCHEMA_VERSION: Final = "2"

SCHEMA: Final = """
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
    timestamp TEXT NOT NULL,
    signature BLOB NOT NULL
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
CREATE TRIGGER IF NOT EXISTS meta_is_final_update BEFORE UPDATE ON meta
BEGIN SELECT RAISE(ABORT, 'the key of a log never changes'); END;
CREATE TRIGGER IF NOT EXISTS meta_is_final_delete BEFORE DELETE ON meta
BEGIN SELECT RAISE(ABORT, 'the key of a log never changes'); END;
"""

# Tables that ANALYZE or PRAGMA optimize may add: data for the query planner, no behaviour.
STATISTICS_TABLES: Final = frozenset(
    {"sqlite_stat1", "sqlite_stat2", "sqlite_stat3", "sqlite_stat4"}
)

type Objects = set[tuple[str, str, str | None]]

_META_SQL: Final = (
    "CREATE TABLE meta (\n    key TEXT PRIMARY KEY,\n    value TEXT NOT NULL\n) STRICT"
)


def check_schema(connection: sqlite3.Connection, objects: Objects) -> None:
    """Refuse any file whose tables and triggers are not exactly those of a v2 log.

    A same-named table without its CHECK constraints, or a trigger emptied of its
    body, would pass a check on names alone; the SQL itself is compared.
    """
    if ("table", "meta", _META_SQL) not in objects:
        raise LogError("this file is not a seal log")
    row = connection.execute("SELECT value FROM meta WHERE key = 'schema'").fetchone()
    if row is not None and row[0] == "1":
        # Its heads are unsigned, and signing them now would date them to now: a log keeps
        # the guarantees it was created with.
        raise LogError(
            "this log was created by an earlier version of seal, without signatures: keep "
            "it to verify its proofs with that version, and start a new log"
        )
    if row is None or row[0] != SCHEMA_VERSION:
        raise LogError("this log was written by an unknown version of seal")
    if objects != expected_objects():
        # A seal log whose tables or triggers differ: someone changed its safeguards.
        raise InconsistentLogError("the safeguards of the log were removed or changed")
    # seal never turns WAL on. In WAL mode a reader would create files next to the log.
    (mode,) = connection.execute("PRAGMA journal_mode").fetchone()
    if str(mode).lower() != "delete":
        raise LogError("the log uses a journal mode that seal does not support")


def expected_objects() -> Objects:
    """The tables and triggers a v2 log must have, as SQLite itself records them."""
    reference = sqlite3.connect(":memory:")
    try:
        reference.executescript(SCHEMA)
        rows = reference.execute("SELECT type, name, sql FROM sqlite_master").fetchall()
    finally:
        reference.close()
    return {(str(kind), str(name), sql) for kind, name, sql in rows}
