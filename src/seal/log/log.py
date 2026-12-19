# SPDX-License-Identifier: AGPL-3.0-or-later
"""The log: an RFC 9162 Merkle tree that only grows, with a tree head after each append."""

import hmac
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from types import TracebackType
from typing import Self

from seal.core.errors import InvalidProofError
from seal.core.merkle import (
    consistency_path,
    inclusion_path,
    merkle_root,
    prefix_roots,
    verify_consistency,
)
from seal.core.proof import LogEntry, TreeHead
from seal.log.errors import InconsistentLogError, LogError
from seal.log.store import LogStore


class Log:
    """Append leaf hashes, and prove inclusion and consistency.

    Roots are recomputed from all the leaves at each append: simple and easy to audit, but
    linear in the size of the log. Fine for a local log; a server will cache subtrees.
    """

    def __init__(self, store: LogStore, clock: Callable[[], datetime] | None = None) -> None:
        self._store = store
        self._clock = clock or _now

    @classmethod
    def open(cls, path: Path, *, create: bool) -> Self:
        return cls(LogStore(path, create=create))

    def append(self, leaf_hash: bytes, timestamp: datetime | None = None) -> LogEntry:
        """Add a leaf and publish the new tree head, both or neither.

        The time is read once the write lock is held: a writer that waited for another one
        cannot record a time earlier than the head published before it.
        """
        with self._store.transaction():
            moment = timestamp or self._clock()
            previous = self._store.latest_head()
            # Never extend a log that contradicts itself: the proof would name a head that
            # verify --log then rejects. Append already reads every leaf, so this costs little.
            leaves = self._audited_leaves(previous) if previous else self._no_leaves()
            if previous is not None and moment < previous.timestamp:
                raise LogError(
                    "the latest tree head is dated after this computer's clock: the clock is "
                    "wrong, or the log was tampered with"
                )
            index = len(leaves)
            self._store.add_leaf(index, leaf_hash)
            leaves.append(leaf_hash)
            head = TreeHead(tree_size=index + 1, root_hash=merkle_root(leaves), timestamp=moment)
            self._store.add_head(head)
            if not _same_head(self._store.head(head.tree_size), head):
                # A trigger can silently drop a row (RAISE(IGNORE)): never hand out a proof
                # that names a head the log does not hold.
                raise InconsistentLogError("the log did not keep the tree head just written")
        return LogEntry(
            leaf_index=index,
            leaf_hash=leaf_hash,
            inclusion_path=inclusion_path(leaves, index),
            tree_head=head,
        )

    def head(self, tree_size: int | None = None) -> TreeHead | None:
        """Return the stored tree head of this size, or the latest one, as stored.

        Do not trust it for verification: use trusted_head, which checks it first.
        """
        if tree_size is None:
            return self._store.latest_head()
        return self._store.head(tree_size)

    def audited_head(self) -> TreeHead | None:
        """Return the latest head after auditing the whole log, None for an empty log."""
        with self._store.snapshot():
            current = self._store.latest_head()
            if current is None:
                self._no_leaves()
                return None
            self._audited_leaves(current)
            return current

    def trusted_head(self, tree_size: int) -> TreeHead | None:
        """Return the head of this size, after auditing the whole log against its leaves.

        A stored head is only a row: whoever controls the file can rewrite it. Every head
        is recomputed from the leaves, their sizes and times must follow each other, and
        no leaf may be missing. This catches a log that contradicts itself; a log rewritten
        coherently, heads included, is only caught by check() and a head kept elsewhere.
        """
        with self._store.snapshot():
            current = self._store.latest_head()
            if current is None:
                self._no_leaves()
                return None
            # Audit before anything else: a proof naming a deleted latest head must be
            # reported as a rewritten log, not as a proof from somewhere else.
            self._audited_leaves(current)
            if tree_size > current.tree_size:
                return None
            return self._store.head(tree_size)

    def consistency_proof(self, old_size: int, new_size: int) -> tuple[bytes, ...]:
        if not 0 <= old_size <= new_size:
            raise LogError("the old size must not exceed the new size")
        return consistency_path(self._store.leaf_hashes(new_size), old_size)

    def check(self, old_size: int, old_root: bytes) -> TreeHead | None:
        """Raise InconsistentLogError unless the log still extends a tree head seen before.

        old_size and old_root must come from outside the log, for instance noted down after
        an earlier seal: the log cannot vouch for its own past. Every stored head is also
        checked against the leaves, so a rewritten head or date is caught even without a
        kept head of that size. Returns the current head, None for an empty log.
        """
        with self._store.snapshot():
            return self._check(old_size, old_root)

    def _check(self, old_size: int, old_root: bytes) -> TreeHead | None:
        current = self._store.latest_head()
        if current is None:
            self._no_leaves()
            # An empty log extends the empty tree, and nothing else.
            if old_size != 0:
                raise InconsistentLogError("the log is smaller than the tree head you kept")
            if not hmac.compare_digest(old_root, merkle_root(())):
                raise InconsistentLogError("the root you kept is not the root of an empty tree")
            return None
        if current.tree_size < old_size:
            raise InconsistentLogError("the log is smaller than the tree head you kept")
        leaves = self._audited_leaves(current)
        try:
            verify_consistency(
                old_size,
                current.tree_size,
                old_root,
                current.root_hash,
                consistency_path(leaves, old_size),
            )
        except InvalidProofError:
            raise InconsistentLogError("the log no longer extends the tree head you kept") from None
        return current

    def _no_leaves(self) -> list[bytes]:
        """An empty log must hold no leaf at all."""
        if self._store.leaf_count():
            raise InconsistentLogError("the log has leaves but no tree head")
        return []

    def _audited_leaves(self, current: TreeHead) -> list[bytes]:
        """Return the leaves after checking every stored head against them, in one pass.

        With one head per append, the heads must be exactly sizes 1 to the latest one.
        """
        count, size = self._store.leaf_count(), self._store.size()
        if count != current.tree_size or size != current.tree_size:
            raise InconsistentLogError("leaves were removed from or added to the log")
        leaves = self._store.leaf_hashes(current.tree_size)
        roots = prefix_roots(leaves)
        previous_time = None
        for expected_size, head in enumerate(self._store.heads(), start=1):
            if head.tree_size != expected_size or expected_size > current.tree_size:
                raise InconsistentLogError(f"the tree head of size {expected_size} is missing")
            if not hmac.compare_digest(next(roots), head.root_hash):
                raise InconsistentLogError(
                    f"the tree head of size {head.tree_size} no longer matches the leaves"
                )
            if previous_time is not None and head.timestamp < previous_time:
                raise InconsistentLogError("a tree head is older than the one before it")
            previous_time = head.timestamp
        return leaves

    def close(self) -> None:
        self._store.close()

    def __enter__(self) -> Self:
        return self

    def __exit__(
        self,
        kind: type[BaseException] | None,
        error: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        self.close()


def _now() -> datetime:
    return datetime.now(UTC).replace(microsecond=0)


def _same_head(stored: TreeHead | None, written: TreeHead) -> bool:
    if stored is None:
        return False
    same_root = hmac.compare_digest(stored.root_hash, written.root_hash)
    return same_root and (stored.tree_size, stored.timestamp) == (
        written.tree_size,
        written.timestamp,
    )
