# SPDX-License-Identifier: AGPL-3.0-or-later
"""The log: an RFC 9162 Merkle tree that only grows, with a tree head after each append."""

import hmac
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

    def __init__(self, store: LogStore) -> None:
        self._store = store

    @classmethod
    def open(cls, path: Path, *, create: bool) -> Self:
        return cls(LogStore(path, create=create))

    def append(self, leaf_hash: bytes, timestamp: datetime | None = None) -> LogEntry:
        """Add a leaf and publish the new tree head, both or neither.

        The time is read once the write lock is held: a writer that waited for another one
        cannot record a time earlier than the head published before it.
        """
        with self._store.transaction():
            moment = timestamp or datetime.now(UTC).replace(microsecond=0)
            previous = self._store.latest_head()
            if previous is not None and moment < previous.timestamp:
                raise LogError("the clock is earlier than the latest tree head")
            index = self._store.size()
            self._store.add_leaf(index, leaf_hash)
            leaves = self._store.leaf_hashes(index + 1)
            head = TreeHead(tree_size=index + 1, root_hash=merkle_root(leaves), timestamp=moment)
            self._store.add_head(head)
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

    def trusted_head(self, tree_size: int) -> TreeHead | None:
        """Return the head of this size, after checking that the leaves still produce it.

        A stored head is only a row: whoever controls the file can rewrite it, and a proof
        that names a rewritten head would then pass. Its root is recomputed from the leaves.
        """
        head = self._store.head(tree_size)
        if head is None:
            return None
        if self._store.size() < tree_size:
            raise InconsistentLogError("the log has fewer leaves than this tree head")
        root = merkle_root(self._store.leaf_hashes(tree_size))
        if not hmac.compare_digest(root, head.root_hash):
            raise InconsistentLogError("this tree head no longer matches the leaves")
        # The tree does not commit to times: a moved date can only be caught when it breaks
        # the order with its neighbours. Signed tree heads (milestone 3) will bind it.
        before, after = self._store.head(tree_size - 1), self._store.head(tree_size + 1)
        if (before and before.timestamp > head.timestamp) or (
            after and after.timestamp < head.timestamp
        ):
            raise InconsistentLogError("the date of this tree head is out of order")
        return head

    def consistency_proof(self, old_size: int, new_size: int) -> tuple[bytes, ...]:
        if not 0 <= old_size <= new_size:
            raise LogError("the old size must not exceed the new size")
        return consistency_path(self._store.leaf_hashes(new_size), old_size)

    def check(self, old_size: int, old_root: bytes) -> TreeHead:
        """Raise InconsistentLogError unless the log still extends a tree head seen before.

        old_size and old_root must come from outside the log, for instance noted down after
        an earlier seal: the log cannot vouch for its own past. Every stored head is also
        checked against the leaves, so a rewritten head or date is caught even without a
        kept head of that size. Returns the current head.
        """
        current = self._store.latest_head()
        if current is None or current.tree_size < old_size:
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

    def _audited_leaves(self, current: TreeHead) -> list[bytes]:
        """Return the leaves after checking every stored head against them, in one pass."""
        if self._store.leaf_count() != current.tree_size:
            raise InconsistentLogError("leaves were removed from or added to the log")
        if self._store.size() != current.tree_size:
            raise InconsistentLogError("leaves were removed from or added to the log")
        leaves = self._store.leaf_hashes(current.tree_size)
        roots = list(prefix_roots(leaves))
        previous_time = None
        for head in self._store.heads():
            if not hmac.compare_digest(roots[head.tree_size - 1], head.root_hash):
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
