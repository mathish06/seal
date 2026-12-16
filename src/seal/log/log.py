# SPDX-License-Identifier: AGPL-3.0-or-later
"""The log: an RFC 9162 Merkle tree that only grows, with a tree head after each append."""

import hmac
from datetime import datetime
from pathlib import Path
from types import TracebackType
from typing import Self

from seal.core.errors import InvalidProofError
from seal.core.merkle import (
    consistency_path,
    inclusion_path,
    merkle_root,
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

    def append(self, leaf_hash: bytes, timestamp: datetime) -> LogEntry:
        """Add a leaf and publish the new tree head, both or neither."""
        with self._store.transaction():
            index = self._store.size()
            self._store.add_leaf(index, leaf_hash)
            leaves = self._store.leaf_hashes(index + 1)
            head = TreeHead(tree_size=index + 1, root_hash=merkle_root(leaves), timestamp=timestamp)
            self._store.add_head(head)
        return LogEntry(
            leaf_index=index,
            leaf_hash=leaf_hash,
            inclusion_path=inclusion_path(leaves, index),
            tree_head=head,
        )

    def head(self, tree_size: int | None = None) -> TreeHead | None:
        """Return the tree head of this size, or the latest one. None for an empty log."""
        if tree_size is None:
            return self._store.latest_head()
        return self._store.head(tree_size)

    def consistency_proof(self, old_size: int, new_size: int) -> tuple[bytes, ...]:
        if not 0 <= old_size <= new_size:
            raise LogError("the old size must not exceed the new size")
        return consistency_path(self._store.leaf_hashes(new_size), old_size)

    def check(self, old_size: int, old_root: bytes) -> TreeHead:
        """Raise InconsistentLogError unless the log still extends a tree head seen before.

        old_size and old_root must come from outside the log, for instance noted down after
        an earlier seal: the log cannot vouch for its own past. Returns the current head.
        """
        current = self._store.latest_head()
        if current is None or current.tree_size < old_size:
            raise InconsistentLogError("the log is smaller than the tree head you kept")
        leaves = self._store.leaf_hashes(current.tree_size)
        if not hmac.compare_digest(merkle_root(leaves), current.root_hash):
            raise InconsistentLogError("the leaves no longer match the latest tree head")
        proof = consistency_path(leaves, old_size)
        try:
            verify_consistency(old_size, current.tree_size, old_root, current.root_hash, proof)
        except InvalidProofError:
            raise InconsistentLogError("the log no longer extends the tree head you kept") from None
        return current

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
