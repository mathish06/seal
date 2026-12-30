# SPDX-License-Identifier: AGPL-3.0-or-later
"""The log: an RFC 9162 Merkle tree that only grows, with a signed tree head after each
append."""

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
from seal.core.signature import PublicKey, Signer, sign_head
from seal.log.errors import InconsistentLogError, LogError
from seal.log.keys import LogKeys, check_signed, signing_key
from seal.log.store import LogStore


class Log:
    """Append leaf hashes, and prove inclusion and consistency.

    Roots are recomputed from all the leaves at each append: simple and easy to audit, but
    linear in the size of the log. Fine for a local log or a small server.
    """

    def __init__(
        self, store: LogStore, keys: LogKeys, clock: Callable[[], datetime] | None = None
    ) -> None:
        self._store = store
        self._keys = keys
        self._clock = clock or _now
        self._signer: Signer | None = None

    @classmethod
    def open(cls, path: Path, *, create: bool, keys: LogKeys, write: bool = False) -> Self:
        """Open a log: to read it, to `write` to one that exists, or to `create` it if needed,
        with its key, and write to it. Writing loads the private key at once: a missing or
        foreign key is reported before any work."""
        log = cls(LogStore(path, create=create, write=write), keys)
        if create or write:
            try:
                log._signer = signing_key(log._store, keys)
            except BaseException:
                log.close()
                raise
        return log

    def public_key(self) -> PublicKey | None:
        """The key of the log as recorded in it, None for a log never written to.

        Trust it only as much as the file: compare it with a copy kept elsewhere.
        """
        return self._store.public_key()

    def append(self, leaf_hash: bytes, timestamp: datetime | None = None) -> LogEntry:
        """Add a leaf and publish the new tree head, both or neither.

        The time is read once the write lock is held: a writer that waited for another one
        cannot record a time earlier than the head published before it. The head is signed
        under the lock too, so that no other head can come between.
        """
        if self._signer is None:
            self._signer = signing_key(self._store, self._keys)
        signer = self._signer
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
            head = sign_head(
                signer,
                TreeHead(tree_size=index + 1, root_hash=merkle_root(leaves), timestamp=moment),
            )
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
            log_id=signer.public_key.log_id,
        )

    def entry(self, index: int) -> LogEntry | None:
        """The entry at `index` as append returned it, with the head published then, after
        auditing the whole log. None if the log has no such entry."""
        with self._store.snapshot():
            current = self._store.latest_head()
            if current is None:
                self._no_leaves()
                return None
            leaves = self._audited_leaves(current)
            if not 0 <= index < current.tree_size:
                return None
            head = self._store.head(index + 1)
            if head is None:  # the audit above found every head: this cannot happen
                raise InconsistentLogError(f"the tree head of size {index + 1} is missing")
            key = self._key()
            check_signed(head, key, self._keys)
            path = inclusion_path(leaves[: index + 1], index)
            return LogEntry(index, leaves[index], path, head, key.log_id)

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
        coherently, heads included, is caught by the signatures of the head returned and of
        the latest one, unless whoever rewrote it holds the private key, or replaced the key
        recorded in the log too: only a key kept elsewhere tells. A log cut back to an
        earlier state is still signed and coherent: only a larger head kept elsewhere tells.
        """
        with self._store.snapshot():
            current = self._store.latest_head()
            if current is None:
                self._no_leaves()
                return None
            # Audit before anything else: a proof naming a deleted latest head must be
            # reported as a rewritten log, not as a proof from somewhere else.
            key = self._audited_key(current)
            if tree_size > current.tree_size:
                return None
            head = self._store.head(tree_size)
            if head is not None:
                check_signed(head, key, self._keys)
            return head

    def consistency_proof(self, old_size: int, new_size: int) -> tuple[bytes, ...] | None:
        """The proof between two past sizes, after auditing the whole log. None if the log
        never reached the new size."""
        if not 0 <= old_size <= new_size:
            raise LogError("the old size must not exceed the new size")
        with self._store.snapshot():
            current = self._store.latest_head()
            leaves = self._audited_leaves(current) if current else self._no_leaves()
            if new_size > len(leaves):
                return None
            return consistency_path(leaves[:new_size], old_size)

    def check(
        self, old_size: int, old_root: bytes, kept_key: PublicKey | None = None
    ) -> TreeHead | None:
        """Raise InconsistentLogError unless the log still extends a tree head seen before.

        old_size and old_root must come from outside the log, for instance noted down after
        an earlier seal: the log cannot vouch for its own past. Every stored head is also
        checked against the leaves, and its signature against the key of the log, so a
        rewritten head or date is caught even without a kept head of that size.

        That key is itself read from the log. Whoever replaced it could sign every head
        again, with other dates: the root would not show it, since dates are not part of the
        tree. kept_key, noted down outside the log as well, must then be the key of the log.
        Returns the current head, None for an empty log.
        """
        with self._store.snapshot():
            if kept_key is not None:
                self._check_same_key(kept_key)
            return self._check(old_size, old_root)

    def _check_same_key(self, kept_key: PublicKey) -> None:
        recorded = self._store.public_key()
        if recorded is None or not hmac.compare_digest(recorded.log_id, kept_key.log_id):
            raise InconsistentLogError(
                "the key of the log is not the key you kept (make sure it is the key of this log)"
            )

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
        self._check_every_signature()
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

    def _audited_key(self, current: TreeHead) -> PublicKey:
        """Audit the log, and return its key."""
        self._audited_leaves(current)
        return self._key()

    def _key(self) -> PublicKey:
        key = self._store.public_key()
        if key is None:
            raise InconsistentLogError("the log has tree heads but no key")
        return key

    def _check_every_signature(self) -> None:
        """A second pass, after _audited_leaves: a head that breaks the structure of the
        log is reported as such, not as a bad signature."""
        key = self._key()
        for head in self._store.heads(signed=True):
            check_signed(head, key, self._keys)

    def _audited_leaves(self, current: TreeHead) -> list[bytes]:
        """Return the leaves after checking every stored head against them, in one pass.

        With one head per append, the heads must be exactly sizes 1 to the latest one. Only
        the signature of the latest head is checked: at under a millisecond each, checking
        them all is for check(), not for every append to a large log.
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
        check_signed(current, self._key(), self._keys)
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
    if stored is None or stored.signature is None or written.signature is None:
        return False
    same_root = hmac.compare_digest(stored.root_hash, written.root_hash)
    same_signature = hmac.compare_digest(stored.signature.value, written.signature.value)
    return (
        same_root
        and same_signature
        and (stored.tree_size, stored.timestamp) == (written.tree_size, written.timestamp)
    )
