# SPDX-License-Identifier: AGPL-3.0-or-later
"""Merkle tree of RFC 9162 section 2.1, over leaves that are already hashed."""

import hashlib
import hmac
from collections.abc import Iterable, Iterator, Sequence

from seal.core.errors import InvalidProofError

HASH_SIZE = 32

# Distinct prefixes keep leaves and nodes apart. Without them, the two children of a node
# could be presented as the data of a leaf, and the same root would prove a fake entry.
_LEAF_PREFIX = b"\x00"
_NODE_PREFIX = b"\x01"


def leaf_hash(data: bytes) -> bytes:
    """Hash the data of one leaf."""
    return hashlib.sha256(_LEAF_PREFIX + data).digest()


def node_hash(left: bytes, right: bytes) -> bytes:
    """Hash two children into their parent node."""
    return hashlib.sha256(_NODE_PREFIX + left + right).digest()


def split_point(size: int) -> int:
    """Return the largest power of two strictly smaller than size.

    The left subtree is then always full, so it never changes as the log grows.
    """
    if size <= 1:
        raise ValueError("a split needs at least two leaves")
    return 1 << ((size - 1).bit_length() - 1)


def merkle_root(leaves: Sequence[bytes]) -> bytes:
    """Return the root of the tree built on these leaf hashes, in this order."""
    if not leaves:
        return hashlib.sha256(b"").digest()
    if len(leaves) == 1:
        return leaves[0]
    split = split_point(len(leaves))
    return node_hash(merkle_root(leaves[:split]), merkle_root(leaves[split:]))


def prefix_roots(leaves: Iterable[bytes]) -> Iterator[bytes]:
    """Yield the root of the first 1, 2, 3... leaves, in one pass.

    Equal to merkle_root(leaves[:n]) for every n, without recomputing each tree. It keeps
    the roots of the full subtrees on the left, one per bit of n: the split rule of RFC 9162
    puts the largest full subtree on the left, so the root folds them from the right.
    """
    full: list[tuple[int, bytes]] = []  # (number of leaves, root), largest first
    for leaf in leaves:
        size, root = 1, leaf
        while full and full[-1][0] == size:
            left_size, left = full.pop()
            size, root = left_size + size, node_hash(left, root)
        full.append((size, root))
        result = full[-1][1]
        for _, left in reversed(full[:-1]):
            result = node_hash(left, result)
        yield result


def inclusion_path(leaves: Sequence[bytes], index: int) -> tuple[bytes, ...]:
    """Return the sibling hashes that lead from a leaf to the root, bottom first."""
    if not 0 <= index < len(leaves):
        raise ValueError("leaf index is outside the tree")
    if len(leaves) == 1:
        return ()
    split = split_point(len(leaves))
    left, right = leaves[:split], leaves[split:]
    if index < split:
        return (*inclusion_path(left, index), merkle_root(right))
    return (*inclusion_path(right, index - split), merkle_root(left))


def verify_inclusion(
    leaf: bytes, index: int, tree_size: int, path: Sequence[bytes], root: bytes
) -> None:
    """Raise InvalidProofError unless the path links the leaf to the root.

    A matching path does not authenticate tree_size: several sizes can share the same
    path. Only a trusted tree head can vouch for it.
    """
    if any(len(value) != HASH_SIZE for value in (leaf, *path, root)):
        raise InvalidProofError(f"every hash of the inclusion proof must be {HASH_SIZE} bytes")
    if not hmac.compare_digest(_root_from_path(leaf, index, tree_size, path), root):
        raise InvalidProofError("the inclusion path does not lead to the root hash")


def _root_from_path(leaf: bytes, index: int, tree_size: int, path: Sequence[bytes]) -> bytes:
    """Climb from the leaf to the root: RFC 9162 section 2.1.3.2, same variable names."""
    if not 0 <= index < tree_size:
        raise InvalidProofError("leaf index is outside the tree")
    fn, sn = index, tree_size - 1  # position of the current node, and of the last one
    current = leaf
    for sibling in path:
        if sn == 0:
            raise InvalidProofError("the inclusion path is too long")
        if fn & 1 or fn == sn:
            current = node_hash(sibling, current)
            # The last node of a level may have no sibling: go up until it has one.
            while fn and not fn & 1:
                fn, sn = fn >> 1, sn >> 1
        else:
            current = node_hash(current, sibling)
        fn, sn = fn >> 1, sn >> 1
    if sn != 0:
        raise InvalidProofError("the inclusion path is too short")
    return current


def consistency_path(leaves: Sequence[bytes], old_size: int) -> tuple[bytes, ...]:
    """Return the proof that the first old_size leaves are a prefix of these leaves.

    RFC 9162 section 2.1.4.1. With it, anyone who kept an old root can check that the log
    only grew since: no entry was changed, removed or reordered.
    """
    if not 0 <= old_size <= len(leaves):
        raise ValueError("old size must be between 0 and the size of the tree")
    if old_size in {0, len(leaves)}:
        return ()  # an empty tree is a prefix of every tree, and a tree is its own prefix
    return _subproof(old_size, leaves, complete=True)


def _subproof(old_size: int, leaves: Sequence[bytes], *, complete: bool) -> tuple[bytes, ...]:
    """SUBPROOF of RFC 9162. `complete` is true while the old tree is a whole subtree here."""
    if old_size == len(leaves):
        # The verifier already knows the old root when the old tree is this whole subtree.
        return () if complete else (merkle_root(leaves),)
    split = split_point(len(leaves))
    left, right = leaves[:split], leaves[split:]
    if old_size <= split:
        return (*_subproof(old_size, left, complete=complete), merkle_root(right))
    return (*_subproof(old_size - split, right, complete=False), merkle_root(left))


def verify_consistency(
    old_size: int, new_size: int, old_root: bytes, new_root: bytes, path: Sequence[bytes]
) -> None:
    """Raise InvalidProofError unless the tree of old_size leaves is a prefix of the new one."""
    if any(len(value) != HASH_SIZE for value in (old_root, new_root, *path)):
        raise InvalidProofError(f"every hash of the consistency proof must be {HASH_SIZE} bytes")
    if not 0 <= old_size <= new_size:
        raise InvalidProofError("the old tree cannot be larger than the new one")
    if old_size in {0, new_size}:
        _check_trivial_consistency(old_size, new_size, old_root, new_root, path)
        return
    if not path:
        raise InvalidProofError("the consistency proof is empty")
    old_computed, new_computed = _roots_from_consistency(old_size, new_size, old_root, path)
    same_old = hmac.compare_digest(old_computed, old_root)
    same_new = hmac.compare_digest(new_computed, new_root)
    if not (same_old and same_new):
        raise InvalidProofError("the consistency proof does not link the two roots")


def _check_trivial_consistency(
    old_size: int, new_size: int, old_root: bytes, new_root: bytes, path: Sequence[bytes]
) -> None:
    """Cases with nothing to prove: the old tree is empty, or it is the new tree itself.

    From an empty old tree, nothing can be said about the new root: every tree extends it.
    """
    if path:
        raise InvalidProofError("this consistency proof must be empty")
    if old_size == 0 and not hmac.compare_digest(old_root, merkle_root(())):
        raise InvalidProofError("the old root does not match the empty tree")
    if old_size == new_size and not hmac.compare_digest(old_root, new_root):
        raise InvalidProofError("the old root does not match the new root")


def _roots_from_consistency(
    old_size: int, new_size: int, old_root: bytes, path: Sequence[bytes]
) -> tuple[bytes, bytes]:
    """Rebuild both roots from the proof: RFC 9162 section 2.1.4.2, same variable names."""
    if old_size & (old_size - 1) == 0:
        # A power of two is a whole subtree: the proof leaves out its root, known already.
        path = (old_root, *path)
    fn, sn = old_size - 1, new_size - 1
    while fn & 1:
        fn, sn = fn >> 1, sn >> 1
    fr = sr = path[0]
    for c in path[1:]:
        if sn == 0:
            raise InvalidProofError("the consistency proof is too long")
        if fn & 1 or fn == sn:
            fr, sr = node_hash(c, fr), node_hash(c, sr)
            while fn and not fn & 1:
                fn, sn = fn >> 1, sn >> 1
        else:
            sr = node_hash(sr, c)
        fn, sn = fn >> 1, sn >> 1
    if sn != 0:
        raise InvalidProofError("the consistency proof is too short")
    return fr, sr
