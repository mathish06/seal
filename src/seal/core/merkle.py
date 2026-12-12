# SPDX-License-Identifier: AGPL-3.0-or-later
"""Merkle tree of RFC 9162 section 2.1, over leaves that are already hashed."""

import hashlib
import hmac
from collections.abc import Sequence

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
