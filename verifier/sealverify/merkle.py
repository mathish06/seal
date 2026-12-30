# SPDX-License-Identifier: Apache-2.0
"""Check an inclusion proof, by the algorithm of RFC 9162 §2.1.3.2."""

import hashlib
import hmac
from collections.abc import Sequence

from sealverify.errors import InvalidProofError

# Domain separation (RFC 9162 §2.1.1): without distinct prefixes, an inner node could be
# presented as a leaf.
_LEAF = b"\x00"
_NODE = b"\x01"


def leaf_hash(data: bytes) -> bytes:
    return hashlib.sha256(_LEAF + data).digest()


def _node_hash(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(_NODE + left + right).digest()


def verify_inclusion(
    leaf: bytes, index: int, tree_size: int, path: Sequence[bytes], root: bytes
) -> None:
    """Raise unless `path` leads from the leaf at `index` to the root of `tree_size` leaves."""
    if not 0 <= index < tree_size:
        raise InvalidProofError("leaf_index is outside the tree")
    node, last, current = index, tree_size - 1, leaf
    for sibling in path:
        if last == 0:
            raise InvalidProofError("inclusion_path is too long")
        if node & 1 or node == last:
            current = _node_hash(sibling, current)
            # The last node of a level with no sibling moves up without being hashed.
            while not node & 1 and node:
                node, last = node >> 1, last >> 1
        else:
            current = _node_hash(current, sibling)
        node, last = node >> 1, last >> 1
    if last != 0:
        raise InvalidProofError("inclusion_path is too short")
    if not hmac.compare_digest(current, root):
        raise InvalidProofError("inclusion_path does not lead to root_hash")
