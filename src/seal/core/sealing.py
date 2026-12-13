# SPDX-License-Identifier: AGPL-3.0-or-later
"""Build a proof from the digests of a file, and check a file against a proof."""

import hmac
from datetime import datetime

from seal.core.digests import FileDigests
from seal.core.errors import FileMismatchError, InvalidProofError
from seal.core.merkle import inclusion_path, leaf_hash, merkle_root, verify_inclusion
from seal.core.proof import LogEntry, Proof, Subject, TreeHead


def seal_digests(filename: str, salt: bytes, digests: FileDigests, sealed_at: datetime) -> Proof:
    """Return a proof backed by a local tree that holds this single file."""
    leaves = [leaf_hash(digests.leaf_data())]
    head = TreeHead(tree_size=len(leaves), root_hash=merkle_root(leaves), timestamp=sealed_at)
    return Proof(
        subject=Subject(filename=filename, salt=salt, digests=digests),
        log=LogEntry(
            leaf_index=0,
            leaf_hash=leaves[0],
            inclusion_path=inclusion_path(leaves, 0),
            tree_head=head,
        ),
    )


def verify_proof(proof: Proof, digests: FileDigests) -> None:
    """Raise unless the proof is coherent and describes the file behind these digests.

    The digests must come from the file itself, hashed with the salt of the proof.
    Failure is an exception and not a return value, so that it cannot be ignored.

    The filename and the timestamp are not authenticated: nothing here covers them.
    """
    log, head = proof.log, proof.log.tree_head
    # An inclusion path does not bind the tree size, and no signature vouches for it yet.
    # Until then, only the tree that seal_digests builds is accepted.
    if head.tree_size != 1 or log.leaf_index != 0:
        raise InvalidProofError("only single-entry logs can be verified yet")
    expected_leaf = leaf_hash(proof.subject.digests.leaf_data())
    if not hmac.compare_digest(expected_leaf, log.leaf_hash):
        raise InvalidProofError("leaf_hash does not match the digests of the proof")
    verify_inclusion(
        log.leaf_hash, log.leaf_index, head.tree_size, log.inclusion_path, head.root_hash
    )
    _check_file(proof.subject.digests, digests)


def _check_file(expected: FileDigests, actual: FileDigests) -> None:
    """Require both digests: the file stays protected if one hash function breaks."""
    same_sha256 = hmac.compare_digest(expected.sha256, actual.sha256)
    same_blake3 = hmac.compare_digest(expected.blake3, actual.blake3)
    if not (same_sha256 and same_blake3 and expected.size == actual.size):
        raise FileMismatchError("the file does not match the proof")
