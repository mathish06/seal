# SPDX-License-Identifier: AGPL-3.0-or-later
"""Build a proof from the digests of a file, and check a file against a proof."""

import hmac
from datetime import datetime

from seal.core.anchor import AnchorDate, AnchorVerifier
from seal.core.digests import FileDigests
from seal.core.errors import FileMismatchError, InvalidProofError
from seal.core.merkle import leaf_hash, merkle_root, verify_inclusion
from seal.core.proof import LogEntry, Proof, Subject, TreeHead
from seal.core.signature import TrustedKey, check_head_signature


def seal_digests(filename: str, salt: bytes, digests: FileDigests, sealed_at: datetime) -> Proof:
    """Return a proof backed by a local tree that holds this single file."""
    leaves = [leaf_hash(digests.leaf_data())]
    head = TreeHead(tree_size=len(leaves), root_hash=merkle_root(leaves), timestamp=sealed_at)
    return build_proof(filename, salt, digests, LogEntry(0, leaves[0], (), head))


def build_proof(filename: str, salt: bytes, digests: FileDigests, entry: LogEntry) -> Proof:
    """Assemble a proof from a log entry, after checking that the entry is this file's.

    A log entry that does not match the digests, or whose path does not lead to its root,
    would give a proof that can never verify: better to fail now than at verification.
    """
    if not hmac.compare_digest(leaf_hash(digests.leaf_data()), entry.leaf_hash):
        raise InvalidProofError("the log entry does not belong to this file")
    head = entry.tree_head
    verify_inclusion(
        entry.leaf_hash, entry.leaf_index, head.tree_size, entry.inclusion_path, head.root_hash
    )
    return Proof(subject=Subject(filename=filename, salt=salt, digests=digests), log=entry)


def verify_proof(
    proof: Proof,
    digests: FileDigests,
    trusted_head: TreeHead | None = None,
    trusted_key: TrustedKey | None = None,
    anchor_verifier: AnchorVerifier | None = None,
) -> tuple[AnchorDate, ...]:
    """Raise unless the proof is coherent and describes the file behind these digests.

    The digests must come from the file itself, hashed with the salt of the proof.
    Failure is an exception and not a return value, so that it cannot be ignored.
    Return what the anchors say, in their order: nothing for a proof without anchors.

    An inclusion path does not bind the tree size: something must vouch for the head.
    - With a trusted key, the head must carry its valid signature: size, root and
      timestamp are then authenticated, whatever the size of the log.
    - With a trusted tree head, read from a log the verifier trusts, the proof must name
      that exact head.
    - With neither, only the single-entry tree of seal_digests is accepted.
    A signed proof is never accepted without a key: a signature that is not checked
    would make VALID mean more than it does. The filename is never authenticated.

    Anchors follow the same rule: without a verifier an anchored proof is refused, since
    ignoring them would let a forged one pass as verified. They are not part of what the
    key signs, so removing one goes unnoticed: a date rests only on the anchors present.
    """
    if proof.anchors and anchor_verifier is None:
        raise InvalidProofError("checking anchors needs an anchor verifier")
    _check_head(proof, trusted_head, trusted_key)
    log, head = proof.log, proof.log.tree_head
    expected_leaf = leaf_hash(proof.subject.digests.leaf_data())
    if not hmac.compare_digest(expected_leaf, log.leaf_hash):
        raise InvalidProofError("leaf_hash does not match the digests of the proof")
    verify_inclusion(
        log.leaf_hash, log.leaf_index, head.tree_size, log.inclusion_path, head.root_hash
    )
    dates = (
        ()
        if anchor_verifier is None
        else tuple(anchor_verifier.verify(anchor, head.root_hash) for anchor in proof.anchors)
    )
    _check_file(proof.subject.digests, digests)
    return dates


def _check_head(
    proof: Proof, trusted_head: TreeHead | None, trusted_key: TrustedKey | None
) -> None:
    """Require something that vouches for the tree head, and check it."""
    log, head = proof.log, proof.log.tree_head
    if trusted_key is not None:
        check_head_signature(head, log.log_id, trusted_key)
    elif head.signature is not None:
        raise InvalidProofError("this proof is signed: checking it needs the key of its log")
    if trusted_head is not None:
        _check_trusted_head(head, trusted_head)
    elif trusted_key is None and (head.tree_size != 1 or log.leaf_index != 0):
        raise InvalidProofError(
            "a proof from a larger log needs a trusted tree head, or the key of its log"
        )


def _check_trusted_head(head: TreeHead, trusted: TreeHead) -> None:
    same_root = hmac.compare_digest(head.root_hash, trusted.root_hash)
    if head.tree_size != trusted.tree_size or not same_root:
        raise InvalidProofError("the tree head of the proof is not the trusted one")
    if head.timestamp != trusted.timestamp:
        raise InvalidProofError("the timestamp of the proof is not the trusted one")


def _check_file(expected: FileDigests, actual: FileDigests) -> None:
    """Require both digests: the file stays protected if one hash function breaks."""
    same_sha256 = hmac.compare_digest(expected.sha256, actual.sha256)
    same_blake3 = hmac.compare_digest(expected.blake3, actual.blake3)
    if not (same_sha256 and same_blake3 and expected.size == actual.size):
        raise FileMismatchError("the file does not match the proof")
