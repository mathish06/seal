# SPDX-License-Identifier: Apache-2.0
"""What makes a proof acceptable, then what makes a file the one it describes.

An inclusion path does not bind the size of its tree: something must vouch for the head.
That is the signature of the log, or, for an unsigned proof, nothing at all, in which case
only a tree holding this single file is accepted, and only when asked for.
"""

import hmac

from cryptography.x509 import load_pem_x509_certificates

from sealverify import freetsa
from sealverify.anchors import AnchorDate
from sealverify.bitcoin import check_opentimestamps
from sealverify.errors import FileMismatchError, InvalidProofError
from sealverify.files import Digests
from sealverify.merkle import leaf_hash, verify_inclusion
from sealverify.proof import OtsAnchor, Proof, TsaAnchor
from sealverify.rfc3161 import check_token
from sealverify.signature import head_message, log_id, verify_signature

_UNSIGNED = (
    "this proof is not signed, so nothing vouches for its date or its origin: anyone can "
    "write one for any file. Add --allow-unsigned to check the file against it anyway"
)


def check_proof(proof: Proof, key: bytes | None, *, allow_unsigned: bool) -> tuple[AnchorDate, ...]:
    """Raise unless the proof holds by itself, with the key of its log if it is signed.
    Return what its anchors say, all of which must hold."""
    _check_head(proof, key, allow_unsigned=allow_unsigned)
    subject = proof.subject
    if not hmac.compare_digest(leaf_hash(subject.sha256 + subject.blake3), proof.leaf_hash):
        raise InvalidProofError("leaf_hash does not match the digests of the proof")
    verify_inclusion(
        proof.leaf_hash,
        proof.leaf_index,
        proof.head.tree_size,
        proof.inclusion_path,
        proof.head.root_hash,
    )
    return tuple(check_anchor(anchor, proof.head.root_hash) for anchor in proof.anchors)


def check_anchor(anchor: OtsAnchor | TsaAnchor, root_hash: bytes) -> AnchorDate:
    if isinstance(anchor, OtsAnchor):
        return check_opentimestamps(anchor, root_hash)
    if anchor.tsa != freetsa.NAME:
        raise InvalidProofError("no trusted root for the time-stamping authority of this anchor")
    roots = load_pem_x509_certificates(freetsa.ROOT_PEM)
    return AnchorDate(time=check_token(anchor.token, root_hash, roots), authority=freetsa.NAME)


def _check_head(proof: Proof, key: bytes | None, *, allow_unsigned: bool) -> None:
    head = proof.head
    if head.signature is None or proof.log_id is None:
        if not allow_unsigned:
            raise InvalidProofError(_UNSIGNED)
        if key is not None:
            raise InvalidProofError("this proof is not signed, so --key cannot check it")
        if head.tree_size != 1 or proof.leaf_index != 0:
            raise InvalidProofError(
                "an unsigned proof from a larger log cannot be checked: nothing vouches for it"
            )
        return
    if key is None:
        raise InvalidProofError("this proof is signed: give the public key of its log with --key")
    if not hmac.compare_digest(proof.log_id, log_id(key)):
        raise InvalidProofError("the proof comes from another log than this key")
    message = head_message(key, head.tree_size, head.root_hash.hex(), head.timestamp)
    if not verify_signature(key, message, head.signature):
        raise InvalidProofError("the signature of the tree head is not valid")


def check_file(proof: Proof, digests: Digests) -> None:
    """Require both digests: the file stays protected if one hash function breaks."""
    subject = proof.subject
    same_sha256 = hmac.compare_digest(subject.sha256, digests.sha256)
    same_blake3 = hmac.compare_digest(subject.blake3, digests.blake3)
    if not (same_sha256 and same_blake3 and subject.size == digests.size):
        raise FileMismatchError("the file does not match the proof")
