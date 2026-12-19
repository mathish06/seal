# SPDX-License-Identifier: AGPL-3.0-or-later
"""Signed tree heads: what a log signs, who signs it, and how a signature is checked.

Pure, like the rest of the core: the signature algorithms themselves live in
seal.signers, and reach this module through the Signer and SignatureVerifier interfaces.
"""

import hashlib
import hmac
from dataclasses import dataclass, replace
from typing import Final, Protocol

import rfc8785

from seal.core.errors import InvalidProofError
from seal.core.proof import (
    SIGNATURE_ALGORITHMS,
    Signature,
    TreeHead,
    format_timestamp,
)

TREE_HEAD_FORMAT: Final = "seal-tree-head"
TREE_HEAD_VERSION: Final = 1


@dataclass(frozen=True, slots=True)
class PublicKey:
    """The public key of a log. Its log_id is what a proof names."""

    alg: str
    key: bytes

    def __post_init__(self) -> None:
        if self.alg not in SIGNATURE_ALGORITHMS:
            raise InvalidProofError("unknown signature algorithm")
        if len(self.key) != SIGNATURE_ALGORITHMS[self.alg][0]:
            raise InvalidProofError("the public key has the wrong size for its algorithm")

    @property
    def log_id(self) -> bytes:
        """SHA-256 of the algorithm and the key: an identity bound to both.

        The NUL byte ends the name, so that no other pair of name and key gives the same
        input, and with it the same identity.
        """
        return hashlib.sha256(self.alg.encode("ascii") + b"\0" + self.key).digest()


class Signer(Protocol):
    """Signs the tree heads of one log. The private key never leaves it."""

    @property
    def public_key(self) -> PublicKey: ...

    def sign(self, message: bytes) -> bytes: ...


class SignatureVerifier(Protocol):
    """Tells whether `signature` is a valid signature of `message` under `key`."""

    def __call__(self, key: PublicKey, message: bytes, signature: bytes) -> bool: ...


@dataclass(frozen=True, slots=True)
class TrustedKey:
    """A public key that the person verifying trusts, and the way to check its signatures.

    Trust comes from outside the proof: a key found in a proof proves nothing, since
    whoever forged the proof would have chosen it.
    """

    key: PublicKey
    verify: SignatureVerifier


def tree_head_message(key: PublicKey, head: TreeHead) -> bytes:
    """The bytes a log signs for a tree head, in canonical JSON (RFC 8785).

    The format name keeps a tree head signature from being valid as anything else, and
    the log_id from being valid for another log. The signature of the head is left out:
    it cannot sign itself.
    """
    return rfc8785.dumps(
        {
            "format": TREE_HEAD_FORMAT,
            "version": TREE_HEAD_VERSION,
            "alg": key.alg,
            "log_id": key.log_id.hex(),
            "tree_size": head.tree_size,
            "root_hash": head.root_hash.hex(),
            "timestamp": format_timestamp(head.timestamp),
        }
    )


def sign_head(signer: Signer, head: TreeHead) -> TreeHead:
    """Return the head with the signature of `signer`."""
    key = signer.public_key
    value = signer.sign(tree_head_message(key, head))
    return replace(head, signature=Signature(alg=key.alg, value=value))


def check_head_signature(head: TreeHead, log_id: bytes | None, trusted: TrustedKey) -> None:
    """Raise InvalidProofError unless the trusted key signed this exact head."""
    if head.signature is None or log_id is None:
        raise InvalidProofError("the tree head is not signed")
    if not hmac.compare_digest(log_id, trusted.key.log_id):
        raise InvalidProofError("the proof comes from another log than this key")
    if head.signature.alg != trusted.key.alg:
        raise InvalidProofError("the signature does not use the algorithm of the key")
    message = tree_head_message(trusted.key, head)
    if not trusted.verify(trusted.key, message, head.signature.value):
        raise InvalidProofError("the signature of the tree head is not valid")
