# SPDX-License-Identifier: AGPL-3.0-or-later
"""In-memory form of a version 1 proof. An instance that exists is well formed."""

from dataclasses import dataclass, field
from datetime import datetime, timedelta

from seal.core.anchor import Anchor, check_anchor_order
from seal.core.digests import DIGEST_SIZE, SALT_SIZE, FileDigests
from seal.core.errors import InvalidProofError
from seal.core.merkle import HASH_SIZE

MAX_PATH_LENGTH = 64
MAX_FILENAME_LENGTH = 255
# Largest integer that every JSON implementation reads exactly (RFC 8785 relies on it).
MAX_INTEGER = 2**53 - 1
LOG_ID_SIZE = 32

# The signature algorithms a proof may name, with their public key and signature sizes
# in bytes. Each is named in the proof, so that another can be added without breaking
# old proofs (cryptographic agility). SLH-DSA relies on hash functions only, which
# quantum computers are not known to break.
SIGNATURE_ALGORITHMS: dict[str, tuple[int, int]] = {"slh-dsa-sha2-128s": (32, 7856)}

_FORBIDDEN_IN_FILENAME = frozenset("/\\\0")


@dataclass(frozen=True, slots=True)
class Signature:
    """A signature, and the algorithm that made it."""

    alg: str
    value: bytes = field(repr=False)  # 7856 bytes: unreadable in a repr

    def __post_init__(self) -> None:
        _check_length(self.value, signature_size(self.alg), "signature")


def signature_size(alg: str) -> int:
    """Size of a signature in bytes, or InvalidProofError for an unknown algorithm."""
    if alg not in SIGNATURE_ALGORITHMS:
        raise InvalidProofError("unknown signature algorithm")
    return SIGNATURE_ALGORITHMS[alg][1]


def format_timestamp(moment: datetime) -> str:
    """The only spelling of a timestamp in a proof or a signed tree head."""
    return moment.isoformat().removesuffix("+00:00") + "Z"


@dataclass(frozen=True, slots=True)
class Subject:
    """The sealed file. The filename is a hint for humans: nothing authenticates it."""

    filename: str
    salt: bytes = field(repr=False)  # a repr can end up in a log, the salt must not
    digests: FileDigests

    def __post_init__(self) -> None:
        _check_filename(self.filename)
        _check_length(self.salt, SALT_SIZE, "salt")
        _check_length(self.digests.sha256, DIGEST_SIZE, "sha256")
        _check_length(self.digests.blake3, DIGEST_SIZE, "blake3")
        _check_integer(self.digests.size, "size")


@dataclass(frozen=True, slots=True)
class TreeHead:
    """State of the log. Unsigned, the timestamp is only a claim."""

    tree_size: int
    root_hash: bytes
    timestamp: datetime
    signature: Signature | None = None

    def __post_init__(self) -> None:
        _check_integer(self.tree_size, "tree_size")
        _check_length(self.root_hash, HASH_SIZE, "root_hash")
        if self.timestamp.utcoffset() != timedelta(0) or self.timestamp.microsecond:
            raise InvalidProofError("timestamp must be in UTC, without fractional seconds")


@dataclass(frozen=True, slots=True)
class LogEntry:
    """Position of the file in the log, and the path from its leaf to the root.

    log_id names the key that signed the tree head: both are present, or neither.
    """

    leaf_index: int
    leaf_hash: bytes
    inclusion_path: tuple[bytes, ...]
    tree_head: TreeHead
    log_id: bytes | None = None

    def __post_init__(self) -> None:
        if (self.log_id is None) != (self.tree_head.signature is None):
            raise InvalidProofError("log_id and the signature of the tree head go together")
        if self.log_id is not None:
            _check_length(self.log_id, LOG_ID_SIZE, "log_id")
        _check_integer(self.leaf_index, "leaf_index")
        _check_length(self.leaf_hash, HASH_SIZE, "leaf_hash")
        if len(self.inclusion_path) > MAX_PATH_LENGTH:
            raise InvalidProofError(f"inclusion_path has more than {MAX_PATH_LENGTH} elements")
        for element in self.inclusion_path:
            _check_length(element, HASH_SIZE, "inclusion_path element")


@dataclass(frozen=True, slots=True)
class Proof:
    """A version 1 proof. Its anchors, if any, are about the root hash of its tree head."""

    subject: Subject
    log: LogEntry
    anchors: tuple[Anchor, ...] = ()

    def __post_init__(self) -> None:
        check_anchor_order(self.anchors)


def _check_length(value: bytes, size: int, name: str) -> None:
    if len(value) != size:
        raise InvalidProofError(f"{name} must be {size} bytes")


def _check_integer(value: int, name: str) -> None:
    if not 0 <= value <= MAX_INTEGER:
        raise InvalidProofError(f"{name} is out of range")


def _check_filename(name: str) -> None:
    """Accept a bare file name only, so that no reader can mistake it for a path."""
    if not 1 <= len(name) <= MAX_FILENAME_LENGTH:
        raise InvalidProofError(f"filename must have 1 to {MAX_FILENAME_LENGTH} characters")
    if name in {".", ".."} or not _FORBIDDEN_IN_FILENAME.isdisjoint(name):
        raise InvalidProofError("filename must not contain a path")
    # Lone surrogates: the only characters UTF-8 cannot write. Encoding the name would find
    # them too, but its error would keep the name (see codec._loads).
    if any("\ud800" <= character <= "\udfff" for character in name):
        raise InvalidProofError("filename is not valid Unicode")
