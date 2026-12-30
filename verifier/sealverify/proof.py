# SPDX-License-Identifier: Apache-2.0
"""Read a version 1 proof and the public key of a log (docs/ARCHITECTURE.md §5)."""

import hmac
import re
from dataclasses import dataclass, field

from sealverify.documents import (
    any_integer,
    base64_bytes,
    hex_bytes,
    integer,
    obj,
    parse_json,
    string,
    timestamp,
)
from sealverify.errors import InvalidProofError, UnsupportedVersionError
from sealverify.signature import ALG, PUBLIC_KEY_SIZE, SIGNATURE_SIZE, log_id

MAX_PROOF_SIZE = 256 * 1024
MAX_PUBLIC_KEY_SIZE = 4 * 1024
MAX_PATH_LENGTH = 64
MAX_FILENAME_LENGTH = 255
MAX_ANCHOR_SIZE = 16 * 1024
BLOCK_HEADER_SIZE = 80
# opentimestamps then rfc3161, one of each at most.
_ANCHOR_TYPES = 2
# A host name, used to name an authority and never as an address.
_TSA_NAME = re.compile(r"[a-z0-9.-]{1,253}")


@dataclass(frozen=True, slots=True)
class Subject:
    filename: str
    size: int
    salt: bytes = field(repr=False)
    sha256: bytes
    blake3: bytes


@dataclass(frozen=True, slots=True)
class TreeHead:
    tree_size: int
    root_hash: bytes
    timestamp: str
    signature: bytes | None = field(repr=False)


@dataclass(frozen=True, slots=True)
class OtsAnchor:
    """An OpenTimestamps file, with the header of its Bitcoin block once confirmed."""

    ots: bytes = field(repr=False)
    block_header: bytes | None


@dataclass(frozen=True, slots=True)
class TsaAnchor:
    """An RFC 3161 token, and the name of the authority that signed it."""

    tsa: str
    token: bytes = field(repr=False)


@dataclass(frozen=True, slots=True)
class Proof:
    """log_id names the key that signed the head: it is None exactly when unsigned."""

    subject: Subject
    leaf_index: int
    leaf_hash: bytes
    inclusion_path: tuple[bytes, ...]
    head: TreeHead
    log_id: bytes | None
    anchors: tuple[OtsAnchor | TsaAnchor, ...]


def parse_proof(raw: bytes) -> Proof:
    document = parse_json(raw, MAX_PROOF_SIZE)
    _check_version(document, "seal-proof")
    fields = obj(document, "proof", {"format", "version", "subject", "log"}, frozenset({"anchors"}))
    subject = _subject(fields["subject"])
    required = {"leaf_index", "leaf_hash", "inclusion_path", "tree_head"}
    log = obj(fields["log"], "log", required, frozenset({"log_id"}))
    head = _tree_head(log["tree_head"])
    identity = hex_bytes(log["log_id"], "log_id") if "log_id" in log else None
    if (identity is None) != (head.signature is None):
        raise InvalidProofError("log_id and the signature of the tree head go together")
    return Proof(
        subject=subject,
        leaf_index=integer(log["leaf_index"], "leaf_index"),
        leaf_hash=hex_bytes(log["leaf_hash"], "leaf_hash"),
        inclusion_path=_path(log["inclusion_path"]),
        head=head,
        log_id=identity,
        anchors=_anchors(fields["anchors"]) if "anchors" in fields else (),
    )


def _anchors(value: object) -> tuple[OtsAnchor | TsaAnchor, ...]:
    # No anchors is written by leaving the field out: an empty array is a second spelling.
    if not isinstance(value, list) or not 1 <= len(value) <= _ANCHOR_TYPES:
        raise InvalidProofError("anchors must be an array of one or two anchors")
    anchors = tuple(_anchor(element) for element in value)
    ranks = [isinstance(anchor, TsaAnchor) for anchor in anchors]
    if ranks != sorted(set(ranks)):
        raise InvalidProofError("anchors must be in order, one of each type at most")
    return anchors


def _anchor(value: object) -> OtsAnchor | TsaAnchor:
    kind = value.get("type") if isinstance(value, dict) else None
    if kind == "rfc3161":
        anchor = obj(value, "anchor", {"type", "tsa", "token"})
        tsa = string(anchor["tsa"], "tsa")
        if not _TSA_NAME.fullmatch(tsa):
            raise InvalidProofError("tsa must be a lowercase host name")
        return TsaAnchor(tsa, base64_bytes(anchor["token"], "token", MAX_ANCHOR_SIZE))
    if kind == "opentimestamps":
        return _ots_anchor(value)
    raise InvalidProofError("unknown anchor type")


def _ots_anchor(value: object) -> OtsAnchor:
    status = value.get("status") if isinstance(value, dict) else None
    if status not in ("pending", "confirmed"):
        raise InvalidProofError("unknown anchor status")
    header = {"block_header"} if status == "confirmed" else set()
    anchor = obj(value, "anchor", {"type", "status", "ots"} | header)
    ots = base64_bytes(anchor["ots"], "ots", MAX_ANCHOR_SIZE)
    if status == "pending":
        return OtsAnchor(ots, None)
    return OtsAnchor(ots, hex_bytes(anchor["block_header"], "block_header", BLOCK_HEADER_SIZE))


def _check_version(document: object, expected_format: str) -> None:
    """Before any other field: the version says how to read them."""
    if not isinstance(document, dict) or document.get("format") != expected_format:
        raise InvalidProofError(f"format is not {expected_format}")
    # Any other integer, however odd, is another version: no range applies before we know
    # how to read the file.
    if any_integer(document.get("version"), "version") != 1:
        raise UnsupportedVersionError("this version is not supported")


def _subject(value: object) -> Subject:
    subject = obj(value, "subject", {"filename", "size", "salt", "digests"})
    digests = obj(subject["digests"], "digests", {"sha256", "blake3"})
    return Subject(
        filename=_filename(subject["filename"]),
        size=integer(subject["size"], "size"),
        salt=hex_bytes(subject["salt"], "salt"),
        sha256=hex_bytes(digests["sha256"], "sha256"),
        blake3=hex_bytes(digests["blake3"], "blake3"),
    )


def _filename(value: object) -> str:
    """A bare name, never a path."""
    name = string(value, "filename")
    if not 1 <= len(name) <= MAX_FILENAME_LENGTH or name in (".", ".."):
        raise InvalidProofError("filename is not a file name")
    # Surrogates alone are not Unicode text.
    if any(char in "/\\\0" or "\ud800" <= char <= "\udfff" for char in name):
        raise InvalidProofError("filename is not a file name")
    return name


def _path(value: object) -> tuple[bytes, ...]:
    if not isinstance(value, list) or len(value) > MAX_PATH_LENGTH:
        raise InvalidProofError(f"inclusion_path must be an array of {MAX_PATH_LENGTH} at most")
    return tuple(hex_bytes(element, "inclusion_path element") for element in value)


def _tree_head(value: object) -> TreeHead:
    required = {"tree_size", "root_hash", "timestamp"}
    head = obj(value, "tree_head", required, frozenset({"signature"}))
    return TreeHead(
        tree_size=integer(head["tree_size"], "tree_size"),
        root_hash=hex_bytes(head["root_hash"], "root_hash"),
        timestamp=timestamp(head["timestamp"]),
        signature=_signature(head["signature"]) if "signature" in head else None,
    )


def _signature(value: object) -> bytes:
    signature = obj(value, "signature", {"alg", "value"})
    if signature["alg"] != ALG:
        raise InvalidProofError("unknown signature algorithm")
    return hex_bytes(signature["value"], "signature", SIGNATURE_SIZE)


def parse_public_key(raw: bytes) -> bytes:
    """Return the key of a public key file, whose log_id must be the one of that key."""
    document = parse_json(raw, MAX_PUBLIC_KEY_SIZE)
    _check_version(document, "seal-public-key")
    required = {"format", "version", "alg", "public_key", "log_id"}
    fields = obj(document, "public key", required)
    if fields["alg"] != ALG:
        raise InvalidProofError("unknown signature algorithm")
    key = hex_bytes(fields["public_key"], "public_key", PUBLIC_KEY_SIZE)
    if not hmac.compare_digest(hex_bytes(fields["log_id"], "log_id"), log_id(key)):
        raise InvalidProofError("log_id does not match the public key")
    return key
