# SPDX-License-Identifier: AGPL-3.0-or-later
"""Proof files: written as canonical JSON (RFC 8785), read from any valid JSON.

A proof file is untrusted input. Layout and key order are free, but anything that two
readers could understand differently is rejected: duplicate keys, unknown fields, and
values with more than one spelling. Error messages name fields, never their content.
"""

import base64
import hmac
import json
from typing import Final

import rfc8785

from seal.core.anchor import (
    ANCHOR_ORDER,
    BLOCK_HEADER_SIZE,
    MAX_ANCHOR_SIZE,
    OPENTIMESTAMPS,
    RFC3161,
    Anchor,
    OpenTimestampsAnchor,
    Rfc3161Anchor,
    anchor_type,
)
from seal.core.digests import FileDigests
from seal.core.errors import InvalidProofError, UnsupportedVersionError
from seal.core.fields import (
    JsonObject,
    check_fields,
    read_base64,
    read_hex,
    read_integer,
    read_object,
    read_string,
    read_timestamp,
)
from seal.core.proof import (
    MAX_PATH_LENGTH,
    SIGNATURE_ALGORITHMS,
    LogEntry,
    Proof,
    Signature,
    Subject,
    TreeHead,
    format_timestamp,
    signature_size,
)
from seal.core.signature import PublicKey

FORMAT: Final = "seal-proof"
VERSION: Final = 1
MAX_PROOF_SIZE: Final = 256 * 1024
PUBLIC_KEY_FORMAT: Final = "seal-public-key"
PUBLIC_KEY_VERSION: Final = 1
MAX_PUBLIC_KEY_SIZE: Final = 4 * 1024
PENDING: Final = "pending"
CONFIRMED: Final = "confirmed"

_NOT_JSON: Final = object()

# What encode writes: rfc8785 needs to know that every value is JSON.
type _Json = int | str | list[_Json] | dict[str, _Json]


def encode_proof(proof: Proof) -> bytes:
    """Serialize a proof to its single canonical representation."""
    subject = proof.subject
    document: dict[str, _Json] = {
        "format": FORMAT,
        "version": VERSION,
        "subject": {
            "filename": subject.filename,
            "size": subject.digests.size,
            "salt": subject.salt.hex(),
            "digests": {
                "sha256": subject.digests.sha256.hex(),
                "blake3": subject.digests.blake3.hex(),
            },
        },
        "log": encode_log_entry(proof.log),
    }
    # Left out when empty: a proof without anchors is written as it was before them.
    if proof.anchors:
        document["anchors"] = [_encode_anchor(anchor) for anchor in proof.anchors]
    return rfc8785.dumps(document)


def encode_log_entry(entry: LogEntry) -> dict[str, _Json]:
    """The "log" object of a proof: also what a log server answers with."""
    encoded: dict[str, _Json] = {
        "leaf_index": entry.leaf_index,
        "leaf_hash": entry.leaf_hash.hex(),
        "inclusion_path": [element.hex() for element in entry.inclusion_path],
        "tree_head": encode_tree_head(entry.tree_head),
    }
    if entry.log_id is not None:
        encoded["log_id"] = entry.log_id.hex()
    return encoded


def _encode_anchor(anchor: Anchor) -> dict[str, _Json]:
    encoded: dict[str, _Json] = {"type": anchor_type(anchor)}
    if isinstance(anchor, Rfc3161Anchor):
        return encoded | {"tsa": anchor.tsa, "token": _base64(anchor.token)}
    encoded |= {"status": PENDING, "ots": _base64(anchor.ots)}
    if anchor.block_header is not None:
        encoded |= {"status": CONFIRMED, "block_header": anchor.block_header.hex()}
    return encoded


def _base64(value: bytes) -> str:
    return base64.b64encode(value).decode("ascii")


def encode_tree_head(head: TreeHead) -> dict[str, _Json]:
    encoded: dict[str, _Json] = {
        "tree_size": head.tree_size,
        "root_hash": head.root_hash.hex(),
        "timestamp": format_timestamp(head.timestamp),
    }
    if head.signature is not None:
        encoded["signature"] = {"alg": head.signature.alg, "value": head.signature.value.hex()}
    return encoded


def decode_proof(raw: bytes) -> Proof:
    """Parse and validate a proof file, or raise InvalidProofError."""
    document = read_object(parse_json(raw), "proof")
    # The version decides how to read everything else, so it is checked first.
    if document.get("format") != FORMAT:
        raise InvalidProofError("format is not seal-proof")
    if read_integer(document.get("version"), "version") != VERSION:
        raise UnsupportedVersionError("this proof version is not supported")
    check_fields(document, "proof", {"format", "version", "subject", "log"}, {"anchors"})
    return Proof(
        subject=_subject(document["subject"]),
        log=decode_log_entry(document["log"]),
        anchors=_anchors(document["anchors"]) if "anchors" in document else (),
    )


def _anchors(value: object) -> tuple[Anchor, ...]:
    if not isinstance(value, list):
        raise InvalidProofError("anchors must be an array")
    # An empty array would be a second way to say that there are none.
    if not value:
        raise InvalidProofError("anchors must not be empty")
    if len(value) > len(ANCHOR_ORDER):
        raise InvalidProofError(f"anchors has more than {len(ANCHOR_ORDER)} elements")
    return tuple(_anchor(element) for element in value)


def _anchor(value: object) -> Anchor:
    anchor = read_object(value, "anchor")
    kind = anchor.get("type")
    if kind == OPENTIMESTAMPS:
        return _opentimestamps(anchor)
    if kind == RFC3161:
        check_fields(anchor, "anchor", {"type", "tsa", "token"})
        token = read_base64(anchor["token"], "token", MAX_ANCHOR_SIZE)
        return Rfc3161Anchor(tsa=read_string(anchor["tsa"], "tsa"), token=token)
    raise InvalidProofError("unknown anchor type")


def _opentimestamps(anchor: JsonObject) -> OpenTimestampsAnchor:
    """Read an OpenTimestamps anchor: a block header if it is confirmed, none if pending."""
    status = anchor.get("status")
    if status not in (PENDING, CONFIRMED):
        raise InvalidProofError("unknown anchor status")
    header = {"block_header"} if status == CONFIRMED else set()
    check_fields(anchor, "anchor", {"type", "status", "ots"} | header)
    ots = read_base64(anchor["ots"], "ots", MAX_ANCHOR_SIZE)
    if status == PENDING:
        return OpenTimestampsAnchor(ots=ots)
    block_header = read_hex(anchor["block_header"], "block_header", BLOCK_HEADER_SIZE)
    return OpenTimestampsAnchor(ots=ots, block_header=block_header)


def _subject(value: object) -> Subject:
    subject = read_object(value, "subject")
    check_fields(subject, "subject", {"filename", "size", "salt", "digests"})
    digests = read_object(subject["digests"], "digests")
    check_fields(digests, "digests", {"sha256", "blake3"})
    return Subject(
        filename=read_string(subject["filename"], "filename"),
        salt=read_hex(subject["salt"], "salt"),
        digests=FileDigests(
            sha256=read_hex(digests["sha256"], "sha256"),
            blake3=read_hex(digests["blake3"], "blake3"),
            size=read_integer(subject["size"], "size"),
        ),
    )


def decode_log_entry(value: object) -> LogEntry:
    """Read the "log" object of a proof, or of the answer of a log server."""
    log = read_object(value, "log")
    required = {"leaf_index", "leaf_hash", "inclusion_path", "tree_head"}
    check_fields(log, "log", required, optional={"log_id"})
    path = log["inclusion_path"]
    if not isinstance(path, list):
        raise InvalidProofError("inclusion_path must be an array")
    # Checked before its elements are read: a huge array must not cost a decode each.
    if len(path) > MAX_PATH_LENGTH:
        raise InvalidProofError(f"inclusion_path has more than {MAX_PATH_LENGTH} elements")
    # Presence, not None: a JSON null is not a second way to leave a field out.
    log_id = read_hex(log["log_id"], "log_id") if "log_id" in log else None
    return LogEntry(
        leaf_index=read_integer(log["leaf_index"], "leaf_index"),
        leaf_hash=read_hex(log["leaf_hash"], "leaf_hash"),
        inclusion_path=tuple(read_hex(element, "inclusion_path element") for element in path),
        tree_head=_tree_head(log["tree_head"]),
        log_id=log_id,
    )


def _tree_head(value: object) -> TreeHead:
    head = read_object(value, "tree_head")
    check_fields(head, "tree_head", {"tree_size", "root_hash", "timestamp"}, {"signature"})
    signature = _signature(head["signature"]) if "signature" in head else None
    return TreeHead(
        tree_size=read_integer(head["tree_size"], "tree_size"),
        root_hash=read_hex(head["root_hash"], "root_hash"),
        timestamp=read_timestamp(head["timestamp"]),
        signature=signature,
    )


def _signature(value: object) -> Signature:
    signature = read_object(value, "signature")
    check_fields(signature, "signature", {"alg", "value"})
    alg = read_string(signature["alg"], "alg")
    # The algorithm is checked first: it says how long the value must be.
    return Signature(alg=alg, value=read_hex(signature["value"], "signature", signature_size(alg)))


def encode_public_key(key: PublicKey) -> bytes:
    """Serialize the public key of a log, the file a verifier is given to trust."""
    return rfc8785.dumps(
        {
            "format": PUBLIC_KEY_FORMAT,
            "version": PUBLIC_KEY_VERSION,
            "alg": key.alg,
            "public_key": key.key.hex(),
            "log_id": key.log_id.hex(),
        }
    )


def decode_public_key(raw: bytes) -> PublicKey:
    """Parse a public key file, or raise InvalidProofError.

    The log_id it states must be the one derived from the key: a file that disagrees
    with itself was altered, or written by something else than Seal.
    """
    document = read_object(parse_json(raw, MAX_PUBLIC_KEY_SIZE), "public key")
    if document.get("format") != PUBLIC_KEY_FORMAT:
        raise InvalidProofError("format is not seal-public-key")
    if read_integer(document.get("version"), "version") != PUBLIC_KEY_VERSION:
        raise UnsupportedVersionError("this public key version is not supported")
    check_fields(document, "public key", {"format", "version", "alg", "public_key", "log_id"})
    alg = read_string(document["alg"], "alg")
    if alg not in SIGNATURE_ALGORITHMS:
        raise InvalidProofError("unknown signature algorithm")
    size = SIGNATURE_ALGORITHMS[alg][0]
    key = PublicKey(alg=alg, key=read_hex(document["public_key"], "public_key", size))
    if not hmac.compare_digest(read_hex(document["log_id"], "log_id"), key.log_id):
        raise InvalidProofError("log_id does not match the public key")
    return key


def parse_json(raw: bytes, limit: int = MAX_PROOF_SIZE) -> object:
    """Parse untrusted JSON strictly: bounded, without duplicate keys, NaN or -0."""
    if len(raw) > limit:
        raise InvalidProofError("the file is too large")
    document = _loads(raw)
    if document is _NOT_JSON:
        raise InvalidProofError("the file is not valid JSON")
    return document


def _loads(raw: bytes) -> object:
    """Parse JSON, or return _NOT_JSON.

    The decoding error is dropped here rather than turned into another: raised in the
    except block, even "from None", the new error would keep it as __context__, and it
    holds the whole document, salt included.
    """
    try:
        document: object = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_object_without_duplicates,
            parse_int=_parse_integer,
            parse_constant=_reject_constant,
        )
    except (ValueError, RecursionError):
        return _NOT_JSON
    return document


def _object_without_duplicates(pairs: list[tuple[str, object]]) -> JsonObject:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise InvalidProofError("the file contains a duplicate key")
    return result


def _parse_integer(literal: str) -> int:
    # A second spelling of zero, which some parsers read as a float. This runs before the
    # version check, so it must not enforce any rule that is specific to version 1.
    if literal == "-0":
        raise InvalidProofError("the file contains a negative zero")
    return int(literal)


def _reject_constant(_: str) -> object:
    raise InvalidProofError("NaN and Infinity are not valid JSON")
