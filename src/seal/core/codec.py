# SPDX-License-Identifier: AGPL-3.0-or-later
"""Proof files: written as canonical JSON (RFC 8785), read from any valid JSON.

A proof file is untrusted input. Layout and key order are free, but anything that two
readers could understand differently is rejected: duplicate keys, unknown fields, and
values with more than one spelling. Error messages name fields, never their content.
"""

import hmac
import json
import re
from datetime import datetime
from typing import Final

import rfc8785

from seal.core.digests import FileDigests
from seal.core.errors import InvalidProofError, UnsupportedVersionError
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

# Lowercase only: if both cases were accepted, a file could be altered without changing
# the proof it holds. The length is checked apart, against the size the field must have.
_HEX = re.compile(r"[0-9a-f]*")
_TIMESTAMP = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")

# Fields of the v1 format that this milestone cannot check. Ignoring them would let a
# forged anchor pass as verified.
_NOT_VERIFIABLE_YET = frozenset({"anchors"})

_NOT_JSON: Final = object()

type _Object = dict[str, object]
# What encode writes: rfc8785 needs to know that every value is JSON.
type _Json = int | str | list[_Json] | dict[str, _Json]


def encode_proof(proof: Proof) -> bytes:
    """Serialize a proof to its single canonical representation."""
    subject, log = proof.subject, proof.log
    entry: dict[str, _Json] = {
        "leaf_index": log.leaf_index,
        "leaf_hash": log.leaf_hash.hex(),
        "inclusion_path": [element.hex() for element in log.inclusion_path],
        "tree_head": _encode_tree_head(log.tree_head),
    }
    if log.log_id is not None:
        entry["log_id"] = log.log_id.hex()
    return rfc8785.dumps(
        {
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
            "log": entry,
        }
    )


def _encode_tree_head(head: TreeHead) -> dict[str, _Json]:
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
    document = _object(_parse_json(raw), "proof")
    # The version decides how to read everything else, so it is checked first.
    if document.get("format") != FORMAT:
        raise InvalidProofError("format is not seal-proof")
    if _integer(document.get("version"), "version") != VERSION:
        raise UnsupportedVersionError("this proof version is not supported")
    _check_fields(document, "proof", {"format", "version", "subject", "log"})
    return Proof(subject=_subject(document["subject"]), log=_log_entry(document["log"]))


def _subject(value: object) -> Subject:
    subject = _object(value, "subject")
    _check_fields(subject, "subject", {"filename", "size", "salt", "digests"})
    digests = _object(subject["digests"], "digests")
    _check_fields(digests, "digests", {"sha256", "blake3"})
    return Subject(
        filename=_string(subject["filename"], "filename"),
        salt=_hex(subject["salt"], "salt"),
        digests=FileDigests(
            sha256=_hex(digests["sha256"], "sha256"),
            blake3=_hex(digests["blake3"], "blake3"),
            size=_integer(subject["size"], "size"),
        ),
    )


def _log_entry(value: object) -> LogEntry:
    log = _object(value, "log")
    required = {"leaf_index", "leaf_hash", "inclusion_path", "tree_head"}
    _check_fields(log, "log", required, optional={"log_id"})
    path = log["inclusion_path"]
    if not isinstance(path, list):
        raise InvalidProofError("inclusion_path must be an array")
    # Checked before its elements are read: a huge array must not cost a decode each.
    if len(path) > MAX_PATH_LENGTH:
        raise InvalidProofError(f"inclusion_path has more than {MAX_PATH_LENGTH} elements")
    # Presence, not None: a JSON null is not a second way to leave a field out.
    log_id = _hex(log["log_id"], "log_id") if "log_id" in log else None
    return LogEntry(
        leaf_index=_integer(log["leaf_index"], "leaf_index"),
        leaf_hash=_hex(log["leaf_hash"], "leaf_hash"),
        inclusion_path=tuple(_hex(element, "inclusion_path element") for element in path),
        tree_head=_tree_head(log["tree_head"]),
        log_id=log_id,
    )


def _tree_head(value: object) -> TreeHead:
    head = _object(value, "tree_head")
    _check_fields(head, "tree_head", {"tree_size", "root_hash", "timestamp"}, {"signature"})
    signature = _signature(head["signature"]) if "signature" in head else None
    return TreeHead(
        tree_size=_integer(head["tree_size"], "tree_size"),
        root_hash=_hex(head["root_hash"], "root_hash"),
        timestamp=_timestamp(head["timestamp"]),
        signature=signature,
    )


def _signature(value: object) -> Signature:
    signature = _object(value, "signature")
    _check_fields(signature, "signature", {"alg", "value"})
    alg = _string(signature["alg"], "alg")
    # The algorithm is checked first: it says how long the value must be.
    return Signature(alg=alg, value=_hex(signature["value"], "signature", signature_size(alg)))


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
    document = _object(_parse_json(raw, MAX_PUBLIC_KEY_SIZE), "public key")
    if document.get("format") != PUBLIC_KEY_FORMAT:
        raise InvalidProofError("format is not seal-public-key")
    if _integer(document.get("version"), "version") != PUBLIC_KEY_VERSION:
        raise UnsupportedVersionError("this public key version is not supported")
    _check_fields(document, "public key", {"format", "version", "alg", "public_key", "log_id"})
    alg = _string(document["alg"], "alg")
    if alg not in SIGNATURE_ALGORITHMS:
        raise InvalidProofError("unknown signature algorithm")
    size = SIGNATURE_ALGORITHMS[alg][0]
    key = PublicKey(alg=alg, key=_hex(document["public_key"], "public_key", size))
    if not hmac.compare_digest(_hex(document["log_id"], "log_id"), key.log_id):
        raise InvalidProofError("log_id does not match the public key")
    return key


def _parse_json(raw: bytes, limit: int = MAX_PROOF_SIZE) -> object:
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


def _object_without_duplicates(pairs: list[tuple[str, object]]) -> _Object:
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


def _check_fields(
    value: _Object, name: str, expected: set[str], optional: frozenset[str] | set[str] = frozenset()
) -> None:
    unexpected = value.keys() - expected - optional
    if early := sorted(unexpected & _NOT_VERIFIABLE_YET):
        raise InvalidProofError(f"{', '.join(early)} in {name} cannot be verified yet")
    if unexpected:
        raise InvalidProofError(f"unknown field in {name}")
    if missing := sorted(expected - value.keys()):
        raise InvalidProofError(f"missing field in {name}: {', '.join(missing)}")


def _object(value: object, name: str) -> _Object:
    if not isinstance(value, dict):
        raise InvalidProofError(f"{name} must be an object")
    return value


def _string(value: object, name: str) -> str:
    if not isinstance(value, str):
        raise InvalidProofError(f"{name} must be a string")
    return value


def _integer(value: object, name: str) -> int:
    # bool is a subclass of int in Python, but true is not a number in JSON.
    if not isinstance(value, int) or isinstance(value, bool):
        raise InvalidProofError(f"{name} must be an integer")
    return value


def _hex(value: object, name: str, size: int = 32) -> bytes:
    text = _string(value, name)
    if len(text) != 2 * size or not _HEX.fullmatch(text):
        raise InvalidProofError(f"{name} must be {2 * size} lowercase hexadecimal digits")
    return bytes.fromhex(text)


def _timestamp(value: object) -> datetime:
    text = _string(value, "timestamp")
    if not _TIMESTAMP.fullmatch(text):
        raise InvalidProofError("timestamp must look like 2026-12-12T09:30:00Z")
    try:
        return datetime.fromisoformat(text)
    except ValueError:
        raise InvalidProofError("timestamp is not a real date") from None
