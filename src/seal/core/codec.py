# SPDX-License-Identifier: AGPL-3.0-or-later
"""Proof files: written as canonical JSON (RFC 8785), read from any valid JSON.

A proof file is untrusted input. Layout and key order are free, but anything that two
readers could understand differently is rejected: duplicate keys, unknown fields, and
values with more than one spelling. Error messages name fields, never their content.
"""

import json
import re
from datetime import datetime
from typing import Final

import rfc8785

from seal.core.digests import FileDigests
from seal.core.errors import InvalidProofError, UnsupportedVersionError
from seal.core.proof import LogEntry, Proof, Subject, TreeHead

FORMAT: Final = "seal-proof"
VERSION: Final = 1
MAX_PROOF_SIZE: Final = 256 * 1024

# Every byte string of a version 1 proof is 32 bytes long. Lowercase only: if both cases
# were accepted, a file could be altered without changing the proof it holds.
_HEX_32_BYTES = re.compile(r"[0-9a-f]{64}")
_TIMESTAMP = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")

# Fields of the v1 format that this milestone cannot check. Ignoring them would let a
# forged signature or anchor pass as verified.
_NOT_VERIFIABLE_YET = frozenset({"anchors", "log_id", "signature"})

type _Object = dict[str, object]


def encode_proof(proof: Proof) -> bytes:
    """Serialize a proof to its single canonical representation."""
    subject, log, head = proof.subject, proof.log, proof.log.tree_head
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
            "log": {
                "leaf_index": log.leaf_index,
                "leaf_hash": log.leaf_hash.hex(),
                "inclusion_path": [element.hex() for element in log.inclusion_path],
                "tree_head": {
                    "tree_size": head.tree_size,
                    "root_hash": head.root_hash.hex(),
                    "timestamp": head.timestamp.isoformat().removesuffix("+00:00") + "Z",
                },
            },
        }
    )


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
    _check_fields(log, "log", {"leaf_index", "leaf_hash", "inclusion_path", "tree_head"})
    path = log["inclusion_path"]
    if not isinstance(path, list):
        raise InvalidProofError("inclusion_path must be an array")
    return LogEntry(
        leaf_index=_integer(log["leaf_index"], "leaf_index"),
        leaf_hash=_hex(log["leaf_hash"], "leaf_hash"),
        inclusion_path=tuple(_hex(element, "inclusion_path element") for element in path),
        tree_head=_tree_head(log["tree_head"]),
    )


def _tree_head(value: object) -> TreeHead:
    head = _object(value, "tree_head")
    _check_fields(head, "tree_head", {"tree_size", "root_hash", "timestamp"})
    return TreeHead(
        tree_size=_integer(head["tree_size"], "tree_size"),
        root_hash=_hex(head["root_hash"], "root_hash"),
        timestamp=_timestamp(head["timestamp"]),
    )


def _parse_json(raw: bytes) -> object:
    if len(raw) > MAX_PROOF_SIZE:
        raise InvalidProofError("the proof file is too large")
    try:
        document: object = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_object_without_duplicates,
            parse_int=_parse_integer,
            parse_constant=_reject_constant,
        )
    except (ValueError, RecursionError):
        # "from None": the original error carries the whole document, salt included.
        raise InvalidProofError("the proof file is not valid JSON") from None
    return document


def _object_without_duplicates(pairs: list[tuple[str, object]]) -> _Object:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise InvalidProofError("the proof contains a duplicate key")
    return result


def _parse_integer(literal: str) -> int:
    # A second spelling of zero, which some parsers read as a float. This runs before the
    # version check, so it must not enforce any rule that is specific to version 1.
    if literal == "-0":
        raise InvalidProofError("the proof contains a negative zero")
    return int(literal)


def _reject_constant(_: str) -> object:
    raise InvalidProofError("NaN and Infinity are not valid JSON")


def _check_fields(value: _Object, name: str, expected: set[str]) -> None:
    unexpected = value.keys() - expected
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


def _hex(value: object, name: str) -> bytes:
    text = _string(value, name)
    if not _HEX_32_BYTES.fullmatch(text):
        raise InvalidProofError(f"{name} must be 64 lowercase hexadecimal digits")
    return bytes.fromhex(text)


def _timestamp(value: object) -> datetime:
    text = _string(value, "timestamp")
    if not _TIMESTAMP.fullmatch(text):
        raise InvalidProofError("timestamp must look like 2026-12-12T09:30:00Z")
    try:
        return datetime.fromisoformat(text)
    except ValueError:
        raise InvalidProofError("timestamp is not a real date") from None
