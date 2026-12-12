# SPDX-License-Identifier: AGPL-3.0-or-later
"""Proof files: canonical when written, any valid JSON when read, strict on content."""

import copy
import json
from collections.abc import Callable
from typing import Any

import pytest

from seal.core.codec import MAX_PROOF_SIZE, decode_proof, encode_proof
from seal.core.errors import InvalidProofError, UnsupportedVersionError
from seal.core.proof import Proof

Document = dict[str, Any]
OBJECTS: list[tuple[str, ...]] = [
    (),
    ("subject",),
    ("subject", "digests"),
    ("log",),
    ("log", "tree_head"),
]
FIELDS = [
    *[((), name) for name in ("format", "version", "subject", "log")],
    *[(("subject",), name) for name in ("filename", "size", "salt", "digests")],
    *[(("subject", "digests"), name) for name in ("sha256", "blake3")],
    *[(("log",), name) for name in ("leaf_index", "leaf_hash", "inclusion_path", "tree_head")],
    *[(("log", "tree_head"), name) for name in ("tree_size", "root_hash", "timestamp")],
]
HEX_FIELDS = [
    (("subject",), "salt"),
    (("subject", "digests"), "sha256"),
    (("subject", "digests"), "blake3"),
    (("log",), "leaf_hash"),
    (("log", "tree_head"), "root_hash"),
]
INTEGER_FIELDS = [
    (("subject",), "size"),
    (("log",), "leaf_index"),
    (("log", "tree_head"), "tree_size"),
]


def at(document: Document, path: tuple[str, ...]) -> Document:
    for name in path:
        document = document[name]
    return document


def dump(document: object) -> bytes:
    return json.dumps(document).encode()


def reversed_keys(value: object) -> object:
    if isinstance(value, dict):
        return {key: reversed_keys(value[key]) for key in reversed(value)}
    return value


def test_writing_is_canonical(proof: Proof, document: Document) -> None:
    # For ASCII keys and integers, RFC 8785 is: sorted keys, no whitespace, raw UTF-8.
    expected = json.dumps(document, sort_keys=True, separators=(",", ":"), ensure_ascii=False)

    assert encode_proof(proof) == expected.encode()


def test_round_trip(proof: Proof) -> None:
    assert decode_proof(encode_proof(proof)) == proof


@pytest.mark.parametrize(
    "rewrite",
    [
        lambda document: json.dumps(document, indent=4),
        lambda document: "\r\n\t " + json.dumps(document, indent="\t") + "\n\n",
        lambda document: json.dumps(reversed_keys(document)),
        lambda document: json.dumps(document).replace("piece", "\\u0070iece"),
        lambda document: json.dumps(document).replace('"salt"', '"\\u0073alt"'),
    ],
    ids=["indented", "whitespace", "key-order", "escaped-value", "escaped-key"],
)
def test_reading_accepts_any_json_layout(
    proof: Proof, document: Document, rewrite: Callable[[Document], str]
) -> None:
    raw = rewrite(document).encode()

    assert raw != encode_proof(proof)
    assert decode_proof(raw) == proof


@pytest.mark.parametrize(("path", "name"), FIELDS)
def test_missing_field_is_rejected(document: Document, path: tuple[str, ...], name: str) -> None:
    del at(document, path)[name]

    with pytest.raises(InvalidProofError):
        decode_proof(dump(document))


@pytest.mark.parametrize("path", OBJECTS)
def test_unknown_field_is_rejected(document: Document, path: tuple[str, ...]) -> None:
    at(document, path)["note"] = "x"

    with pytest.raises(InvalidProofError, match="unknown field"):
        decode_proof(dump(document))


@pytest.mark.parametrize(("path", "name"), FIELDS)
def test_duplicate_key_is_rejected(document: Document, path: tuple[str, ...], name: str) -> None:
    """Parsers disagree on which duplicate wins, so two tools could read two proofs."""
    marked = copy.deepcopy(document)
    at(marked, path)["DUPLICATE"] = at(marked, path)[name]
    raw = json.dumps(marked)

    for key in (name, f"\\u{ord(name[0]):04x}{name[1:]}"):
        with pytest.raises(InvalidProofError, match="duplicate"):
            decode_proof(raw.replace("DUPLICATE", key).encode())


@pytest.mark.parametrize(("path", "name"), FIELDS)
@pytest.mark.parametrize("value", [None, True, 1.0, "x", [], {}, [1], -1])
def test_wrong_type_is_rejected(
    document: Document, path: tuple[str, ...], name: str, value: object
) -> None:
    if (name, value) in (("filename", "x"), ("inclusion_path", [])):
        pytest.skip("valid value for this field")
    at(document, path)[name] = value

    with pytest.raises((InvalidProofError, UnsupportedVersionError)):
        decode_proof(dump(document))


@pytest.mark.parametrize(("path", "name"), HEX_FIELDS)
def test_hex_must_be_64_lowercase_digits(
    document: Document, path: tuple[str, ...], name: str
) -> None:
    good = "ab" * 32
    for bad in (
        good[:-1],
        good[:-2],
        good + "ab",
        good.upper(),
        "g" * 64,
        " " + good[1:],
        "٣" * 64,
    ):
        at(document, path)[name] = bad
        with pytest.raises(InvalidProofError, match=name):
            decode_proof(dump(document))


@pytest.mark.parametrize(("path", "name"), INTEGER_FIELDS)
@pytest.mark.parametrize(
    "literal", ["1.0", "1e0", "-0", "-1", "true", '"1"', "9007199254740992", "9" * 5000]
)
def test_integers_are_plain_and_bounded(
    document: Document, path: tuple[str, ...], name: str, literal: str
) -> None:
    at(document, path)[name] = "LITERAL"

    with pytest.raises(InvalidProofError):
        decode_proof(dump(document).replace(b'"LITERAL"', literal.encode()))


@pytest.mark.parametrize(
    "timestamp",
    [
        "2026-12-12T09:30:00",
        "2026-12-12T09:30:00+00:00",
        "2026-12-12 09:30:00Z",
        "2026-12-12T09:30:00.5Z",
        "2026-12-12T09:30:00z",
        "2026-02-30T09:30:00Z",
        "2026-12-12T25:30:00Z",
        "2026-12-12T24:00:00Z",
        "2016-12-31T23:59:60Z",  # a real leap second, refused on purpose
        "0000-01-01T00:00:00Z",
        "2026-12-12T09:30:00Z\n",
        "٢٠٢٦-12-12T09:30:00Z",
    ],
)
def test_timestamp_has_a_single_spelling(document: Document, timestamp: str) -> None:
    document["log"]["tree_head"]["timestamp"] = timestamp

    with pytest.raises(InvalidProofError, match="timestamp"):
        decode_proof(dump(document))


def test_path_elements_are_checked_and_bounded(document: Document) -> None:
    document["log"]["inclusion_path"] = ["ab" * 32] * 64
    assert len(decode_proof(dump(document)).log.inclusion_path) == 64

    for bad in (["ab" * 32] * 65, ["ab" * 31], [1], [None], "ab" * 32):
        document["log"]["inclusion_path"] = bad
        with pytest.raises(InvalidProofError, match="inclusion_path"):
            decode_proof(dump(document))


@pytest.mark.parametrize("version", [0, 2, 999])
def test_unknown_version_is_refused_before_anything_else(version: int) -> None:
    with pytest.raises(UnsupportedVersionError):
        decode_proof(dump({"format": "seal-proof", "version": version, "brand_new": {}}))


def test_a_later_version_may_use_negative_integers() -> None:
    """The rules of version 1 must not turn "unsupported" into "invalid"."""
    with pytest.raises(UnsupportedVersionError):
        decode_proof(b'{"format": "seal-proof", "version": 2, "offset": -5}')


def test_other_formats_are_refused(document: Document) -> None:
    document["format"] = "other-proof"

    with pytest.raises(InvalidProofError, match="format"):
        decode_proof(dump(document))


@pytest.mark.parametrize(
    ("path", "name", "value"),
    [
        ((), "anchors", []),
        (("log",), "log_id", "ab" * 32),
        (("log", "tree_head"), "signature", {"alg": "slh-dsa-sha2-128s", "value": "ab"}),
    ],
)
def test_elements_of_later_milestones_are_refused(
    document: Document, path: tuple[str, ...], name: str, value: object
) -> None:
    """Accepting what cannot be checked yet would overstate what VALID means."""
    at(document, path)[name] = value

    with pytest.raises(InvalidProofError, match=f"{name}.*cannot be verified"):
        decode_proof(dump(document))


@pytest.mark.parametrize(
    "raw",
    [
        b"",
        b"{",
        b"{} {}",
        b"\xff",
        b"\xef\xbb\xbf{}",
        "{}".encode("utf-16"),
        b"NaN",
        b'{"version": Infinity}',
        b"[" * 100_000,
        b'{"a":' * 50_000,
        b"null",
        b"[]",
        b'"seal-proof"',
        b"1",
    ],
    ids=range(14),
)
def test_hostile_or_foreign_input_is_rejected(raw: bytes) -> None:
    with pytest.raises(InvalidProofError):
        decode_proof(raw)


def test_input_size_is_bounded(document: Document) -> None:
    raw = dump(document)

    decode_proof(raw.ljust(MAX_PROOF_SIZE))
    with pytest.raises(InvalidProofError, match="too large"):
        decode_proof(raw.ljust(MAX_PROOF_SIZE + 1))


def test_errors_do_not_reveal_the_salt(document: Document) -> None:
    salt = document["subject"]["salt"]
    broken = [dump(document)[:-1], dump(document).replace(b'"salt": "', b'"salt": "0')]

    for raw in broken:
        with pytest.raises(InvalidProofError) as caught:
            decode_proof(raw)
        assert salt not in str(caught.value)
