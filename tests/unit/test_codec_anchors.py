# SPDX-License-Identifier: AGPL-3.0-or-later
"""Anchors in a proof file: strict to read, and refused by verify until it can check them."""

import base64
import json
from collections.abc import Callable
from dataclasses import replace
from typing import Any

import pytest

from seal.core.anchor import (
    BLOCK_HEADER_SIZE,
    MAX_ANCHOR_SIZE,
    OpenTimestampsAnchor,
    Rfc3161Anchor,
)
from seal.core.codec import MAX_PROOF_SIZE, decode_proof, encode_proof
from seal.core.errors import InvalidProofError
from seal.core.proof import MAX_PATH_LENGTH, Proof, Signature
from seal.core.sealing import verify_proof
from seal.core.signature import Signer, TrustedKey, sign_head

Document = dict[str, Any]
OTS, TOKEN, HEADER = b"\x00ots", b"0\x03token", bytes(range(80))
PENDING = OpenTimestampsAnchor(ots=OTS)
CONFIRMED = OpenTimestampsAnchor(ots=OTS, block_header=HEADER)
STAMPED = Rfc3161Anchor(tsa="freetsa.org", token=TOKEN)


def b64(value: bytes) -> str:
    return base64.b64encode(value).decode()


@pytest.fixture
def anchored(document: Document) -> Document:
    """A confirmed and a stamped anchor, written by hand."""
    document["anchors"] = [
        {
            "type": "opentimestamps",
            "status": "confirmed",
            "ots": b64(OTS),
            "block_header": HEADER.hex(),
        },
        {"type": "rfc3161", "tsa": "freetsa.org", "token": b64(TOKEN)},
    ]
    return document


def refuse(document: Document, match: str) -> None:
    with pytest.raises(InvalidProofError, match=match):
        decode_proof(json.dumps(document).encode())


def test_anchors_are_written_canonically_and_read_back(proof: Proof, anchored: Document) -> None:
    with_anchors = replace(proof, anchors=(CONFIRMED, STAMPED))
    canonical = json.dumps(anchored, sort_keys=True, separators=(",", ":")).encode()

    assert encode_proof(with_anchors) == canonical
    assert decode_proof(canonical) == with_anchors


@pytest.mark.parametrize("anchors", [(PENDING,), (CONFIRMED,), (STAMPED,), (PENDING, STAMPED)])
def test_round_trip(proof: Proof, anchors: tuple[Any, ...]) -> None:
    with_anchors = replace(proof, anchors=anchors)

    assert decode_proof(encode_proof(with_anchors)) == with_anchors


def test_a_proof_without_anchors_is_written_as_before(proof: Proof) -> None:
    assert b"anchors" not in encode_proof(proof)


@pytest.mark.parametrize("value", [None, {}, "x", 1, True, [], [None], ["x"], [[]]])
def test_anchors_must_be_a_list_of_objects_that_is_not_empty(
    document: Document, value: object
) -> None:
    document["anchors"] = value

    refuse(document, "anchor")


@pytest.mark.parametrize("order", [(1, 0), (0, 0), (1, 1), (0, 1, 1)])
def test_there_is_one_anchor_of_each_type_in_a_fixed_order(
    anchored: Document, order: tuple[int, ...]
) -> None:
    anchored["anchors"] = [anchored["anchors"][index] for index in order]

    refuse(anchored, "anchors")


def test_the_number_of_anchors_is_checked_before_they_are_read(anchored: Document) -> None:
    anchored["anchors"] = [None] * 1000

    refuse(anchored, "more than 2")


@pytest.mark.parametrize("name", ["type", "status", "ots", "block_header"])
def test_a_missing_opentimestamps_field_is_rejected(anchored: Document, name: str) -> None:
    del anchored["anchors"][0][name]

    refuse(anchored, "anchor|status|block_header")


@pytest.mark.parametrize("name", ["type", "tsa", "token"])
def test_a_missing_rfc3161_field_is_rejected(anchored: Document, name: str) -> None:
    del anchored["anchors"][1][name]

    refuse(anchored, "anchor|field")


@pytest.mark.parametrize("index", [0, 1])
def test_an_unknown_field_is_rejected(anchored: Document, index: int) -> None:
    anchored["anchors"][index]["note"] = "x"

    refuse(anchored, "unknown field")


@pytest.mark.parametrize("bad", ["ots", "RFC3161", "", None, 1, []])
def test_an_unknown_type_is_rejected(anchored: Document, bad: object) -> None:
    anchored["anchors"][0]["type"] = bad

    refuse(anchored, "type")


@pytest.mark.parametrize("bad", ["Confirmed", "done", "", None, 1])
def test_an_unknown_status_is_rejected(anchored: Document, bad: object) -> None:
    anchored["anchors"][0]["status"] = bad

    refuse(anchored, "status")


def test_a_pending_anchor_has_no_block_header(anchored: Document) -> None:
    """The status and the header say the same thing: they must not contradict each other."""
    anchored["anchors"][0]["status"] = "pending"

    refuse(anchored, "unknown field")


@pytest.mark.parametrize("bad", ["ab" * 79, "ab" * 81, "AB" * 80, "", None])
def test_a_block_header_is_80_bytes(anchored: Document, bad: object) -> None:
    anchored["anchors"][0]["block_header"] = bad

    refuse(anchored, "block_header")


@pytest.mark.parametrize(("index", "name"), [(0, "ots"), (1, "token")])
@pytest.mark.parametrize(
    "bad",
    [
        "",
        "AA",  # no padding
        "AB==",  # bits after the last byte: a second spelling of AA==
        "AA==\n",
        " AA==",
        "A-_=",  # the URL-safe alphabet
        "AA==AA==",
        "é===",
        "A" * 4 * (MAX_ANCHOR_SIZE // 3 + 2),
        None,
        1,
    ],
)
def test_base64_has_a_single_spelling_and_a_bounded_size(
    anchored: Document, index: int, name: str, bad: object
) -> None:
    anchored["anchors"][index][name] = bad

    refuse(anchored, name)


@pytest.mark.parametrize(
    "bad",
    [
        "",
        "FreeTSA.org",
        "free tsa",
        "https://freetsa.org",
        "a/b",
        "é.org",
        "a" * 254,
        "a\n",
        None,
        1,
    ],
)
def test_a_tsa_is_a_bounded_lowercase_host_name(anchored: Document, bad: object) -> None:
    anchored["anchors"][1]["tsa"] = bad

    refuse(anchored, "tsa")


@pytest.mark.parametrize(
    "build",
    [
        lambda: OpenTimestampsAnchor(ots=b""),
        lambda: OpenTimestampsAnchor(ots=bytes(MAX_ANCHOR_SIZE + 1)),
        lambda: OpenTimestampsAnchor(ots=OTS, block_header=bytes(BLOCK_HEADER_SIZE - 1)),
        lambda: Rfc3161Anchor(tsa="freetsa.org", token=b""),
        lambda: Rfc3161Anchor(tsa="freetsa.org", token=bytes(MAX_ANCHOR_SIZE + 1)),
        lambda: Rfc3161Anchor(tsa="Free TSA", token=TOKEN),
    ],
)
def test_a_malformed_anchor_cannot_be_built(build: Callable[[], object]) -> None:
    with pytest.raises(InvalidProofError):
        build()


@pytest.mark.parametrize("anchors", [(STAMPED, PENDING), (PENDING, CONFIRMED)])
def test_a_proof_cannot_hold_what_its_file_could_not(
    proof: Proof, anchors: tuple[Any, ...]
) -> None:
    with pytest.raises(InvalidProofError, match="anchors"):
        replace(proof, anchors=anchors)


def test_the_content_of_an_anchor_stays_out_of_a_repr(proof: Proof) -> None:
    shown = repr(replace(proof, anchors=(PENDING, STAMPED)))

    assert repr(OTS) not in shown
    assert repr(TOKEN) not in shown


def test_an_oversized_value_is_refused_before_it_is_decoded(
    anchored: Document, monkeypatch: pytest.MonkeyPatch
) -> None:
    anchored["anchors"][0]["ots"] = "A" * 4 * (MAX_ANCHOR_SIZE // 3 + 2)
    raw = json.dumps(anchored).encode()
    monkeypatch.setattr(base64, "b64decode", lambda *_, **__: pytest.fail("decoded"))

    with pytest.raises(InvalidProofError, match="too large"):
        decode_proof(raw)


def test_the_largest_proof_fits_in_the_size_limit(proof: Proof) -> None:
    signature = Signature(alg="slh-dsa-sha2-128s", value=bytes(7856))
    log = replace(
        proof.log,
        log_id=bytes(32),
        inclusion_path=(bytes(32),) * MAX_PATH_LENGTH,
        tree_head=replace(proof.log.tree_head, signature=signature),
    )
    ots = OpenTimestampsAnchor(ots=bytes(MAX_ANCHOR_SIZE), block_header=HEADER)
    token = Rfc3161Anchor(tsa="a" * 253, token=bytes(MAX_ANCHOR_SIZE))
    raw = encode_proof(replace(proof, log=log, anchors=(ots, token)))

    assert len(raw) < MAX_PROOF_SIZE // 2
    decode_proof(raw)


@pytest.mark.parametrize("anchors", [(PENDING,), (CONFIRMED,), (STAMPED,), (PENDING, STAMPED)])
def test_verify_refuses_anchors_until_it_can_check_them(
    proof: Proof, anchors: tuple[Any, ...]
) -> None:
    """Without this, a forged anchor would pass as verified."""
    verify_proof(proof, proof.subject.digests)

    with pytest.raises(InvalidProofError, match="anchors cannot be verified yet"):
        verify_proof(replace(proof, anchors=anchors), proof.subject.digests)


@pytest.mark.parametrize("with_head", [False, True])
@pytest.mark.parametrize("anchor", [PENDING, CONFIRMED, STAMPED])
def test_a_trusted_key_does_not_excuse_anchors(
    proof: Proof,
    signer: Signer,
    trust: Callable[[Signer], TrustedKey],
    anchor: Any,  # noqa: ANN401
    with_head: bool,
) -> None:
    head = sign_head(signer, proof.log.tree_head)
    log = replace(proof.log, log_id=signer.public_key.log_id, tree_head=head)
    signed = replace(proof, log=log)
    trusted_head = head if with_head else None
    verify_proof(signed, proof.subject.digests, trusted_head, trust(signer))

    with pytest.raises(InvalidProofError, match="anchors cannot be verified yet"):
        verify_proof(
            replace(signed, anchors=(anchor,)), proof.subject.digests, trusted_head, trust(signer)
        )


def test_a_trusted_head_does_not_excuse_anchors(proof: Proof) -> None:
    head = proof.log.tree_head
    verify_proof(proof, proof.subject.digests, head)

    with pytest.raises(InvalidProofError, match="anchors cannot be verified yet"):
        verify_proof(replace(proof, anchors=(STAMPED,)), proof.subject.digests, head)
