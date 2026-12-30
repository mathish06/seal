# SPDX-License-Identifier: AGPL-3.0-or-later
"""The anchor checks of the standalone verifier, against frozen vectors and a real proof."""

import base64
import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.x509 import load_pem_x509_certificate, load_pem_x509_certificates
from opentimestamps.core.notary import BitcoinBlockHeaderAttestation, PendingAttestation
from opentimestamps.core.op import OpSHA1
from opentimestamps.core.serialize import BytesDeserializationContext, BytesSerializationContext
from opentimestamps.core.timestamp import DetachedTimestampFile
from ots_vectors import ots_file
from verifier_tools import Verifier, key_file, load

import sealverify.bitcoin
import sealverify.check
from seal.core.codec import encode_proof
from sealverify import freetsa
from sealverify.anchors import AnchorDate
from sealverify.bitcoin import check_opentimestamps
from sealverify.errors import InvalidProofError
from sealverify.proof import OtsAnchor, parse_proof
from sealverify.rfc3161 import check_token

REAL = load("anchored_proof.json")
TOKENS = load("rfc3161.json")
OTS = load("opentimestamps.json")
FORMAT = load("anchor_format.json")
CONTENT = bytes.fromhex(REAL["content"])
KEY = key_file(REAL["public_key"])
CONFIRMED = OTS["confirmed"]
CONFIRMED_ANCHOR = OtsAnchor(
    bytes.fromhex(CONFIRMED["ots"]), bytes.fromhex(CONFIRMED["block_header"])
)
CONFIRMED_ROOT = bytes.fromhex(CONFIRMED["root_hash"])
ROOTS = {
    "ca": load_pem_x509_certificates(TOKENS["ca_cert_pem"].encode()),
    "other": load_pem_x509_certificates(TOKENS["other_ca_cert_pem"].encode()),
}


@pytest.fixture
def verifier(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> Verifier:
    return Verifier(tmp_path, capsys)


def real_document() -> dict[str, Any]:
    document: dict[str, Any] = json.loads(REAL["proof"])
    return document


def test_the_real_anchored_proof_is_valid_and_dated(verifier: Verifier) -> None:
    verdict = verifier.check(CONTENT, REAL["proof"].encode(), KEY)

    assert (verdict.code, verdict.err) == (0, "")
    assert f"existed by {REAL['rfc3161_time']}." in verdict.out
    assert f"existed by {REAL['bitcoin_time']}, give or take two hours" in verdict.out
    assert f"in block {REAL['block_hash']}." in verdict.out
    assert "without trusting that key" in verdict.out
    assert "one can be removed from a proof unnoticed" in verdict.out


@pytest.mark.parametrize("kept", [[0], [1], []])
def test_removing_an_anchor_goes_unnoticed_and_the_report_follows(
    verifier: Verifier, kept: list[int]
) -> None:
    """A documented limit: anchors are not signed. Only what is left is reported."""
    document = real_document()
    document["anchors"] = [document["anchors"][index] for index in kept]
    if not kept:
        del document["anchors"]

    verdict = verifier.check(CONTENT, json.dumps(document).encode(), KEY)

    assert verdict.code == 0
    assert ("Time-stamped by" in verdict.out) == (1 in kept)
    assert ("Anchored in Bitcoin" in verdict.out) == (0 in kept)
    assert ("no anchor dates this tree head" in verdict.out) == (not kept)


def flipped(text: str, position: int) -> str:
    """Base64 text with one bit of the decoded byte at `position` inverted."""
    raw = bytearray(base64.b64decode(text))
    raw[position] ^= 1
    return base64.b64encode(bytes(raw)).decode("ascii")


# Version, previous block, Merkle root, time, difficulty, nonce: all under the proof of work.
@pytest.mark.parametrize("position", [0, 4, 36, 68, 72, 76, 79])
def test_one_flipped_bit_of_the_block_header_is_refused(verifier: Verifier, position: int) -> None:
    document = real_document()
    header = bytearray.fromhex(document["anchors"][0]["block_header"])
    header[position] ^= 1
    document["anchors"][0]["block_header"] = header.hex()

    verdict = verifier.check(CONTENT, json.dumps(document).encode(), KEY)

    assert (verdict.code, verdict.out) == (2, "")


# The magic bytes, the digest and a step of the path of the .ots file; the start and the
# signature of the token.
@pytest.mark.parametrize(
    ("anchor", "field", "position"),
    [(0, "ots", 1), (0, "ots", 40), (0, "ots", 100), (1, "token", 1), (1, "token", -1)],
)
def test_damaged_anchor_bytes_refuse_the_proof(
    verifier: Verifier, anchor: int, field: str, position: int
) -> None:
    document = real_document()
    target = document["anchors"][anchor]
    target[field] = flipped(target[field], position)

    verdict = verifier.check(CONTENT, json.dumps(document).encode(), KEY)

    assert (verdict.code, verdict.out) == (2, "")


def test_the_block_height_of_an_anchor_is_not_authenticated(verifier: Verifier) -> None:
    """A documented limit: the height, last bytes of the .ots file, cannot be checked
    without the chain. The verifier neither uses it nor shows it."""
    document = real_document()
    document["anchors"][0]["ots"] = flipped(document["anchors"][0]["ots"], -1)

    verdict = verifier.check(CONTENT, json.dumps(document).encode(), KEY)

    assert verdict.code == 0
    assert f"existed by {REAL['bitcoin_time']}, give or take two hours" in verdict.out


def test_an_anchor_about_another_tree_head_is_refused(verifier: Verifier) -> None:
    document = real_document()
    document["anchors"] = [
        {
            "type": "opentimestamps",
            "status": "confirmed",
            "ots": base64.b64encode(CONFIRMED_ANCHOR.ots).decode(),
            "block_header": CONFIRMED["block_header"],
        }
    ]

    verdict = verifier.check(CONTENT, json.dumps(document).encode(), KEY)

    assert verdict.code == 2
    assert "something else than the root hash" in verdict.err


def test_an_unknown_authority_is_refused(verifier: Verifier) -> None:
    document = real_document()
    document["anchors"][1]["tsa"] = "tsa.example"

    verdict = verifier.check(CONTENT, json.dumps(document).encode(), KEY)

    assert verdict.code == 2
    assert "no trusted root" in verdict.err


def test_the_pinned_root_is_the_documented_one() -> None:
    fingerprint = load_pem_x509_certificate(freetsa.ROOT_PEM).fingerprint(hashes.SHA256())

    assert fingerprint.hex() == ("a6379e7cecc05faa3cbf076013d745e327bbbaa38c0b9af22469d4701d18aabc")


def test_a_genuine_token_gives_its_time() -> None:
    root_hash = bytes.fromhex(TOKENS["root_hash"])

    time = check_token(bytes.fromhex(TOKENS["valid_token"]), root_hash, ROOTS["ca"])

    assert time == datetime.fromisoformat(TOKENS["gen_time"])


@pytest.mark.parametrize("case", TOKENS["invalid"], ids=lambda case: case["reason"])
def test_wrong_tokens_are_refused(case: dict[str, Any]) -> None:
    with pytest.raises(InvalidProofError, match="rfc3161"):
        check_token(
            bytes.fromhex(case["token"]), bytes.fromhex(case["root_hash"]), ROOTS[case["roots"]]
        )


def test_a_refused_request_is_not_a_token() -> None:
    with pytest.raises(InvalidProofError, match="rfc3161"):
        check_token(
            bytes.fromhex(TOKENS["rejected_token"]),
            bytes.fromhex(TOKENS["root_hash"]),
            ROOTS["ca"],
        )


def test_a_confirmed_anchor_gives_the_date_of_its_block() -> None:
    date = check_opentimestamps(CONFIRMED_ANCHOR, CONFIRMED_ROOT)

    assert date == AnchorDate(
        time=datetime.fromisoformat(CONFIRMED["time"]),
        block_hash=bytes.fromhex(CONFIRMED["block_hash"]),
    )


@pytest.mark.parametrize(
    ("root_hash", "ots"),
    [
        (CONFIRMED["root_hash"], CONFIRMED["waiting_ots"]),
        (OTS["pending"]["root_hash"], OTS["pending"]["ots"]),
    ],
)
def test_a_pending_anchor_dates_nothing(root_hash: str, ots: str) -> None:
    date = check_opentimestamps(OtsAnchor(bytes.fromhex(ots), None), bytes.fromhex(root_hash))

    assert date == AnchorDate(time=None)


@pytest.mark.parametrize("header", [None, bytes.fromhex(CONFIRMED["block_header"])])
def test_an_ots_file_about_something_else_is_refused(header: bytes | None) -> None:
    anchor = OtsAnchor(bytes.fromhex(CONFIRMED["ots"]), header)

    with pytest.raises(InvalidProofError, match="something else"):
        check_opentimestamps(anchor, bytes(32))


@pytest.mark.parametrize("ots", [b"", b"junk", bytes.fromhex(CONFIRMED["ots"]) + b"\0"])
def test_a_file_that_is_not_ots_is_refused(ots: bytes) -> None:
    with pytest.raises(InvalidProofError, match="opentimestamps"):
        check_opentimestamps(OtsAnchor(ots, None), CONFIRMED_ROOT)


def test_an_easy_block_is_refused() -> None:
    """The floor is what makes a forged date costly. The header is genuine but from 2009:
    the message must be that of the floor, not that of the date check."""
    anchor = OtsAnchor(CONFIRMED_ANCHOR.ots, bytes.fromhex(OTS["easy_block_header"]))

    with pytest.raises(InvalidProofError, match="below the minimum"):
        check_opentimestamps(anchor, CONFIRMED_ROOT)


def with_bits(bits: int) -> bytes:
    """The real header, claiming another target."""
    header = bytes.fromhex(CONFIRMED["block_header"])
    return header[:72] + bits.to_bytes(4, "little") + header[76:]


@pytest.mark.parametrize("bits", [0, 0x17800001, 0xFF7FFFFF], ids=["zero", "negative", "huge"])
def test_a_senseless_target_is_refused(bits: int) -> None:
    anchor = OtsAnchor(CONFIRMED_ANCHOR.ots, with_bits(bits))

    with pytest.raises(InvalidProofError, match="below the minimum"):
        check_opentimestamps(anchor, CONFIRMED_ROOT)


def test_a_block_dated_before_the_difficulty_existed_is_refused(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """No such header can be mined here: the floor is raised instead."""
    monkeypatch.setattr(sealverify.bitcoin, "_MIN_TIME", datetime(2027, 1, 1, tzinfo=UTC))

    with pytest.raises(InvalidProofError, match="dated before"):
        check_opentimestamps(CONFIRMED_ANCHOR, CONFIRMED_ROOT)


def test_a_block_that_does_not_hold_the_timestamp_is_refused() -> None:
    def build(stamp: Any) -> None:  # noqa: ANN401 (the library is untyped)
        stamp.attestations.add(BitcoinBlockHeaderAttestation(CONFIRMED["height"]))

    anchor = OtsAnchor(
        ots_file(build, hashlib.sha256(CONFIRMED_ROOT).digest()), CONFIRMED_ANCHOR.block_header
    )

    with pytest.raises(InvalidProofError, match="does not lead"):
        check_opentimestamps(anchor, CONFIRMED_ROOT)


def test_only_a_bitcoin_attestation_confirms_a_block() -> None:
    """The real path to the Merkle root, its Bitcoin attestation replaced by a pending one:
    it proves no inclusion in a block."""
    file = DetachedTimestampFile.deserialize(BytesDeserializationContext(CONFIRMED_ANCHOR.ots))

    def replace(stamp: Any) -> None:  # noqa: ANN401 (the library is untyped)
        if any(isinstance(a, BitcoinBlockHeaderAttestation) for a in stamp.attestations):
            stamp.attestations.clear()
            stamp.attestations.add(PendingAttestation("https://calendar.example"))
        for child in stamp.ops.values():
            replace(child)

    replace(file.timestamp)
    context = BytesSerializationContext()
    file.serialize(context)
    anchor = OtsAnchor(bytes(context.getbytes()), CONFIRMED_ANCHOR.block_header)

    with pytest.raises(InvalidProofError, match="does not lead"):
        check_opentimestamps(anchor, CONFIRMED_ROOT)


def test_an_ots_file_of_another_hash_operation_is_refused(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The library reads no other 32-byte operation today, so what it returns is made up:
    the check must not rest on the length of the digests alone."""
    other = SimpleNamespace(
        file_hash_op=OpSHA1(),
        file_digest=hashlib.sha256(CONFIRMED_ROOT).digest(),
        timestamp=None,
    )
    monkeypatch.setattr(DetachedTimestampFile, "deserialize", lambda _: other)

    with pytest.raises(InvalidProofError, match="something else"):
        check_opentimestamps(OtsAnchor(b"file", None), CONFIRMED_ROOT)


def pending_anchor(root_hash: bytes) -> dict[str, str]:
    def build(stamp: Any) -> None:  # noqa: ANN401 (the library is untyped)
        stamp.attestations.add(PendingAttestation("https://calendar.example"))

    ots = ots_file(build, hashlib.sha256(root_hash).digest())
    return {"type": "opentimestamps", "status": "pending", "ots": base64.b64encode(ots).decode()}


@pytest.mark.parametrize(
    ("dated", "said"),
    [(False, "guarantees neither the origin"), (True, "its date rests on its anchors")],
)
def test_the_report_of_an_unsigned_proof_follows_its_anchors(
    verifier: Verifier,
    proof: Any,  # noqa: ANN401
    monkeypatch: pytest.MonkeyPatch,
    dated: bool,
    said: str,
) -> None:
    document = json.loads(encode_proof(proof))
    document["anchors"] = [pending_anchor(proof.log.tree_head.root_hash)]
    if dated:
        date = AnchorDate(time=datetime(2026, 12, 29, tzinfo=UTC), authority="freetsa.org")
        monkeypatch.setattr(sealverify.check, "check_anchor", lambda *_: date)

    verdict = verifier.check(
        b"hello world", json.dumps(document).encode(), None, "--allow-unsigned"
    )

    assert verdict.code == 0, verdict.err
    assert said in verdict.out
    assert ("dates nothing yet" in verdict.out) == (not dated)


@pytest.mark.parametrize("case", FORMAT["valid"], ids=lambda case: case["name"])
def test_well_formed_anchors_are_read(case: dict[str, Any]) -> None:
    assert parse_proof(case["proof"].encode()).anchors


@pytest.mark.parametrize("case", FORMAT["invalid"], ids=lambda case: case["name"])
def test_malformed_anchors_are_refused(case: dict[str, Any]) -> None:
    with pytest.raises(InvalidProofError):
        parse_proof(case["proof"].encode())
