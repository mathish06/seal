# SPDX-License-Identifier: AGPL-3.0-or-later
"""One changed bit in any field refuses the proof; the trust rules are those of seal verify."""

import copy
import json
from pathlib import Path
from typing import Any

import pytest
from verifier_tools import Verifier, as_document, signed_proof

from seal.core.codec import encode_proof, encode_public_key
from seal.signers.slh_dsa import SlhDsaSigner

CONTENT = b"hello world"
# Every value of a signed proof; filename is the only one that nothing authenticates.
FIELDS = [
    "format",
    "version",
    "subject.size",
    "subject.salt",
    "subject.digests.sha256",
    "subject.digests.blake3",
    "log.log_id",
    "log.leaf_index",
    "log.leaf_hash",
    "log.inclusion_path.0",
    "log.inclusion_path.2",
    "log.tree_head.tree_size",
    "log.tree_head.root_hash",
    "log.tree_head.timestamp",
    "log.tree_head.signature.alg",
    "log.tree_head.signature.value",
]


@pytest.fixture(scope="module")
def signer() -> SlhDsaSigner:
    return SlhDsaSigner.generate()


@pytest.fixture(scope="module")
def document(signer: SlhDsaSigner) -> dict[str, Any]:
    return as_document(signed_proof(CONTENT, signer, index=4, size=7))


@pytest.fixture
def verifier(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> Verifier:
    return Verifier(tmp_path, capsys)


@pytest.fixture
def key(signer: SlhDsaSigner) -> bytes:
    return encode_public_key(signer.public_key)


def flipped(value: int | str) -> int | str:
    """The value with one bit inverted. In hexadecimal, a bit of the bytes it spells: the
    result is well formed, so only the cryptographic check can refuse it."""
    if isinstance(value, int):
        return value ^ 1
    if len(value) >= 64 and set(value) <= set("0123456789abcdef"):
        return f"{int(value[0], 16) ^ 1:x}{value[1:]}"
    return chr(ord(value[0]) ^ 1) + value[1:]


def altered(document: dict[str, Any], field: str) -> dict[str, Any]:
    changed = copy.deepcopy(document)
    *parents, last = [int(part) if part.isdigit() else part for part in field.split(".")]
    target: Any = changed
    for part in parents:
        target = target[part]
    target[last] = flipped(target[last])
    return changed


def test_the_unaltered_proof_is_valid(
    verifier: Verifier, document: dict[str, Any], key: bytes
) -> None:
    verdict = verifier.check(CONTENT, json.dumps(document).encode(), key)

    assert (verdict.code, verdict.err) == (0, "")
    assert "Entry 4 of the 7 entries" in verdict.out


@pytest.mark.parametrize("field", FIELDS)
def test_one_flipped_bit_refuses_the_proof(
    verifier: Verifier, document: dict[str, Any], key: bytes, field: str
) -> None:
    verdict = verifier.check(CONTENT, json.dumps(altered(document, field)).encode(), key)

    assert verdict.code in (1, 2)
    assert verdict.out == ""


def test_a_changed_filename_is_accepted_and_said_not_authenticated(
    verifier: Verifier, document: dict[str, Any], key: bytes
) -> None:
    changed = altered(document, "subject.filename")

    verdict = verifier.check(CONTENT, json.dumps(changed).encode(), key)

    assert verdict.code == 0
    assert 'Not authenticated: filename "qiece.pdf"' in verdict.out


def test_one_flipped_bit_in_the_file_is_an_alteration(
    verifier: Verifier, document: dict[str, Any], key: bytes
) -> None:
    content = bytes([CONTENT[0] ^ 1]) + CONTENT[1:]

    verdict = verifier.check(content, json.dumps(document).encode(), key)

    assert verdict.code == 1
    assert verdict.err.startswith("ALTERED")


def test_a_signed_proof_needs_the_key(verifier: Verifier, document: dict[str, Any]) -> None:
    proof = json.dumps(document).encode()

    for extra in ((), ("--allow-unsigned",)):
        verdict = verifier.check(CONTENT, proof, None, *extra)
        assert verdict.code == 2
        assert "--key" in verdict.err


def test_the_key_of_another_log_is_refused(verifier: Verifier, document: dict[str, Any]) -> None:
    other = encode_public_key(SlhDsaSigner.generate().public_key)

    verdict = verifier.check(CONTENT, json.dumps(document).encode(), other)

    assert verdict.code == 2
    assert "another log" in verdict.err


def unsigned(document: dict[str, Any]) -> dict[str, Any]:
    changed = copy.deepcopy(document)
    del changed["log"]["log_id"]
    del changed["log"]["tree_head"]["signature"]
    return changed


def test_a_larger_unsigned_log_is_refused(verifier: Verifier, document: dict[str, Any]) -> None:
    proof = json.dumps(unsigned(document)).encode()

    verdict = verifier.check(CONTENT, proof, None, "--allow-unsigned")

    assert verdict.code == 2
    assert "larger log" in verdict.err


def test_an_unsigned_proof_is_refused_by_default(
    verifier: Verifier,
    proof: Any,  # noqa: ANN401 (the fixture of conftest)
) -> None:
    verdict = verifier.check(CONTENT, encode_proof(proof))

    assert verdict.code == 2
    assert "--allow-unsigned" in verdict.err


def test_a_key_cannot_vouch_for_an_unsigned_proof(
    verifier: Verifier,
    proof: Any,  # noqa: ANN401
    key: bytes,
) -> None:
    verdict = verifier.check(CONTENT, encode_proof(proof), key, "--allow-unsigned")

    assert verdict.code == 2
    assert "not signed" in verdict.err
