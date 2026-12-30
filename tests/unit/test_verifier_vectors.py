# SPDX-License-Identifier: AGPL-3.0-or-later
"""The standalone verifier against the frozen vectors, which no implementation wrote."""

from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest
from verifier_tools import Verifier, key_file, load

from seal.core.signature import PublicKey
from sealverify.check import check_file, check_proof
from sealverify.errors import FileMismatchError, InvalidProofError, VerifierError
from sealverify.files import hash_file
from sealverify.merkle import leaf_hash, verify_inclusion
from sealverify.proof import parse_proof
from sealverify.signature import head_message, log_id

Case = dict[str, Any]
CODES = {None: 0, "invalid_proof": 2, "unsupported_version": 2, "file_mismatch": 1}
VERDICTS = {
    None: "VALID",
    "invalid_proof": "INVALID PROOF",
    "unsupported_version": "version is not supported",
    "file_mismatch": "ALTERED",
}


def name_of(case: Case) -> str:
    return str(
        case.get("name")
        or case.get("reason")
        or f"{case.get('leaf_index')}/{case.get('tree_size')}"
    )


@pytest.fixture
def verifier(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> Verifier:
    return Verifier(tmp_path, capsys)


@pytest.mark.parametrize("case", load("digests.json")["cases"], ids=name_of)
def test_digests(case: Case, tmp_path: Path) -> None:
    path = tmp_path / "file"
    path.write_bytes(bytes.fromhex(case["content_pattern"]) * case["repeat"])

    digests = hash_file(path, bytes.fromhex(case["salt"]))

    assert (digests.size, digests.sha256.hex()) == (case["size"], case["sha256"])
    assert digests.blake3.hex() == case["blake3"]
    assert leaf_hash(digests.sha256 + digests.blake3).hex() == case["leaf_hash"]


def check_inclusion(case: Case) -> None:
    verify_inclusion(
        bytes.fromhex(case["leaf_hash"]),
        case["leaf_index"],
        case["tree_size"],
        [bytes.fromhex(element) for element in case["inclusion_path"]],
        bytes.fromhex(case["root_hash"]),
    )


@pytest.mark.parametrize("case", load("merkle.json")["valid_inclusion"], ids=name_of)
def test_valid_inclusion(case: Case) -> None:
    check_inclusion(case)


@pytest.mark.parametrize("case", load("merkle.json")["invalid_inclusion"], ids=name_of)
def test_invalid_inclusion(case: Case) -> None:
    with pytest.raises(InvalidProofError):
        check_inclusion(case)


@pytest.mark.parametrize("case", load("proofs_valid.json")["cases"], ids=name_of)
def test_valid_proofs(case: Case, verifier: Verifier) -> None:
    content, proof = bytes.fromhex(case["content"]), case["proof"].encode()

    verdict = verifier.check(content, proof, None, "--allow-unsigned")

    assert (verdict.code, verdict.err) == (0, "")
    assert verdict.out.startswith("VALID")


@pytest.mark.parametrize("case", load("proofs_invalid.json")["cases"], ids=name_of)
def test_invalid_proofs(case: Case, verifier: Verifier) -> None:
    content, proof = bytes.fromhex(case["content"]), case["proof"].encode()

    verdict = verifier.check(content, proof, None, "--allow-unsigned")

    assert verdict.code == CODES[case["error"]]
    assert VERDICTS[case["error"]] in verdict.err
    assert verdict.out == ""


@pytest.mark.parametrize("case", load("signed_heads.json")["proofs"], ids=name_of)
def test_signed_proofs(case: Case, verifier: Verifier) -> None:
    key = key_file(load("signed_heads.json")["public_key"])

    verdict = verifier.check(bytes.fromhex(case["content"]), case["proof"].encode(), key)

    assert verdict.code == CODES[case["error"]]
    assert VERDICTS[case["error"]] in verdict.out + verdict.err


def test_log_id_of_the_vectors() -> None:
    vectors = load("signed_heads.json")

    assert log_id(bytes.fromhex(vectors["public_key"])).hex() == vectors["log_id"]


@pytest.mark.parametrize("case", load("signed_heads.json")["valid"])
def test_signed_message_of_the_vectors(case: Case) -> None:
    key = bytes.fromhex(load("signed_heads.json")["public_key"])
    head = case["tree_head"]

    message = head_message(key, head["tree_size"], head["root_hash"], head["timestamp"])

    assert message.decode() == case["message"]
    assert PublicKey(alg="slh-dsa-sha2-128s", key=key).log_id == log_id(key)


@pytest.mark.parametrize("group", load("damaged_proofs.json")["groups"], ids=["anchored", "path"])
def test_the_verdicts_given_to_the_web_page_are_current(group: Case, tmp_path: Path) -> None:
    """web/ is compared with these verdicts: they must stay those of this verifier."""
    path, key = tmp_path / "file", bytes.fromhex(group["public_key"])
    path.write_bytes(bytes.fromhex(group["content"]))
    for case in group["cases"]:
        start, end = case["at"], case["at"] + case["remove"]
        text = group["proof"][:start] + case["insert"] + group["proof"][end:]
        try:
            proof = replace(parse_proof(text.encode()), anchors=())
            check_proof(proof, key, allow_unsigned=False)
            check_file(proof, hash_file(path, proof.subject.salt))
        except (VerifierError, FileMismatchError):
            assert not case["accepted"], case
        else:
            assert case["accepted"], case
