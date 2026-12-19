# SPDX-License-Identifier: AGPL-3.0-or-later
"""Frozen test vectors, meant to be shared with other implementations.

They were generated without the seal package. If one of these tests fails, the code is
wrong, not the vector: changing a vector means releasing a new proof version.
"""

import json
from pathlib import Path
from typing import Any

import pytest

from seal.core.codec import decode_proof, encode_proof
from seal.core.digests import hash_chunks
from seal.core.errors import FileMismatchError, InvalidProofError, UnsupportedVersionError
from seal.core.merkle import (
    consistency_path,
    inclusion_path,
    leaf_hash,
    merkle_root,
    verify_consistency,
    verify_inclusion,
)
from seal.core.sealing import verify_proof

VECTORS = Path(__file__).parents[1] / "vectors"
ERRORS = {
    "invalid_proof": InvalidProofError,
    "unsupported_version": UnsupportedVersionError,
    "file_mismatch": FileMismatchError,
}

Case = dict[str, Any]


def load(name: str) -> dict[str, Any]:
    document: dict[str, Any] = json.loads((VECTORS / name).read_text(encoding="utf-8"))
    return document


def name_of(case: Case) -> str:
    if "old_size" in case and "reason" not in case:
        return f"{case['old_size']}->{case['new_size']}"
    return str(
        case.get("name") or case.get("reason") or f"{case['leaf_index']}/{case['tree_size']}"
    )


def check_proof(case: Case) -> None:
    proof = decode_proof(case["proof"].encode())
    verify_proof(proof, hash_chunks(proof.subject.salt, [bytes.fromhex(case["content"])]))


def check_inclusion(case: Case) -> None:
    verify_inclusion(
        bytes.fromhex(case["leaf_hash"]),
        case["leaf_index"],
        case["tree_size"],
        [bytes.fromhex(element) for element in case["inclusion_path"]],
        bytes.fromhex(case["root_hash"]),
    )


@pytest.mark.parametrize("case", load("digests.json")["cases"], ids=name_of)
def test_digests(case: Case) -> None:
    pattern = bytes.fromhex(case["content_pattern"])
    digests = hash_chunks(bytes.fromhex(case["salt"]), [pattern * case["repeat"]])

    assert digests.size == case["size"]
    assert digests.sha256.hex() == case["sha256"]
    assert digests.blake3.hex() == case["blake3"]
    assert leaf_hash(digests.leaf_data()).hex() == case["leaf_hash"]


def test_merkle_roots() -> None:
    vectors = load("merkle.json")
    leaves = [leaf_hash(bytes.fromhex(data)) for data in vectors["leaf_data"]]

    assert [merkle_root(leaves[:size]).hex() for size in range(9)] == vectors["roots"]


@pytest.mark.parametrize("case", load("merkle.json")["valid_inclusion"], ids=name_of)
def test_valid_inclusion(case: Case) -> None:
    data = load("merkle.json")["leaf_data"][: case["tree_size"]]
    leaves = [leaf_hash(bytes.fromhex(item)) for item in data]
    path = inclusion_path(leaves, case["leaf_index"])

    assert [element.hex() for element in path] == case["inclusion_path"]
    check_inclusion(case)


@pytest.mark.parametrize("case", load("merkle.json")["invalid_inclusion"], ids=name_of)
def test_invalid_inclusion(case: Case) -> None:
    with pytest.raises(InvalidProofError):
        check_inclusion(case)


def check_consistency(case: Case) -> None:
    verify_consistency(
        case["old_size"],
        case["new_size"],
        bytes.fromhex(case["old_root"]),
        bytes.fromhex(case["new_root"]),
        [bytes.fromhex(element) for element in case["consistency_path"]],
    )


@pytest.mark.parametrize("case", load("merkle.json")["valid_consistency"], ids=name_of)
def test_valid_consistency(case: Case) -> None:
    data = load("merkle.json")["leaf_data"][: case["new_size"]]
    leaves = [leaf_hash(bytes.fromhex(item)) for item in data]
    proof = consistency_path(leaves, case["old_size"])

    assert [element.hex() for element in proof] == case["consistency_path"]
    check_consistency(case)


@pytest.mark.parametrize("case", load("merkle.json")["invalid_consistency"], ids=name_of)
def test_invalid_consistency(case: Case) -> None:
    with pytest.raises(InvalidProofError):
        check_consistency(case)


@pytest.mark.parametrize("case", load("proofs_valid.json")["cases"], ids=name_of)
def test_valid_proofs(case: Case) -> None:
    check_proof(case)
    assert encode_proof(decode_proof(case["proof"].encode())).decode() == case["canonical"]


@pytest.mark.parametrize("case", load("proofs_invalid.json")["cases"], ids=name_of)
def test_invalid_proofs(case: Case) -> None:
    with pytest.raises(ERRORS[case["error"]]):
        check_proof(case)
