# SPDX-License-Identifier: AGPL-3.0-or-later
"""RFC 9162 section 2.1 Merkle tree, checked against Certificate Transparency references."""

import hashlib

import pytest

from seal.core.errors import InvalidProofError
from seal.core.merkle import (
    consistency_path,
    inclusion_path,
    leaf_hash,
    merkle_root,
    node_hash,
    prefix_roots,
    split_point,
    verify_consistency,
    verify_inclusion,
)

# Published test data of the Certificate Transparency project: not produced by this code.
CT_LEAF_DATA = [
    bytes.fromhex(value)
    for value in (
        "",
        "00",
        "10",
        "2021",
        "3031",
        "40414243",
        "5051525354555657",
        "606162636465666768696a6b6c6d6e6f",
    )
]
CT_LEAVES = [leaf_hash(data) for data in CT_LEAF_DATA]
CT_ROOTS = [
    "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
    "fac54203e7cc696cf0dfcb42c92a1d9dbaf70ad9e621f4bd8d98662f00e3c125",
    "aeb6bcfe274b70a14fb067a5e5578264db0fa9b51af5e0ba159158f329e06e77",
    "d37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7",
    "4e3bbb1f7b478dcfe71fb631631519a3bca12c9aefca1612bfce4c13a86264d4",
    "76e67dadbcdf1e10e1b74ddc608abd2f98dfb16fbce75277b5232a127f2087ef",
    "ddb89be403809e325750d3d263cd78929c2942b7942a34b77e122c9594a74c8c",
    "5dc9da79a70659a9ad559cb701ded9a2ab9d823aad2f4960cfe370eff4604328",
]
CT_PATHS = [
    (
        0,
        8,
        [
            "96a296d224f285c67bee93c30f8a309157f0daa35dc5b87e410b78630a09cfc7",
            "5f083f0a1a33ca076a95279832580db3e0ef4584bdff1f54c8a360f50de3031e",
            "6b47aaf29ee3c2af9af889bc1fb9254dabd31177f16232dd6aab035ca39bf6e4",
        ],
    ),
    (
        5,
        8,
        [
            "bc1a0643b12e4d2d7c77918f44e0f4f79a838b6cf9ec5b5c283e1f4d88599e6b",
            "ca854ea128ed050b41b35ffc1b87b8eb2bde461e9e3b5596ece6b9d5975a0ae0",
            "d37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7",
        ],
    ),
    (2, 3, ["fac54203e7cc696cf0dfcb42c92a1d9dbaf70ad9e621f4bd8d98662f00e3c125"]),
]


# Published consistency proofs of the same project: (old size, new size, proof).
CT_CONSISTENCY = [
    (1, 1, []),
    (
        1,
        8,
        [
            "96a296d224f285c67bee93c30f8a309157f0daa35dc5b87e410b78630a09cfc7",
            "5f083f0a1a33ca076a95279832580db3e0ef4584bdff1f54c8a360f50de3031e",
            "6b47aaf29ee3c2af9af889bc1fb9254dabd31177f16232dd6aab035ca39bf6e4",
        ],
    ),
    (
        6,
        8,
        [
            "0ebc5d3437fbe2db158b9f126a1d118e308181031d0a949f8dededebc558ef6a",
            "ca854ea128ed050b41b35ffc1b87b8eb2bde461e9e3b5596ece6b9d5975a0ae0",
            "d37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7",
        ],
    ),
    (
        2,
        5,
        [
            "5f083f0a1a33ca076a95279832580db3e0ef4584bdff1f54c8a360f50de3031e",
            "bc1a0643b12e4d2d7c77918f44e0f4f79a838b6cf9ec5b5c283e1f4d88599e6b",
        ],
    ),
]


def make_leaves(count: int) -> list[bytes]:
    return [leaf_hash(index.to_bytes(4, "big")) for index in range(count)]


def test_leaf_and_node_prefixes_separate_domains() -> None:
    left, right = bytes(32), bytes([1]) * 32

    assert leaf_hash(left + right) == hashlib.sha256(b"\x00" + left + right).digest()
    assert node_hash(left, right) == hashlib.sha256(b"\x01" + left + right).digest()
    assert leaf_hash(left + right) != node_hash(left, right)


def test_empty_tree_root_is_the_hash_of_nothing() -> None:
    assert merkle_root([]) == hashlib.sha256(b"").digest()


@pytest.mark.parametrize("size", range(1, 9))
def test_roots_match_certificate_transparency(size: int) -> None:
    assert merkle_root(CT_LEAVES[:size]).hex() == CT_ROOTS[size - 1]


@pytest.mark.parametrize(("index", "size", "expected"), CT_PATHS)
def test_paths_match_certificate_transparency(index: int, size: int, expected: list[str]) -> None:
    path = inclusion_path(CT_LEAVES[:size], index)

    assert [element.hex() for element in path] == expected
    verify_inclusion(CT_LEAVES[index], index, size, path, bytes.fromhex(CT_ROOTS[size - 1]))


@pytest.mark.parametrize(
    ("size", "expected"), [(2, 1), (3, 2), (4, 2), (5, 4), (8, 4), (9, 8), (1000, 512)]
)
def test_split_point_is_the_largest_power_of_two_below_size(size: int, expected: int) -> None:
    assert split_point(size) == expected


@pytest.mark.parametrize("size", [-1, 0, 1])
def test_split_point_needs_two_leaves(size: int) -> None:
    with pytest.raises(ValueError, match="two leaves"):
        split_point(size)


def test_every_leaf_of_every_small_tree_verifies() -> None:
    for size in range(1, 65):
        leaves = make_leaves(size)
        root = merkle_root(leaves)
        for index, leaf in enumerate(leaves):
            verify_inclusion(leaf, index, size, inclusion_path(leaves, index), root)


def test_root_depends_on_leaf_order() -> None:
    first, second = make_leaves(2)

    assert merkle_root([first, second]) != merkle_root([second, first])


@pytest.mark.parametrize("index", [-1, 3, 4])
def test_no_path_for_an_index_outside_the_tree(index: int) -> None:
    with pytest.raises(ValueError, match="index"):
        inclusion_path(make_leaves(3), index)


@pytest.mark.parametrize(("index", "size"), [(-1, 3), (3, 3), (4, 3), (0, 0), (0, -1)])
def test_verification_rejects_an_index_outside_the_tree(index: int, size: int) -> None:
    leaves = make_leaves(3)

    with pytest.raises(InvalidProofError, match="index"):
        verify_inclusion(leaves[0], index, size, inclusion_path(leaves, 0), merkle_root(leaves))


@pytest.mark.parametrize("index", range(7))
def test_verification_rejects_a_path_of_the_wrong_length(index: int) -> None:
    leaves = make_leaves(7)
    root, path = merkle_root(leaves), inclusion_path(leaves, index)

    for wrong in (path[:-1], path[1:], (), (*path, bytes(32)), (bytes(32), *path)):
        with pytest.raises(InvalidProofError):
            verify_inclusion(leaves[index], index, 7, wrong, root)


def test_a_longer_path_is_rejected_even_when_the_root_matches_it() -> None:
    """The tree size fixes the path length, whatever root the attacker computed."""
    leaf, extra = make_leaves(2)

    with pytest.raises(InvalidProofError, match="too long"):
        verify_inclusion(leaf, 0, 1, (extra,), node_hash(extra, leaf))


def test_verification_rejects_hashes_that_are_not_32_bytes() -> None:
    """Otherwise bytes could slide between the two children of a node."""
    left, right = make_leaves(2)
    root = merkle_root([left, right])

    with pytest.raises(InvalidProofError, match="32 bytes"):
        verify_inclusion(left + right[:1], 0, 2, (right[1:],), root)
    with pytest.raises(InvalidProofError, match="32 bytes"):
        verify_inclusion(left, 0, 2, (right,), root[:31])


def test_an_inner_node_is_not_accepted_as_a_leaf() -> None:
    """Second preimage attack: present a node's two children as if they were leaf data."""
    leaves = make_leaves(4)
    root = merkle_root(leaves)
    forged_leaf = leaf_hash(leaves[0] + leaves[1])

    with pytest.raises(InvalidProofError):
        verify_inclusion(forged_leaf, 0, 2, (node_hash(leaves[2], leaves[3]),), root)


def test_a_path_alone_does_not_authenticate_the_tree_size() -> None:
    """Known limit of RFC 9162: only a signed tree head binds the size (milestone 3)."""
    leaves = make_leaves(5)

    verify_inclusion(leaves[0], 0, 7, inclusion_path(leaves, 0), merkle_root(leaves))


@pytest.mark.parametrize(("old_size", "new_size", "expected"), CT_CONSISTENCY)
def test_consistency_proofs_match_certificate_transparency(
    old_size: int, new_size: int, expected: list[str]
) -> None:
    leaves = CT_LEAVES[:new_size]
    proof = consistency_path(leaves, old_size)

    assert [element.hex() for element in proof] == expected
    verify_consistency(
        old_size, new_size, merkle_root(CT_LEAVES[:old_size]), merkle_root(leaves), proof
    )


def test_every_prefix_of_every_small_tree_is_consistent() -> None:
    leaves = make_leaves(40)
    for new_size in range(41):
        for old_size in range(new_size + 1):
            proof = consistency_path(leaves[:new_size], old_size)
            old_root, new_root = merkle_root(leaves[:old_size]), merkle_root(leaves[:new_size])
            verify_consistency(old_size, new_size, old_root, new_root, proof)


def test_no_consistency_proof_for_a_larger_old_tree() -> None:
    with pytest.raises(ValueError, match="old size"):
        consistency_path(make_leaves(3), 4)


def test_a_rewritten_old_entry_breaks_consistency() -> None:
    """What the log is for: an old root, kept elsewhere, exposes any rewrite of the past."""
    leaves = make_leaves(8)
    old_root = merkle_root(leaves[:5])
    rewritten = [*leaves[:2], leaf_hash(b"forged"), *leaves[3:]]

    with pytest.raises(InvalidProofError):
        verify_consistency(5, 8, old_root, merkle_root(rewritten), consistency_path(rewritten, 5))


def test_a_reordered_log_breaks_consistency() -> None:
    leaves = make_leaves(8)
    old_root = merkle_root(leaves[:6])
    reordered = [leaves[1], leaves[0], *leaves[2:]]

    with pytest.raises(InvalidProofError):
        verify_consistency(6, 8, old_root, merkle_root(reordered), consistency_path(reordered, 6))


@pytest.mark.parametrize(("old_size", "new_size"), [(3, 2), (-1, 4)])
def test_consistency_rejects_impossible_sizes(old_size: int, new_size: int) -> None:
    root = merkle_root(make_leaves(1))
    with pytest.raises(InvalidProofError, match="larger"):
        verify_consistency(old_size, new_size, root, root, (root,))


def test_consistency_rejects_hashes_that_are_not_32_bytes() -> None:
    leaves = make_leaves(4)
    proof = consistency_path(leaves, 3)
    old_root, new_root = merkle_root(leaves[:3]), merkle_root(leaves)

    with pytest.raises(InvalidProofError, match="32 bytes"):
        verify_consistency(3, 4, old_root[:31], new_root, proof)
    with pytest.raises(InvalidProofError, match="32 bytes"):
        verify_consistency(3, 4, old_root, new_root, (*proof[:-1], proof[-1] + b"\x00"))


def test_a_proof_is_needed_between_different_sizes() -> None:
    leaves = make_leaves(5)
    with pytest.raises(InvalidProofError, match="empty"):
        verify_consistency(3, 5, merkle_root(leaves[:3]), merkle_root(leaves), ())


def test_equal_sizes_need_equal_roots_and_no_proof() -> None:
    leaves = make_leaves(5)
    root = merkle_root(leaves)

    verify_consistency(5, 5, root, root, ())
    with pytest.raises(InvalidProofError, match="new root"):
        verify_consistency(5, 5, merkle_root(leaves[:4]), root, ())
    with pytest.raises(InvalidProofError, match="must be empty"):
        verify_consistency(5, 5, root, root, (root,))


def test_the_empty_tree_is_a_prefix_of_every_tree() -> None:
    leaves = make_leaves(5)
    empty_root = merkle_root([])

    verify_consistency(0, 5, empty_root, merkle_root(leaves), ())
    verify_consistency(0, 0, empty_root, empty_root, ())
    with pytest.raises(InvalidProofError, match="empty tree"):
        verify_consistency(0, 5, merkle_root(leaves[:1]), merkle_root(leaves), ())
    with pytest.raises(InvalidProofError, match="new root"):
        verify_consistency(0, 0, empty_root, merkle_root(leaves), ())


def test_a_consistency_path_one_element_too_long_is_rejected_as_such() -> None:
    """RFC 9162 stops as soon as the path outlasts the tree, before comparing roots."""
    leaves = make_leaves(8)
    proof = consistency_path(leaves, 6)
    old_root, new_root = merkle_root(leaves[:6]), merkle_root(leaves)

    with pytest.raises(InvalidProofError, match="too long"):
        verify_consistency(6, 8, old_root, new_root, (*proof, proof[-1]))


def test_a_consistency_path_one_element_too_short_is_rejected_as_such() -> None:
    leaves = make_leaves(8)
    proof = consistency_path(leaves, 6)
    old_root, new_root = merkle_root(leaves[:6]), merkle_root(leaves)

    with pytest.raises(InvalidProofError, match="too short"):
        verify_consistency(6, 8, old_root, new_root, proof[:-1])


def test_prefix_roots_match_the_root_of_every_prefix() -> None:
    leaves = make_leaves(70)

    assert list(prefix_roots(leaves)) == [merkle_root(leaves[:n]) for n in range(1, 71)]
    assert list(prefix_roots([])) == []
