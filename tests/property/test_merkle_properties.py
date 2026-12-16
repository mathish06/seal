# SPDX-License-Identifier: AGPL-3.0-or-later
"""Merkle invariants for every tree size from 1 to 1000."""

import pytest
from hypothesis import given
from hypothesis import strategies as st

from seal.core.errors import InvalidProofError
from seal.core.merkle import (
    consistency_path,
    inclusion_path,
    leaf_hash,
    merkle_root,
    verify_consistency,
    verify_inclusion,
)

LEAVES = [leaf_hash(index.to_bytes(4, "big")) for index in range(1000)]

# (index, size) with 0 <= index < size <= 1000
positions = st.integers(min_value=1, max_value=1000).flatmap(
    lambda size: st.tuples(st.integers(min_value=0, max_value=size - 1), st.just(size))
)
bits = st.integers(min_value=0, max_value=255)

# (old size, new size) with 0 <= old size <= new size <= 200
size_pairs = st.integers(min_value=0, max_value=200).flatmap(
    lambda new: st.tuples(st.integers(min_value=0, max_value=new), st.just(new))
)


def flip(value: bytes, bit: int) -> bytes:
    return bytes(byte ^ (1 << bit % 8 if i == bit // 8 else 0) for i, byte in enumerate(value))


@given(position=positions)
def test_every_leaf_has_a_valid_path(position: tuple[int, int]) -> None:
    index, size = position
    leaves = LEAVES[:size]

    path = inclusion_path(leaves, index)

    assert len(path) <= (size - 1).bit_length()
    verify_inclusion(leaves[index], index, size, path, merkle_root(leaves))


@given(position=positions, bit=bits)
def test_a_flipped_leaf_or_root_bit_is_rejected(position: tuple[int, int], bit: int) -> None:
    index, size = position
    leaves = LEAVES[:size]
    path, root = inclusion_path(leaves, index), merkle_root(leaves)

    with pytest.raises(InvalidProofError):
        verify_inclusion(flip(leaves[index], bit), index, size, path, root)
    with pytest.raises(InvalidProofError):
        verify_inclusion(leaves[index], index, size, path, flip(root, bit))


@given(position=positions, bit=bits)
def test_a_flipped_path_bit_is_rejected(position: tuple[int, int], bit: int) -> None:
    index, size = position
    leaves = LEAVES[:size]
    path, root = inclusion_path(leaves, index), merkle_root(leaves)

    for level, element in enumerate(path):
        tampered = (*path[:level], flip(element, bit), *path[level + 1 :])
        with pytest.raises(InvalidProofError):
            verify_inclusion(leaves[index], index, size, tampered, root)


@given(position=positions, other=st.integers(min_value=0, max_value=999))
def test_a_path_is_valid_for_one_index_only(position: tuple[int, int], other: int) -> None:
    index, size = position
    if other == index:
        return
    leaves = LEAVES[:size]

    with pytest.raises(InvalidProofError):
        verify_inclusion(
            leaves[index], other, size, inclusion_path(leaves, index), merkle_root(leaves)
        )


@given(data=st.lists(st.binary(max_size=8), max_size=40))
def test_root_depends_only_on_the_leaves_and_their_order(data: list[bytes]) -> None:
    root = merkle_root([leaf_hash(item) for item in data])

    assert root == merkle_root(tuple(leaf_hash(item) for item in data))
    if data != data[::-1]:
        assert root != merkle_root([leaf_hash(item) for item in reversed(data)])


@given(sizes=size_pairs)
def test_every_prefix_is_consistent(sizes: tuple[int, int]) -> None:
    old_size, new_size = sizes
    leaves = LEAVES[:new_size]

    proof = consistency_path(leaves, old_size)

    assert len(proof) <= 2 * max(new_size - 1, 1).bit_length()
    verify_consistency(
        old_size, new_size, merkle_root(LEAVES[:old_size]), merkle_root(leaves), proof
    )


@given(sizes=size_pairs, bit=bits, target=st.sampled_from(["old", "new", "path"]))
def test_a_flipped_consistency_bit_is_rejected(
    sizes: tuple[int, int], bit: int, target: str
) -> None:
    old_size, new_size = sizes
    leaves = LEAVES[:new_size]
    proof = consistency_path(leaves, old_size)
    old_root, new_root = merkle_root(LEAVES[:old_size]), merkle_root(leaves)
    if target == "new" and old_size == 0 < new_size:
        return  # every tree extends the empty tree: its proof says nothing of the new root
    if target == "old":
        old_root = flip(old_root, bit)
    elif target == "new":
        new_root = flip(new_root, bit)
    elif proof:
        proof = (flip(proof[0], bit), *proof[1:])
    else:
        return  # an empty proof has no bit to flip

    with pytest.raises(InvalidProofError):
        verify_consistency(old_size, new_size, old_root, new_root, proof)


@given(sizes=size_pairs, other=st.integers(min_value=0, max_value=200))
def test_a_consistency_proof_is_valid_for_one_old_size_only(
    sizes: tuple[int, int], other: int
) -> None:
    old_size, new_size = sizes
    leaves = LEAVES[:new_size]
    proof = consistency_path(leaves, old_size)
    if other > new_size or consistency_path(leaves, other) == proof:
        return  # the empty proof is shared by the empty tree and the whole tree
    with pytest.raises(InvalidProofError):
        verify_consistency(other, new_size, merkle_root(LEAVES[:other]), merkle_root(leaves), proof)
