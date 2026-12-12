# SPDX-License-Identifier: AGPL-3.0-or-later
"""Sealing and verification, including one flipped bit in every field of the proof."""

from collections.abc import Callable
from dataclasses import replace
from datetime import UTC, datetime, timedelta

import pytest

from seal.core.codec import decode_proof, encode_proof
from seal.core.digests import FileDigests, hash_chunks
from seal.core.errors import FileMismatchError, InvalidProofError, SealError
from seal.core.merkle import inclusion_path, leaf_hash, merkle_root
from seal.core.proof import LogEntry, Proof, Subject, TreeHead
from seal.core.sealing import seal_digests, verify_proof

SALT = bytes(range(32))
CONTENT = b"hello world"
SEALED_AT = datetime(2026, 12, 12, 9, 30, tzinfo=UTC)


def flip(value: bytes) -> bytes:
    return bytes([value[0] ^ 1]) + value[1:]


def check(proof: Proof, content: bytes = CONTENT) -> None:
    verify_proof(proof, hash_chunks(proof.subject.salt, [content]))


def edit_subject(**changes: object) -> Callable[[Proof], Proof]:
    return lambda proof: replace(proof, subject=replace(proof.subject, **changes))  # type: ignore[arg-type]  # generic test helper


def edit_digests(change: Callable[[FileDigests], FileDigests]) -> Callable[[Proof], Proof]:
    return lambda proof: edit_subject(digests=change(proof.subject.digests))(proof)


def edit_log(change: Callable[[LogEntry], LogEntry]) -> Callable[[Proof], Proof]:
    return lambda proof: replace(proof, log=change(proof.log))


def edit_head(change: Callable[[TreeHead], TreeHead]) -> Callable[[Proof], Proof]:
    return edit_log(lambda log: replace(log, tree_head=change(log.tree_head)))


def test_sealing_builds_the_expected_proof(proof: Proof) -> None:
    sealed = seal_digests("piece-12.pdf", SALT, hash_chunks(SALT, [CONTENT]), SEALED_AT)

    assert sealed == proof
    check(sealed)


@pytest.mark.parametrize("content", [b"", b"hello worle", b"hello worl", b"hello world "])
def test_another_content_is_a_mismatch(proof: Proof, content: bytes) -> None:
    with pytest.raises(FileMismatchError):
        check(proof, content)


@pytest.mark.parametrize(
    ("tamper", "error"),
    [
        (edit_subject(salt=flip(SALT)), FileMismatchError),
        (edit_digests(lambda d: replace(d, size=d.size ^ 1)), FileMismatchError),
        (edit_digests(lambda d: replace(d, sha256=flip(d.sha256))), InvalidProofError),
        (edit_digests(lambda d: replace(d, blake3=flip(d.blake3))), InvalidProofError),
        (edit_log(lambda log: replace(log, leaf_index=1)), InvalidProofError),
        (edit_log(lambda log: replace(log, leaf_hash=flip(log.leaf_hash))), InvalidProofError),
        (edit_log(lambda log: replace(log, inclusion_path=(bytes(32),))), InvalidProofError),
        (edit_head(lambda head: replace(head, tree_size=0)), InvalidProofError),
        (edit_head(lambda head: replace(head, tree_size=3)), InvalidProofError),
        (edit_head(lambda head: replace(head, root_hash=flip(head.root_hash))), InvalidProofError),
    ],
    ids=[
        "salt",
        "size",
        "sha256",
        "blake3",
        "leaf_index",
        "leaf_hash",
        "inclusion_path",
        "tree_size-0",
        "tree_size-3",
        "root_hash",
    ],
)
def test_every_authenticated_field_is_checked(
    proof: Proof, tamper: Callable[[Proof], Proof], error: type[SealError]
) -> None:
    with pytest.raises(error):
        check(tamper(proof))


def test_filename_and_timestamp_are_not_authenticated(proof: Proof) -> None:
    """Known limit: no hash covers them. A signed tree head will bind the timestamp."""
    check(edit_subject(filename="other.pdf")(proof))
    check(edit_head(lambda head: replace(head, timestamp=SEALED_AT + timedelta(days=1)))(proof))


def test_every_flipped_bit_of_the_file_is_rejected_or_harmless(proof: Proof) -> None:
    raw = encode_proof(proof)
    accepted = 0
    for position in range(len(raw) * 8):
        flipped = bytearray(raw)
        flipped[position // 8] ^= 1 << position % 8
        try:
            tampered = decode_proof(bytes(flipped))
            check(tampered)
        except SealError:
            continue
        accepted += 1
        head = replace(tampered.log.tree_head, timestamp=proof.log.tree_head.timestamp)
        restored = Proof(
            subject=replace(tampered.subject, filename=proof.subject.filename),
            log=replace(tampered.log, tree_head=head),
        )
        assert tampered != proof
        assert restored == proof, f"bit {position} altered an authenticated field"
    assert accepted > 0


@pytest.mark.parametrize("field", ["sha256", "blake3"])
def test_one_matching_digest_is_not_enough(proof: Proof, field: str) -> None:
    """If one hash function breaks, the other must still catch the forgery."""
    real = hash_chunks(SALT, [CONTENT])
    other = hash_chunks(SALT, [b"another one"])
    half_forged = replace(other, **{field: getattr(real, field)})

    with pytest.raises(FileMismatchError):
        verify_proof(proof, half_forged)


@pytest.mark.parametrize("index", [0, 1])
def test_proofs_from_a_larger_log_wait_for_signed_tree_heads(index: int) -> None:
    """The path is valid, but nothing vouches for the tree size before milestone 3."""
    digests = hash_chunks(SALT, [CONTENT])
    leaf = leaf_hash(digests.leaf_data())
    leaves = [leaf, leaf]
    head = TreeHead(tree_size=2, root_hash=merkle_root(leaves), timestamp=SEALED_AT)
    proof = Proof(
        subject=Subject(filename="a", salt=SALT, digests=digests),
        log=LogEntry(index, leaf, inclusion_path(leaves, index), head),
    )

    with pytest.raises(InvalidProofError, match="single-entry"):
        verify_proof(proof, digests)
