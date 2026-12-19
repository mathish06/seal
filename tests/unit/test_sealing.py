# SPDX-License-Identifier: AGPL-3.0-or-later
"""Sealing and verification, including one flipped bit in every field of the proof."""

from collections.abc import Callable
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest

from seal.core.codec import decode_proof, encode_proof
from seal.core.digests import FileDigests, hash_chunks
from seal.core.errors import FileMismatchError, InvalidProofError, SealError
from seal.core.merkle import inclusion_path, leaf_hash, merkle_root
from seal.core.proof import LogEntry, Proof, TreeHead
from seal.core.sealing import build_proof, seal_digests, verify_proof
from seal.core.signature import Signer, TrustedKey, sign_head

SALT = bytes(range(32))
CONTENT = b"hello world"
SEALED_AT = datetime(2026, 12, 12, 9, 30, tzinfo=UTC)

type Trust = Callable[[Signer], TrustedKey]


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
    """Known limit of an unsigned proof: no hash covers them. A signature binds the
    timestamp (see test_the_timestamp_of_a_signed_proof_is_authenticated)."""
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


def proof_in_log(index: int, size: int = 3) -> tuple[Proof, TreeHead]:
    """A proof for entry `index` of a log whose other entries are other files."""
    digests = hash_chunks(SALT, [CONTENT])
    leaves = [leaf_hash(bytes([n]) * 64) for n in range(size)]
    leaves[index] = leaf_hash(digests.leaf_data())
    head = TreeHead(tree_size=size, root_hash=merkle_root(leaves), timestamp=SEALED_AT)
    entry = LogEntry(index, leaves[index], inclusion_path(leaves, index), head)
    return build_proof("a", SALT, digests, entry), head


@pytest.mark.parametrize("index", [0, 1])
def test_proofs_from_a_larger_log_need_a_trusted_head(index: int) -> None:
    """The path is valid, but nothing in the proof vouches for the tree size."""
    proof, _ = proof_in_log(index)

    with pytest.raises(InvalidProofError, match="trusted tree head"):
        verify_proof(proof, proof.subject.digests)


@pytest.mark.parametrize("index", [0, 1, 2])
def test_a_trusted_head_lets_a_larger_log_verify(index: int) -> None:
    proof, head = proof_in_log(index)

    verify_proof(proof, hash_chunks(SALT, [CONTENT]), trusted_head=head)


@pytest.mark.parametrize(
    "change",
    [
        {"tree_size": 4},
        {"root_hash": bytes(32)},
        {"timestamp": SEALED_AT.replace(second=1)},
    ],
    ids=["size", "root", "timestamp"],
)
def test_a_different_trusted_head_is_rejected(change: dict[str, Any]) -> None:
    proof, head = proof_in_log(1)

    with pytest.raises(InvalidProofError, match="trusted"):
        verify_proof(proof, proof.subject.digests, trusted_head=replace(head, **change))


def test_a_trusted_head_does_not_excuse_an_altered_file() -> None:
    proof, head = proof_in_log(2)

    with pytest.raises(FileMismatchError):
        verify_proof(proof, hash_chunks(SALT, [b"hello worle"]), trusted_head=head)


def test_a_log_entry_of_another_file_cannot_build_a_proof() -> None:
    proof, _ = proof_in_log(1)
    other = hash_chunks(SALT, [b"another one"])

    with pytest.raises(InvalidProofError, match="does not belong"):
        build_proof("a", SALT, other, proof.log)


def test_a_log_entry_with_a_wrong_path_cannot_build_a_proof() -> None:
    proof, _ = proof_in_log(1)
    broken = replace(proof.log, inclusion_path=tuple(reversed(proof.log.inclusion_path)))

    with pytest.raises(InvalidProofError):
        build_proof("a", SALT, proof.subject.digests, broken)


@pytest.mark.parametrize(("index", "size"), [(0, 5), (3, 5), (4, 5), (6, 8)])
def test_every_flipped_bit_is_rejected_against_a_trusted_head(index: int, size: int) -> None:
    """With a trusted head, even the timestamp is checked: only the filename may change."""
    proof, head = proof_in_log(index, size)
    raw = encode_proof(proof)
    accepted = 0
    for position in range(len(raw) * 8):
        flipped = bytearray(raw)
        flipped[position // 8] ^= 1 << position % 8
        try:
            tampered = decode_proof(bytes(flipped))
            # As seal verify does: the file is hashed with the salt the proof gives.
            digests = hash_chunks(tampered.subject.salt, [CONTENT])
            verify_proof(tampered, digests, trusted_head=head)
        except SealError:
            continue
        accepted += 1
        restored = replace(tampered, subject=replace(tampered.subject, filename="a"))
        assert restored == proof, f"bit {position} altered an authenticated field"
    assert accepted > 0


def signed_proof_in_log(signer: Signer, index: int, size: int = 3) -> Proof:
    """proof_in_log, with a tree head signed by `signer`."""
    proof, head = proof_in_log(index, size)
    entry = replace(proof.log, tree_head=sign_head(signer, head), log_id=signer.public_key.log_id)
    return replace(proof, log=entry)


@pytest.mark.parametrize(("index", "size"), [(0, 1), (0, 3), (2, 3), (6, 8)])
def test_a_signed_proof_verifies_with_the_key_of_its_log(
    signer: Signer, trust: Trust, index: int, size: int
) -> None:
    """No trusted head needed: the signature vouches for the size of the log."""
    proof = signed_proof_in_log(signer, index, size)

    verify_proof(proof, hash_chunks(SALT, [CONTENT]), trusted_key=trust(signer))


def test_a_signed_proof_also_matches_a_trusted_head(signer: Signer, trust: Trust) -> None:
    proof = signed_proof_in_log(signer, 1)
    head = proof.log.tree_head
    digests = proof.subject.digests

    verify_proof(proof, digests, trusted_head=head, trusted_key=trust(signer))
    with pytest.raises(InvalidProofError, match="not the trusted one"):
        verify_proof(
            proof, digests, trusted_head=replace(head, tree_size=4), trusted_key=trust(signer)
        )


@pytest.mark.parametrize("with_head", [False, True])
def test_a_signed_proof_is_never_accepted_without_a_key(signer: Signer, with_head: bool) -> None:
    """A signature nobody checks must not pass for one that was checked."""
    proof = signed_proof_in_log(signer, 0, 1)
    head = proof.log.tree_head if with_head else None

    with pytest.raises(InvalidProofError, match="needs the key of its log"):
        verify_proof(proof, proof.subject.digests, trusted_head=head)


def test_a_key_does_not_accept_an_unsigned_proof(
    proof: Proof, signer: Signer, trust: Trust
) -> None:
    """Otherwise removing the signature would be a way around the key."""
    with pytest.raises(InvalidProofError, match="not signed"):
        verify_proof(proof, proof.subject.digests, trusted_key=trust(signer))


def test_a_proof_signed_by_another_log_is_rejected(
    signer: Signer, other_signer: Signer, trust: Trust
) -> None:
    proof = signed_proof_in_log(other_signer, 1)

    with pytest.raises(InvalidProofError, match="another log"):
        verify_proof(proof, proof.subject.digests, trusted_key=trust(signer))


def test_a_proof_that_names_the_trusted_log_but_another_signature_is_rejected(
    signer: Signer, other_signer: Signer, trust: Trust
) -> None:
    proof = signed_proof_in_log(other_signer, 1)
    forged = replace(proof, log=replace(proof.log, log_id=signer.public_key.log_id))

    with pytest.raises(InvalidProofError, match="not valid"):
        verify_proof(forged, forged.subject.digests, trusted_key=trust(signer))


def test_the_timestamp_of_a_signed_proof_is_authenticated(signer: Signer, trust: Trust) -> None:
    proof = signed_proof_in_log(signer, 0, 1)
    later = edit_head(lambda head: replace(head, timestamp=SEALED_AT + timedelta(days=1)))(proof)

    with pytest.raises(InvalidProofError, match="not valid"):
        verify_proof(later, later.subject.digests, trusted_key=trust(signer))


@pytest.mark.parametrize(("index", "size"), [(0, 1), (3, 5)])
def test_every_flipped_bit_of_a_signed_proof_is_rejected(
    signer: Signer, trust: Trust, index: int, size: int
) -> None:
    """With the key of the log, only the filename may change: nothing signs it."""
    proof = signed_proof_in_log(signer, index, size)
    raw = encode_proof(proof)
    accepted = 0
    for position in range(len(raw) * 8):
        flipped = bytearray(raw)
        flipped[position // 8] ^= 1 << position % 8
        try:
            tampered = decode_proof(bytes(flipped))
            digests = hash_chunks(tampered.subject.salt, [CONTENT])
            verify_proof(tampered, digests, trusted_key=trust(signer))
        except SealError:
            continue
        accepted += 1
        restored = replace(tampered, subject=replace(tampered.subject, filename="a"))
        assert restored == proof, f"bit {position} altered an authenticated field"
    assert accepted > 0
