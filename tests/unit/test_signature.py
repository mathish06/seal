# SPDX-License-Identifier: AGPL-3.0-or-later
"""Signed tree heads: the message that is signed, the identity of a log, and the checks.

Ed25519 stands in for SLH-DSA here: these tests are about what is signed and checked,
which does not depend on the algorithm. SLH-DSA itself is tested in test_slh_dsa.py.
"""

import hashlib
from collections.abc import Callable
from dataclasses import replace
from datetime import UTC, datetime, timedelta

import pytest

from seal.core.errors import InvalidProofError
from seal.core.proof import SIGNATURE_ALGORITHMS, LogEntry, Signature, TreeHead
from seal.core.signature import (
    PublicKey,
    Signer,
    TrustedKey,
    check_head_signature,
    sign_head,
    tree_head_message,
)

SLH_DSA = "slh-dsa-sha2-128s"
HEAD = TreeHead(
    tree_size=3, root_hash=bytes(range(32)), timestamp=datetime(2026, 12, 12, 9, 30, tzinfo=UTC)
)

type Trust = Callable[[Signer], TrustedKey]


def flip(value: bytes) -> bytes:
    return bytes([value[0] ^ 1]) + value[1:]


def test_slh_dsa_is_the_only_algorithm_seal_accepts() -> None:
    """FIPS 205 sizes for SLH-DSA-SHA2-128s: 32-byte public key, 7856-byte signature."""
    assert SIGNATURE_ALGORITHMS == {SLH_DSA: (32, 7856)}
    with pytest.raises(InvalidProofError, match="unknown signature algorithm"):
        PublicKey(alg="ed25519", key=bytes(32))
    with pytest.raises(InvalidProofError, match="unknown signature algorithm"):
        Signature(alg="ed25519", value=bytes(64))


@pytest.mark.parametrize("size", [0, 31, 33, 64])
def test_a_public_key_of_the_wrong_size_is_refused(size: int) -> None:
    with pytest.raises(InvalidProofError, match="wrong size"):
        PublicKey(alg=SLH_DSA, key=bytes(size))


@pytest.mark.parametrize("size", [0, 7855, 7857, 64])
def test_a_signature_of_the_wrong_size_is_refused(size: int) -> None:
    with pytest.raises(InvalidProofError, match="7856 bytes"):
        Signature(alg=SLH_DSA, value=bytes(size))


def test_the_log_id_is_the_hash_of_the_algorithm_and_the_key() -> None:
    key = PublicKey(alg=SLH_DSA, key=bytes(32))

    assert key.log_id == hashlib.sha256(b"slh-dsa-sha2-128s\0" + bytes(32)).digest()
    assert key.log_id.hex() == "b237fd943dc4db9a33814e4d5dd17ad1b5744a2a31b5f3f9121840d3c33c2734"


@pytest.mark.usefixtures("ed25519")
def test_the_same_key_bytes_under_another_algorithm_are_another_log() -> None:
    assert PublicKey(SLH_DSA, bytes(32)).log_id != PublicKey("ed25519", bytes(32)).log_id


def test_the_signed_message_is_fixed() -> None:
    """Frozen: another implementation must sign and check these exact bytes."""
    message = tree_head_message(PublicKey(alg=SLH_DSA, key=bytes(32)), HEAD)

    assert message == (
        b'{"alg":"slh-dsa-sha2-128s","format":"seal-tree-head",'
        b'"log_id":"b237fd943dc4db9a33814e4d5dd17ad1b5744a2a31b5f3f9121840d3c33c2734",'
        b'"root_hash":"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",'
        b'"timestamp":"2026-12-12T09:30:00Z","tree_size":3,"version":1}'
    )


def test_the_signature_is_not_part_of_the_signed_message(signer: Signer) -> None:
    signed = sign_head(signer, HEAD)

    assert signed.signature is not None
    assert tree_head_message(signer.public_key, signed) == tree_head_message(
        signer.public_key, HEAD
    )


def test_a_signed_head_is_accepted(signer: Signer, trust: Trust) -> None:
    signed = sign_head(signer, HEAD)

    assert signed.signature is not None
    assert signed.signature.alg == "ed25519"
    check_head_signature(signed, signer.public_key.log_id, trust(signer))


@pytest.mark.parametrize(
    "change",
    [
        lambda head: replace(head, tree_size=head.tree_size + 1),
        lambda head: replace(head, root_hash=flip(head.root_hash)),
        lambda head: replace(head, timestamp=head.timestamp + timedelta(seconds=1)),
        lambda head: replace(
            head, signature=replace(head.signature, value=flip(head.signature.value))
        ),
    ],
    ids=["tree_size", "root_hash", "timestamp", "signature"],
)
def test_every_field_of_a_signed_head_is_covered(
    signer: Signer, trust: Trust, change: Callable[[TreeHead], TreeHead]
) -> None:
    altered = change(sign_head(signer, HEAD))

    with pytest.raises(InvalidProofError, match="signature of the tree head is not valid"):
        check_head_signature(altered, signer.public_key.log_id, trust(signer))


def test_a_head_signed_by_another_key_is_rejected(
    signer: Signer, other_signer: Signer, trust: Trust
) -> None:
    """Even when the proof names the log of the trusted key."""
    forged = sign_head(other_signer, HEAD)

    with pytest.raises(InvalidProofError, match="not valid"):
        check_head_signature(forged, signer.public_key.log_id, trust(signer))


def test_a_head_from_another_log_is_rejected(
    signer: Signer, other_signer: Signer, trust: Trust
) -> None:
    signed = sign_head(other_signer, HEAD)

    with pytest.raises(InvalidProofError, match="another log"):
        check_head_signature(signed, other_signer.public_key.log_id, trust(signer))


def test_an_unsigned_head_is_rejected(signer: Signer, trust: Trust) -> None:
    with pytest.raises(InvalidProofError, match="not signed"):
        check_head_signature(HEAD, signer.public_key.log_id, trust(signer))
    with pytest.raises(InvalidProofError, match="not signed"):
        check_head_signature(sign_head(signer, HEAD), None, trust(signer))


def test_a_signature_under_another_algorithm_is_rejected(signer: Signer, trust: Trust) -> None:
    """The algorithm comes from the trusted key, never from the proof."""
    signed = sign_head(signer, HEAD)
    relabelled = replace(signed, signature=Signature(alg=SLH_DSA, value=bytes(7856)))

    with pytest.raises(InvalidProofError, match="algorithm of the key"):
        check_head_signature(relabelled, signer.public_key.log_id, trust(signer))


def test_a_verifier_that_says_no_is_obeyed(signer: Signer) -> None:
    refusing = TrustedKey(key=signer.public_key, verify=lambda *_: False)

    with pytest.raises(InvalidProofError, match="not valid"):
        check_head_signature(sign_head(signer, HEAD), signer.public_key.log_id, refusing)


def test_log_id_and_signature_go_together(signer: Signer) -> None:
    signed = sign_head(signer, HEAD)
    log_id = signer.public_key.log_id

    LogEntry(0, bytes(32), (), HEAD)
    LogEntry(0, bytes(32), (), signed, log_id=log_id)
    with pytest.raises(InvalidProofError, match="go together"):
        LogEntry(0, bytes(32), (), signed)
    with pytest.raises(InvalidProofError, match="go together"):
        LogEntry(0, bytes(32), (), HEAD, log_id=log_id)
    with pytest.raises(InvalidProofError, match="log_id must be 32 bytes"):
        LogEntry(0, bytes(32), (), signed, log_id=log_id[:31])
