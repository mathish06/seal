# SPDX-License-Identifier: AGPL-3.0-or-later
"""Invariants carried by the proof types themselves."""

from dataclasses import replace
from datetime import UTC, datetime, timedelta, timezone

import pytest

from seal.core.errors import InvalidProofError
from seal.core.proof import Proof


def test_the_salt_never_appears_in_a_repr(proof: Proof) -> None:
    salt = proof.subject.salt

    for text in (repr(proof), str(proof), repr(proof.subject)):
        assert repr(salt) not in text
        assert salt.hex() not in text


@pytest.mark.parametrize(
    "filename",
    ["", ".", "..", "a/b", "..\\evil", "nul\0byte", "x" * 256, "lone-surrogate-\udcff"],
)
def test_unsafe_filenames_are_refused(proof: Proof, filename: str) -> None:
    with pytest.raises(InvalidProofError, match="filename"):
        replace(proof.subject, filename=filename)


@pytest.mark.parametrize("filename", ["a", "x" * 255, "pièce n°12.pdf", "家族👨‍👩‍👧.png", "..."])
def test_ordinary_filenames_are_accepted(proof: Proof, filename: str) -> None:
    assert replace(proof.subject, filename=filename).filename == filename


@pytest.mark.parametrize("size", [0, 31, 33])
def test_byte_fields_must_be_32_bytes(proof: Proof, size: int) -> None:
    wrong, digests, log = bytes(size), proof.subject.digests, proof.log

    with pytest.raises(InvalidProofError, match="salt"):
        replace(proof.subject, salt=wrong)
    with pytest.raises(InvalidProofError, match="sha256"):
        replace(proof.subject, digests=replace(digests, sha256=wrong))
    with pytest.raises(InvalidProofError, match="blake3"):
        replace(proof.subject, digests=replace(digests, blake3=wrong))
    with pytest.raises(InvalidProofError, match="leaf_hash"):
        replace(log, leaf_hash=wrong)
    with pytest.raises(InvalidProofError, match="root_hash"):
        replace(log.tree_head, root_hash=wrong)
    with pytest.raises(InvalidProofError, match="inclusion_path"):
        replace(log, inclusion_path=(wrong,))


@pytest.mark.parametrize("value", [-1, 2**53])
def test_integers_stay_in_the_range_json_can_carry(proof: Proof, value: int) -> None:
    with pytest.raises(InvalidProofError, match="size"):
        replace(proof.subject, digests=replace(proof.subject.digests, size=value))
    with pytest.raises(InvalidProofError, match="leaf_index"):
        replace(proof.log, leaf_index=value)
    with pytest.raises(InvalidProofError, match="tree_size"):
        replace(proof.log.tree_head, tree_size=value)


def test_path_is_bounded(proof: Proof) -> None:
    assert len(replace(proof.log, inclusion_path=(bytes(32),) * 64).inclusion_path) == 64
    with pytest.raises(InvalidProofError, match="inclusion_path"):
        replace(proof.log, inclusion_path=(bytes(32),) * 65)


@pytest.mark.parametrize(
    "timestamp",
    [
        datetime(2026, 12, 12),
        datetime(2026, 12, 12, tzinfo=timezone(timedelta(hours=1))),
        datetime(2026, 12, 12, microsecond=1, tzinfo=UTC),
    ],
)
def test_timestamp_must_be_utc_to_the_second(proof: Proof, timestamp: datetime) -> None:
    with pytest.raises(InvalidProofError, match="timestamp"):
        replace(proof.log.tree_head, timestamp=timestamp)
