# SPDX-License-Identifier: AGPL-3.0-or-later
"""verify_proof and anchors: each one is checked by the injected verifier, never skipped."""

from dataclasses import replace
from datetime import UTC, datetime

import pytest

from seal.core.anchor import Anchor, AnchorDate, OpenTimestampsAnchor, Rfc3161Anchor
from seal.core.errors import FileMismatchError, InvalidProofError, SealError
from seal.core.proof import Proof
from seal.core.sealing import verify_proof

PENDING = OpenTimestampsAnchor(ots=b"ots")
STAMPED = Rfc3161Anchor(tsa="freetsa.org", token=b"token")
DATE = datetime(2026, 12, 29, 12, 0, tzinfo=UTC)


class Recorder:
    """A verifier that accepts everything, and notes what it was asked."""

    def __init__(self) -> None:
        self.asked: list[tuple[Anchor, bytes]] = []

    def verify(self, anchor: Anchor, root_hash: bytes) -> AnchorDate:
        self.asked.append((anchor, root_hash))
        time = DATE if isinstance(anchor, Rfc3161Anchor) else None
        return AnchorDate(time=time)


class Refuses:
    def verify(self, anchor: Anchor, root_hash: bytes) -> AnchorDate:
        raise SealError("this anchor does not hold")


def test_every_anchor_is_checked_against_the_root_hash(proof: Proof) -> None:
    anchored = replace(proof, anchors=(PENDING, STAMPED))
    recorder = Recorder()

    dates = verify_proof(anchored, proof.subject.digests, anchor_verifier=recorder)

    root_hash = proof.log.tree_head.root_hash
    assert recorder.asked == [(PENDING, root_hash), (STAMPED, root_hash)]
    assert dates == (AnchorDate(time=None), AnchorDate(time=DATE))


def test_a_proof_without_anchors_has_no_dates(proof: Proof) -> None:
    recorder = Recorder()

    assert verify_proof(proof, proof.subject.digests, anchor_verifier=recorder) == ()
    assert recorder.asked == []


@pytest.mark.parametrize("anchor", [PENDING, STAMPED])
def test_an_anchor_that_does_not_hold_refuses_the_proof(proof: Proof, anchor: Anchor) -> None:
    anchored = replace(proof, anchors=(anchor,))

    with pytest.raises(SealError, match="does not hold"):
        verify_proof(anchored, proof.subject.digests, anchor_verifier=Refuses())


def test_without_a_verifier_an_anchored_proof_is_refused(proof: Proof) -> None:
    with pytest.raises(InvalidProofError, match="anchor verifier"):
        verify_proof(replace(proof, anchors=(STAMPED,)), proof.subject.digests)


def test_anchors_do_not_excuse_a_changed_file(proof: Proof) -> None:
    anchored = replace(proof, anchors=(STAMPED,))
    other = replace(proof.subject.digests, size=proof.subject.digests.size + 1)

    with pytest.raises(FileMismatchError):
        verify_proof(anchored, other, anchor_verifier=Recorder())
