# SPDX-License-Identifier: AGPL-3.0-or-later
"""The providers behind the anchor interface, on the frozen vectors: no network."""

import json
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.x509 import load_pem_x509_certificates
from fake_network import Network
from ots_vectors import CONFIRMED, CONFIRMED_ANCHOR, PENDING_ANCHOR, PENDING_ROOT, ROOT_HASH

from seal.anchors import providers
from seal.anchors.errors import AnchorError
from seal.anchors.providers import PROVIDERS, Anchors, complete_anchors
from seal.anchors.tsa import FREETSA
from seal.core.anchor import ANCHOR_ORDER, Anchor, AnchorDate, Rfc3161Anchor

VECTORS: dict[str, Any] = json.loads(
    (Path(__file__).parents[1] / "vectors" / "rfc3161.json").read_text(encoding="utf-8")
)
STAMPED_ROOT = bytes.fromhex(VECTORS["root_hash"])
TOKEN = bytes.fromhex(VECTORS["valid_token"])
STAMPED = Rfc3161Anchor(tsa="freetsa.org", token=TOKEN)


def test_the_pinned_root_is_the_published_one() -> None:
    (root,) = load_pem_x509_certificates(FREETSA.root_pem)
    fingerprint = root.fingerprint(hashes.SHA256()).hex()
    assert fingerprint == "a6379e7cecc05faa3cbf076013d745e327bbbaa38c0b9af22469d4701d18aabc"


def test_there_is_one_provider_for_each_type_in_proof_order() -> None:
    assert tuple(provider.anchor_type for provider in PROVIDERS) == ANCHOR_ORDER


def test_a_token_is_checked_against_the_pinned_root(monkeypatch: pytest.MonkeyPatch) -> None:
    Network(monkeypatch, {})
    date = Anchors().verify(STAMPED, STAMPED_ROOT)
    assert date.authority == "freetsa.org"
    assert date.time is not None
    assert date.time.isoformat() == VECTORS["gen_time"]


def test_a_block_and_a_pending_anchor_are_dated_or_not(monkeypatch: pytest.MonkeyPatch) -> None:
    Network(monkeypatch, {})
    date = Anchors().verify(CONFIRMED_ANCHOR, ROOT_HASH)
    assert date.block_hash is not None
    assert date.block_hash.hex() == CONFIRMED["block_hash"]
    assert Anchors().verify(PENDING_ANCHOR, PENDING_ROOT) == AnchorDate(time=None)


@pytest.mark.parametrize(
    "anchor",
    [replace(STAMPED, tsa="freetsa.orh"), replace(STAMPED, tsa="attacker.example")],
    ids=["flipped-bit", "other"],
)
def test_an_unknown_authority_is_refused(anchor: Rfc3161Anchor) -> None:
    with pytest.raises(AnchorError, match="no trusted root"):
        Anchors().verify(anchor, STAMPED_ROOT)


def test_a_type_without_provider_is_refused() -> None:
    with pytest.raises(AnchorError, match="cannot check"):
        Anchors(providers=()).verify(STAMPED, STAMPED_ROOT)


class Fake:
    """A provider that records its calls, and fails on demand."""

    def __init__(self, kind: str, anchor: Anchor, *, broken: bool = False) -> None:
        self.anchor_type = kind
        self.anchor = anchor
        self.broken = broken
        self.calls: list[str] = []

    def request(self, root_hash: bytes) -> Anchor:
        return self._answer("request")

    def complete(self, anchor: Anchor, root_hash: bytes) -> Anchor:
        return self._answer("complete")

    def verify(self, anchor: Anchor, root_hash: bytes) -> AnchorDate:
        raise NotImplementedError

    def _answer(self, call: str) -> Anchor:
        self.calls.append(call)
        if self.broken:
            raise AnchorError("down")
        return self.anchor


def test_missing_anchors_are_requested_and_present_ones_completed() -> None:
    first = Fake("opentimestamps", CONFIRMED_ANCHOR)
    second = Fake("rfc3161", STAMPED)

    anchors, failures = complete_anchors(ROOT_HASH, (PENDING_ANCHOR,), (first, second))

    assert anchors == (CONFIRMED_ANCHOR, STAMPED)
    assert failures == []
    assert (first.calls, second.calls) == (["complete"], ["request"])


@pytest.mark.parametrize("present", [(), (PENDING_ANCHOR,)])
def test_a_failure_loses_nothing_and_stops_nothing(present: tuple[Anchor, ...]) -> None:
    providers = (
        Fake("opentimestamps", CONFIRMED_ANCHOR, broken=True),
        Fake("rfc3161", STAMPED),
    )

    anchors, failures = complete_anchors(ROOT_HASH, present, providers)

    assert anchors == (*present, STAMPED)
    assert len(failures) == 1


def test_a_new_token_that_does_not_verify_is_not_kept(monkeypatch: pytest.MonkeyPatch) -> None:
    # request_anchor does not check the signature: the provider must, before it keeps it.
    junk = Rfc3161Anchor(tsa="freetsa.org", token=b"junk")
    monkeypatch.setattr(providers, "request_anchor", lambda *_args: junk)
    with pytest.raises(AnchorError):
        PROVIDERS[1].request(STAMPED_ROOT)
