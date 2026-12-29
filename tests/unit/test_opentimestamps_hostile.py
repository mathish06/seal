# SPDX-License-Identifier: AGPL-3.0-or-later
"""OpenTimestamps against servers and proofs that lie: none may spoil an anchor."""

import hashlib
import io
import urllib.error
import urllib.request
from collections.abc import Callable
from http.client import HTTPMessage
from typing import Any

import pytest
from fake_network import Answer, Network
from opentimestamps.core.notary import BitcoinBlockHeaderAttestation, PendingAttestation
from opentimestamps.core.op import OpAppend, OpSHA256
from opentimestamps.core.serialize import (
    BytesDeserializationContext,
    BytesSerializationContext,
)
from opentimestamps.core.timestamp import DetachedTimestampFile, Timestamp
from ots_vectors import (
    ANSWER,
    CALENDAR,
    CALENDAR_URL,
    CONFIRMED_ANCHOR,
    DIGEST,
    EASY_HEADER,
    HEIGHT,
    OTS,
    PENDING,
    PENDING_ROOT,
    ROOT_HASH,
    calendar_answers,
    explorers,
    freeze_nonce,
    ots_file,
    waiting_for,
)

from seal.anchors.bitcoin import EXPLORERS
from seal.anchors.errors import AnchorError
from seal.anchors.http import _OPENER
from seal.anchors.opentimestamps import AGGREGATORS, CALENDARS, submit, upgrade, verify_anchor
from seal.core.anchor import OpenTimestampsAnchor


def aggregator_answer(build: Callable[[Any], None]) -> bytes:
    """What an aggregator sends back to submit(PENDING_ROOT) with the frozen nonce."""
    digest = hashlib.sha256(PENDING_ROOT).digest()
    stamp = Timestamp(hashlib.sha256(digest + bytes.fromhex(PENDING["nonce"])).digest())
    build(stamp)
    context = BytesSerializationContext()
    stamp.serialize(context)
    return bytes(context.getbytes())


def submit_with_a_hostile_first(
    monkeypatch: pytest.MonkeyPatch, build: Callable[[Any], None]
) -> OpenTimestampsAnchor:
    hostile = {f"{AGGREGATORS[0]}/digest": aggregator_answer(build)}
    Network(monkeypatch, calendar_answers() | hostile)
    freeze_nonce(monkeypatch)
    return submit(PENDING_ROOT)


def attestations(anchor: OpenTimestampsAnchor) -> list[Any]:
    context = BytesDeserializationContext(anchor.ots)
    stamp = DetachedTimestampFile.deserialize(context).timestamp
    return [item for _message, item in stamp.all_attestations()]


def _deep(stamp: Any) -> None:  # noqa: ANN401
    for _level in range(255):
        stamp = stamp.ops.add(OpSHA256())
    stamp.attestations.add(PendingAttestation(CALENDAR))


def _blocks(stamp: Any) -> None:  # noqa: ANN401
    stamp.attestations.add(PendingAttestation(CALENDAR))
    for height in range(1, 6):
        stamp.ops.add(OpAppend(bytes([height]))).attestations.add(
            BitcoinBlockHeaderAttestation(height)
        )


def _stranger(stamp: Any) -> None:  # noqa: ANN401
    stamp.attestations.add(PendingAttestation("https://attacker.example"))


def _crowd(stamp: Any) -> None:  # noqa: ANN401
    for index in range(20):
        stamp.ops.add(OpAppend(bytes([index]))).attestations.add(PendingAttestation(CALENDAR))


@pytest.mark.parametrize("build", [_deep, _blocks, _stranger, _crowd])
def test_one_hostile_answer_cannot_spoil_a_new_anchor(
    monkeypatch: pytest.MonkeyPatch, build: Callable[[Any], None]
) -> None:
    anchor = submit_with_a_hostile_first(monkeypatch, build)
    assert verify_anchor(anchor, PENDING_ROOT) is None  # it can be read back
    kept = attestations(anchor)
    assert all(isinstance(item, PendingAttestation) for item in kept)
    uris = [item.uri for item in kept]
    assert set(uris) <= CALENDARS
    # The three honest answers are there, and at most one path more from the hostile one.
    assert len(uris) in {3, 4}


def test_an_answer_naming_only_strangers_is_no_answer(monkeypatch: pytest.MonkeyPatch) -> None:
    answers: dict[str, Answer] = {f"{url}/digest": 500 for url in AGGREGATORS}
    answers[f"{AGGREGATORS[0]}/digest"] = aggregator_answer(_stranger)
    Network(monkeypatch, answers)
    freeze_nonce(monkeypatch)
    with pytest.raises(AnchorError, match="no calendar accepted"):
        submit(PENDING_ROOT)


def test_one_calendar_cannot_hide_the_block_of_another(monkeypatch: pytest.MonkeyPatch) -> None:
    other = "https://bob.btc.calendar.opentimestamps.org"

    def build(stamp: Any) -> None:  # noqa: ANN401
        stamp.attestations.add(PendingAttestation(CALENDAR))
        stamp.attestations.add(PendingAttestation(other))

    def lies(stamp: Any) -> None:  # noqa: ANN401
        for height in range(1, 40):
            stamp.ops.add(OpAppend(bytes([height]))).attestations.add(
                BitcoinBlockHeaderAttestation(height)
            )

    lie = Timestamp(DIGEST)
    lies(lie)
    context = BytesSerializationContext()
    lie.serialize(context)
    answers: dict[str, Answer] = {
        CALENDAR_URL: bytes(context.getbytes()),
        f"{other}/timestamp/{DIGEST.hex()}": ANSWER,
    }
    # The explorers know nothing of blocks 1 to 39: the lies are refused one by one.
    for explorer in EXPLORERS:
        answers |= {f"{explorer}/block-height/{height}": 404 for height in range(1, 40)}
    Network(monkeypatch, explorers() | answers)
    anchor = OpenTimestampsAnchor(ots=ots_file(build))
    assert upgrade(anchor, ROOT_HASH) == CONFIRMED_ANCHOR


def test_one_calendar_cannot_use_up_the_requests(monkeypatch: pytest.MonkeyPatch) -> None:
    other = "https://finney.calendar.eternitywall.com"  # sorts after CALENDAR
    anchor = waiting_for(*[CALENDAR] * 40, other)
    urls: dict[str, Answer] = {
        f"{CALENDAR}/timestamp/{hashlib.sha256(DIGEST + bytes([index])).hexdigest()}": 404
        for index in range(40)
    }
    urls[f"{other}/timestamp/{hashlib.sha256(DIGEST + bytes([40])).hexdigest()}"] = 404
    network = Network(monkeypatch, urls)
    assert upgrade(anchor, ROOT_HASH) is anchor
    assert any(url.startswith(other) for url in network.urls)


@pytest.mark.parametrize(
    ("anchor", "root_hash"),
    [
        (CONFIRMED_ANCHOR, bytes(32)),
        (OpenTimestampsAnchor(ots=OTS, block_header=EASY_HEADER), ROOT_HASH),
    ],
    ids=["other-root", "easy-header"],
)
def test_upgrade_checks_a_confirmed_anchor(
    monkeypatch: pytest.MonkeyPatch, anchor: OpenTimestampsAnchor, root_hash: bytes
) -> None:
    Network(monkeypatch, {})
    with pytest.raises(AnchorError):
        upgrade(anchor, root_hash)


def _squatter(prefix: bytes) -> Callable[[Any], None]:
    """One made up path for each known calendar, sorting before the honest ones."""

    def build(stamp: Any) -> None:  # noqa: ANN401
        for index, url in enumerate(sorted(CALENDARS)):
            branch = stamp.ops.add(OpAppend(prefix + bytes([index])))
            branch.attestations.add(PendingAttestation(url))

    return build


def test_two_hostile_aggregators_cannot_keep_a_calendar_from_being_asked(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    hostile: dict[str, Answer] = {
        f"{AGGREGATORS[index]}/digest": aggregator_answer(_squatter(bytes([0, index])))
        for index in range(2)
    }
    Network(monkeypatch, calendar_answers() | hostile)
    freeze_nonce(monkeypatch)
    anchor = submit(PENDING_ROOT)

    asked: list[str] = []

    def not_yet(request: urllib.request.Request, timeout: float) -> io.BytesIO:
        asked.append(request.full_url)
        raise urllib.error.HTTPError(request.full_url, 404, "not yet", HTTPMessage(), io.BytesIO())

    monkeypatch.setattr(_OPENER, "open", not_yet)
    assert upgrade(anchor, PENDING_ROOT) is anchor
    # Eight made up entries and the two honest ones: all of them are asked.
    assert len(asked) == len(attestations(anchor)) == 10


def test_the_earliest_block_is_tried_first(monkeypatch: pytest.MonkeyPatch) -> None:
    other = "https://bob.btc.calendar.opentimestamps.org"  # asked after CALENDAR
    later = Timestamp(DIGEST)
    later.attestations.add(BitcoinBlockHeaderAttestation(HEIGHT + 1))
    context = BytesSerializationContext()
    later.serialize(context)
    answers: dict[str, Answer] = {
        CALENDAR_URL: bytes(context.getbytes()),
        f"{other}/timestamp/{DIGEST.hex()}": ANSWER,
    }
    network = Network(monkeypatch, explorers() | answers)

    def build(stamp: Any) -> None:  # noqa: ANN401
        stamp.attestations.add(PendingAttestation(CALENDAR))
        stamp.attestations.add(PendingAttestation(other))

    assert upgrade(OpenTimestampsAnchor(ots=ots_file(build)), ROOT_HASH) == CONFIRMED_ANCHOR
    # Two calendars, then the three requests to each explorer: none about the later block.
    assert len(network.urls) == 8
