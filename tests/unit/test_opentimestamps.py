# SPDX-License-Identifier: AGPL-3.0-or-later
"""OpenTimestamps anchors: submitting, upgrading and checking offline.

Built on tests/vectors/opentimestamps.json (genuine calendar answers and a real Bitcoin
block, frozen by generate_opentimestamps.py): no test here reaches the network.
"""

import hashlib
from typing import Any

import pytest
from fake_network import Answer, Network
from opentimestamps.core.notary import BitcoinBlockHeaderAttestation, PendingAttestation
from opentimestamps.core.op import OpAppend, OpSHA1
from opentimestamps.core.serialize import (
    BytesSerializationContext,
)
from opentimestamps.core.timestamp import DetachedTimestampFile, Timestamp
from ots_vectors import (
    ANSWER,
    CALENDAR,
    CALENDAR_URL,
    CONFIRMED,
    CONFIRMED_ANCHOR,
    DIGEST,
    EASY_HEADER,
    HEADER,
    HEIGHT,
    OTS,
    PENDING,
    PENDING_ANCHOR,
    PENDING_ROOT,
    ROOT_HASH,
    WAITING,
    calendar_answers,
    explorers,
    freeze_nonce,
    ots_file,
    waiting_for,
)

from seal.anchors.bitcoin import EXPLORERS
from seal.anchors.errors import AnchorError
from seal.anchors.opentimestamps import AGGREGATORS, CALENDARS, submit, upgrade, verify_anchor
from seal.core.anchor import OpenTimestampsAnchor


def flipped(data: bytes, bit: int) -> bytes:
    copy = bytearray(data)
    copy[bit // 8] ^= 1 << bit % 8
    return bytes(copy)


def test_a_confirmed_anchor_gives_the_date_of_its_block() -> None:
    date = verify_anchor(CONFIRMED_ANCHOR, ROOT_HASH)
    assert date is not None
    assert date.time.isoformat() == CONFIRMED["time"]
    assert date.block_hash.hex() == CONFIRMED["block_hash"]


@pytest.mark.parametrize(
    ("anchor", "root_hash"), [(WAITING, ROOT_HASH), (PENDING_ANCHOR, PENDING_ROOT)]
)
def test_a_pending_anchor_gives_no_date(anchor: OpenTimestampsAnchor, root_hash: bytes) -> None:
    assert verify_anchor(anchor, root_hash) is None


@pytest.mark.parametrize("anchor", [CONFIRMED_ANCHOR, WAITING, PENDING_ANCHOR])
def test_an_anchor_about_another_root_hash_is_refused(anchor: OpenTimestampsAnchor) -> None:
    with pytest.raises(AnchorError, match="something else"):
        verify_anchor(anchor, bytes(32))


def test_a_flipped_bit_in_the_header_is_refused() -> None:
    for bit in range(8 * len(HEADER)):
        anchor = OpenTimestampsAnchor(ots=OTS, block_header=flipped(HEADER, bit))
        with pytest.raises(AnchorError):
            verify_anchor(anchor, ROOT_HASH)


def test_only_the_block_height_can_change_in_a_confirmed_ots_file() -> None:
    """The height is the last field of the file: nothing offline can check it."""
    date = verify_anchor(CONFIRMED_ANCHOR, ROOT_HASH)
    accepted = set()
    for bit in range(8 * len(OTS)):
        try:
            other = verify_anchor(
                OpenTimestampsAnchor(ots=flipped(OTS, bit), block_header=HEADER), ROOT_HASH
            )
        except AnchorError:
            continue
        assert other == date
        accepted.add(bit // 8)
    height_size = (HEIGHT.bit_length() + 6) // 7  # a LEB128 integer
    assert accepted <= set(range(len(OTS) - height_size, len(OTS)))


def test_a_flipped_bit_in_a_pending_ots_file_never_crashes() -> None:
    """A pending anchor vouches for nothing, so a change may go unnoticed. What must hold:
    still no date, or AnchorError, and no other exception out of the parsing library."""
    ots = PENDING_ANCHOR.ots
    for bit in range(8 * len(ots)):
        try:
            date = verify_anchor(OpenTimestampsAnchor(ots=flipped(ots, bit)), PENDING_ROOT)
        except AnchorError:
            continue
        assert date is None


def test_a_header_of_low_difficulty_dates_nothing() -> None:
    with pytest.raises(AnchorError, match="difficulty"):
        verify_anchor(OpenTimestampsAnchor(ots=OTS, block_header=EASY_HEADER), ROOT_HASH)


def test_a_path_that_stops_elsewhere_is_refused() -> None:
    def build(stamp: Any) -> None:  # noqa: ANN401
        stamp.attestations.add(BitcoinBlockHeaderAttestation(HEIGHT))

    anchor = OpenTimestampsAnchor(ots=ots_file(build), block_header=HEADER)
    with pytest.raises(AnchorError, match="does not lead"):
        verify_anchor(anchor, ROOT_HASH)


def _sha1_file() -> bytes:
    stamp = Timestamp(hashlib.sha1(ROOT_HASH, usedforsecurity=False).digest())
    stamp.attestations.add(PendingAttestation(CALENDAR))
    context = BytesSerializationContext()
    DetachedTimestampFile(OpSHA1(), stamp).serialize(context)
    return bytes(context.getbytes())


def _too_deep() -> bytes:
    start = OTS[: OTS.index(DIGEST) + len(DIGEST)]
    return start + b"\x08" * 2000 + WAITING.ots[len(start) :]


@pytest.mark.parametrize(
    "ots",
    [b"x", OTS[:-1], OTS + b"\x00", _sha1_file(), _too_deep()],
    ids=["garbage", "truncated", "trailing", "sha1", "too-deep"],
)
def test_a_malformed_ots_file_is_an_anchor_error(ots: bytes) -> None:
    with pytest.raises(AnchorError):
        verify_anchor(OpenTimestampsAnchor(ots=ots), ROOT_HASH)


def test_submit_returns_the_answers_of_the_calendars(monkeypatch: pytest.MonkeyPatch) -> None:
    network = Network(monkeypatch, calendar_answers())
    freeze_nonce(monkeypatch)
    anchor = submit(PENDING_ROOT)
    assert anchor == PENDING_ANCHOR
    assert network.urls == [f"{url}/digest" for url in AGGREGATORS]
    # Neither the root hash nor its digest leaves the machine.
    digest = hashlib.sha256(PENDING_ROOT).digest()
    nonce = bytes.fromhex(PENDING["nonce"])
    assert set(network.sent.values()) == {hashlib.sha256(digest + nonce).digest()}


def test_the_calendars_of_a_new_anchor_are_the_known_ones() -> None:
    assert set(PENDING["calendars"]) == CALENDARS


def test_one_calendar_is_enough(monkeypatch: pytest.MonkeyPatch) -> None:
    first, second, third, _answering = [f"{url}/digest" for url in AGGREGATORS]
    broken: dict[str, Answer] = {first: 500, second: b"not a timestamp", third: bytes(2049)}
    Network(monkeypatch, calendar_answers() | broken)
    freeze_nonce(monkeypatch)
    anchor = submit(PENDING_ROOT)
    assert verify_anchor(anchor, PENDING_ROOT) is None
    assert len(anchor.ots) < len(PENDING_ANCHOR.ots)


def test_no_calendar_at_all_is_an_error(monkeypatch: pytest.MonkeyPatch) -> None:
    Network(monkeypatch, {f"{url}/digest": 500 for url in AGGREGATORS})
    with pytest.raises(AnchorError, match="no calendar"):
        submit(PENDING_ROOT)


def test_upgrade_confirms_an_anchor(monkeypatch: pytest.MonkeyPatch) -> None:
    network = Network(monkeypatch, explorers() | {CALENDAR_URL: ANSWER})
    assert upgrade(WAITING, ROOT_HASH) == CONFIRMED_ANCHOR
    assert network.urls[0] == CALENDAR_URL


def test_upgrade_keeps_only_the_path_to_the_block(monkeypatch: pytest.MonkeyPatch) -> None:
    other = "https://bob.btc.calendar.opentimestamps.org"

    def build(stamp: Any) -> None:  # noqa: ANN401
        stamp.attestations.add(PendingAttestation(CALENDAR))
        stamp.ops.add(OpAppend(b"x")).attestations.add(PendingAttestation(other))

    other_url = f"{other}/timestamp/{(DIGEST + b'x').hex()}"
    Network(monkeypatch, explorers() | {CALENDAR_URL: ANSWER, other_url: 404})
    assert upgrade(OpenTimestampsAnchor(ots=ots_file(build)), ROOT_HASH) == CONFIRMED_ANCHOR


def test_a_confirmed_anchor_needs_no_upgrade(monkeypatch: pytest.MonkeyPatch) -> None:
    Network(monkeypatch, {})
    assert upgrade(CONFIRMED_ANCHOR, ROOT_HASH) is CONFIRMED_ANCHOR


def test_an_anchor_stays_pending_while_no_block_holds_it(monkeypatch: pytest.MonkeyPatch) -> None:
    Network(monkeypatch, {CALENDAR_URL: 404})
    assert upgrade(WAITING, ROOT_HASH) is WAITING


def test_an_anchor_stays_pending_while_the_block_is_new(monkeypatch: pytest.MonkeyPatch) -> None:
    Network(monkeypatch, explorers(tip=HEIGHT) | {CALENDAR_URL: ANSWER})
    assert upgrade(WAITING, ROOT_HASH) is WAITING


@pytest.mark.parametrize("answer", [500, b"not a timestamp"], ids=["unreachable", "garbage"])
def test_an_upgrade_that_cannot_know_is_an_error(
    monkeypatch: pytest.MonkeyPatch, answer: Answer
) -> None:
    Network(monkeypatch, {CALENDAR_URL: answer})
    with pytest.raises(AnchorError):
        upgrade(WAITING, ROOT_HASH)


@pytest.mark.parametrize(
    "url",
    [
        "https://attacker.example",
        "http://alice.btc.calendar.opentimestamps.org",
        "https://alice.btc.calendar.opentimestamps.org.attacker.example",
        "https://alice.btc.calendar.opentimestamps.org:8443",
    ],
)
def test_an_unknown_calendar_is_never_contacted(monkeypatch: pytest.MonkeyPatch, url: str) -> None:
    Network(monkeypatch, {})
    with pytest.raises(AnchorError, match="no calendar that seal knows"):
        upgrade(waiting_for(url), ROOT_HASH)


def test_a_block_that_does_not_hold_the_timestamp_is_an_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    stamp = Timestamp(DIGEST)
    stamp.attestations.add(BitcoinBlockHeaderAttestation(HEIGHT))
    context = BytesSerializationContext()
    stamp.serialize(context)
    Network(monkeypatch, explorers() | {CALENDAR_URL: bytes(context.getbytes())})
    with pytest.raises(AnchorError, match="does not hold"):
        upgrade(WAITING, ROOT_HASH)


def test_explorers_cannot_confirm_with_an_easy_header(monkeypatch: pytest.MonkeyPatch) -> None:
    Network(monkeypatch, explorers(header=EASY_HEADER) | {CALENDAR_URL: ANSWER})
    with pytest.raises(AnchorError, match="difficulty"):
        upgrade(WAITING, ROOT_HASH)


def test_the_requests_a_proof_can_cause_are_bounded(monkeypatch: pytest.MonkeyPatch) -> None:
    anchor = waiting_for(*[CALENDAR] * 40)
    urls = {
        f"{CALENDAR}/timestamp/{hashlib.sha256(DIGEST + bytes([index])).hexdigest()}": 404
        for index in range(40)
    }
    network = Network(monkeypatch, urls)
    assert upgrade(anchor, ROOT_HASH) is anchor
    assert len(network.urls) == 16


def test_the_blocks_a_proof_can_ask_about_are_bounded(monkeypatch: pytest.MonkeyPatch) -> None:
    def build(stamp: Any) -> None:  # noqa: ANN401
        for height in range(40):
            stamp.ops.add(OpAppend(bytes([height]))).attestations.add(
                BitcoinBlockHeaderAttestation(10**6 + height)
            )

    tips: dict[str, Answer] = {f"{url}/blocks/tip/height": b"1" for url in EXPLORERS}
    network = Network(monkeypatch, tips)
    anchor = OpenTimestampsAnchor(ots=ots_file(build))
    assert upgrade(anchor, ROOT_HASH) is anchor
    assert len(network.urls) == 17
