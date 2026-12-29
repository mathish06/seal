# SPDX-License-Identifier: AGPL-3.0-or-later
"""Bitcoin block headers: the offline proof of work check, and the two explorers.

The headers come from tests/vectors/opentimestamps.json, copied from the real chain.
"""

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from bitcoin.core.serialize import uint256_from_compact
from fake_network import Answer, Network

from seal.anchors import bitcoin
from seal.anchors.bitcoin import (
    CONFIRMATIONS,
    EXPLORERS,
    MAX_TARGET,
    _target,
    check_block_header,
    fetch_block_header,
)
from seal.anchors.errors import AnchorError

VECTORS: dict[str, Any] = json.loads(
    (Path(__file__).parents[1] / "vectors" / "opentimestamps.json").read_text(encoding="utf-8")
)
CONFIRMED: dict[str, Any] = VECTORS["confirmed"]
HEADER = bytes.fromhex(CONFIRMED["block_header"])
EASY_HEADER = bytes.fromhex(VECTORS["easy_block_header"])
HEIGHT: int = CONFIRMED["height"]
BLOCK_HASH: str = CONFIRMED["block_hash"]
TIP = HEIGHT + CONFIRMATIONS - 1  # just enough blocks on top
FIRST, SECOND = EXPLORERS


def explorer_answers(tip: int = TIP, header: bytes = HEADER) -> dict[str, Answer]:
    answers: dict[str, Answer] = {}
    for explorer in EXPLORERS:
        answers[f"{explorer}/blocks/tip/height"] = str(tip).encode()
        answers[f"{explorer}/block-height/{HEIGHT}"] = BLOCK_HASH.encode()
        answers[f"{explorer}/block/{BLOCK_HASH}/header"] = header.hex().encode()
    return answers


def test_a_real_header_is_read() -> None:
    header = check_block_header(HEADER)
    assert header.block_hash.hex() == BLOCK_HASH
    assert header.merkle_root == HEADER[36:68]
    assert header.time.isoformat() == CONFIRMED["time"]


def test_no_header_with_a_flipped_bit_is_accepted() -> None:
    for bit in range(8 * len(HEADER)):
        header = bytearray(HEADER)
        header[bit // 8] ^= 1 << bit % 8
        with pytest.raises(AnchorError):
            check_block_header(bytes(header))


def test_a_header_of_low_difficulty_is_refused() -> None:
    # The genesis block: a genuine proof of work, far too cheap to date anything.
    with pytest.raises(AnchorError, match="difficulty"):
        check_block_header(EASY_HEADER)


def test_a_header_dated_before_the_floor_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    # Only mining could make such a header, so the floor is moved past the real one instead.
    monkeypatch.setattr(bitcoin, "MIN_TIME", datetime(2100, 1, 1, tzinfo=UTC))
    with pytest.raises(AnchorError, match="dated before"):
        check_block_header(HEADER)


@pytest.mark.parametrize("bits", [0, 0x17800001, 0xFF7FFFFF], ids=["zero", "negative", "huge"])
def test_a_senseless_target_is_refused(bits: int) -> None:
    header = HEADER[:72] + bits.to_bytes(4, "little") + HEADER[76:]
    with pytest.raises(AnchorError, match="difficulty"):
        check_block_header(header)


@pytest.mark.parametrize("length", [0, 79, 81])
def test_a_header_of_the_wrong_length_is_refused(length: int) -> None:
    with pytest.raises(AnchorError, match="80 bytes"):
        check_block_header(bytes(length))


@pytest.mark.parametrize("bits", [0x1D00FFFF, 0x1702FFFF, 0x03123456, 0x02123456, 0x01003456])
def test_targets_match_python_bitcoinlib(bits: int) -> None:
    assert _target(bits) == uint256_from_compact(bits)


def test_the_floor_is_below_the_difficulty_of_the_real_block() -> None:
    assert _target(int.from_bytes(HEADER[72:76], "little")) < MAX_TARGET


def test_two_explorers_that_agree_give_the_header(monkeypatch: pytest.MonkeyPatch) -> None:
    network = Network(monkeypatch, explorer_answers())
    assert fetch_block_header(HEIGHT, timeout=1.0) == HEADER
    assert len(network.urls) == 6


@pytest.mark.parametrize("late", EXPLORERS)
def test_a_block_is_too_new_until_both_have_enough_confirmations(
    monkeypatch: pytest.MonkeyPatch, late: str
) -> None:
    answers = explorer_answers() | {f"{late}/blocks/tip/height": str(TIP - 1).encode()}
    Network(monkeypatch, answers)
    assert fetch_block_header(HEIGHT, timeout=1.0) is None


def test_explorers_that_disagree_are_not_believed(monkeypatch: pytest.MonkeyPatch) -> None:
    other = {f"{SECOND}/block/{BLOCK_HASH}/header": EASY_HEADER.hex().encode()}
    Network(monkeypatch, explorer_answers() | other)
    with pytest.raises(AnchorError, match="disagree"):
        fetch_block_header(HEIGHT, timeout=1.0)


@pytest.mark.parametrize(
    ("path", "answer"),
    [
        ("blocks/tip/height", b"-1"),
        ("blocks/tip/height", b"1" * 10),
        (f"block-height/{HEIGHT}", b"../../secret"),
        (f"block-height/{HEIGHT}", BLOCK_HASH.upper().encode()),
        (f"block/{BLOCK_HASH}/header", b"00" * 81),
        (f"block/{BLOCK_HASH}/header", b"<html>"),
        ("blocks/tip/height", 500),
        (f"block-height/{HEIGHT}", 404),
    ],
)
def test_an_unexpected_explorer_answer_is_an_anchor_error(
    monkeypatch: pytest.MonkeyPatch, path: str, answer: Answer
) -> None:
    # The fake network also fails the test if a bad block hash ends up in a URL.
    Network(monkeypatch, explorer_answers() | {f"{FIRST}/{path}": answer})
    with pytest.raises(AnchorError):
        fetch_block_header(HEIGHT, timeout=1.0)
