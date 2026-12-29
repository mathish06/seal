# SPDX-License-Identifier: AGPL-3.0-or-later
"""The OpenTimestamps vectors, and what the tests build around them."""

import hashlib
import json
import secrets
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from fake_network import Answer
from opentimestamps.core.notary import PendingAttestation
from opentimestamps.core.op import OpAppend, OpSHA256
from opentimestamps.core.serialize import BytesSerializationContext
from opentimestamps.core.timestamp import DetachedTimestampFile, Timestamp

from seal.anchors.bitcoin import CONFIRMATIONS, EXPLORERS
from seal.core.anchor import OpenTimestampsAnchor

VECTORS: dict[str, Any] = json.loads(
    (Path(__file__).parent / "vectors" / "opentimestamps.json").read_text(encoding="utf-8")
)
CONFIRMED: dict[str, Any] = VECTORS["confirmed"]
PENDING: dict[str, Any] = VECTORS["pending"]
ROOT_HASH = bytes.fromhex(CONFIRMED["root_hash"])
DIGEST = hashlib.sha256(ROOT_HASH).digest()
HEADER = bytes.fromhex(CONFIRMED["block_header"])
EASY_HEADER = bytes.fromhex(VECTORS["easy_block_header"])
OTS = bytes.fromhex(CONFIRMED["ots"])
WAITING = OpenTimestampsAnchor(ots=bytes.fromhex(CONFIRMED["waiting_ots"]))
CONFIRMED_ANCHOR = OpenTimestampsAnchor(ots=OTS, block_header=HEADER)
CALENDAR: str = CONFIRMED["calendar"]
CALENDAR_URL = f"{CALENDAR}/timestamp/{DIGEST.hex()}"
ANSWER = bytes.fromhex(CONFIRMED["calendar_answer"])
HEIGHT: int = CONFIRMED["height"]
PENDING_ROOT = bytes.fromhex(PENDING["root_hash"])
PENDING_ANCHOR = OpenTimestampsAnchor(ots=bytes.fromhex(PENDING["ots"]))


def explorers(tip: int = HEIGHT + CONFIRMATIONS - 1, header: bytes = HEADER) -> dict[str, Answer]:
    answers: dict[str, Answer] = {}
    block_hash = CONFIRMED["block_hash"]
    for explorer in EXPLORERS:
        answers[f"{explorer}/blocks/tip/height"] = str(tip).encode()
        answers[f"{explorer}/block-height/{HEIGHT}"] = block_hash.encode()
        answers[f"{explorer}/block/{block_hash}/header"] = header.hex().encode()
    return answers


def ots_file(build: Callable[[Any], None], digest: bytes = DIGEST) -> bytes:
    """An .ots file about `digest`, with whatever `build` adds to it."""
    stamp = Timestamp(digest)
    build(stamp)
    context = BytesSerializationContext()
    DetachedTimestampFile(OpSHA256(), stamp).serialize(context)
    return bytes(context.getbytes())


def waiting_for(*calendars: str) -> OpenTimestampsAnchor:
    def build(stamp: Any) -> None:  # noqa: ANN401 (the library is untyped)
        for index, url in enumerate(calendars):
            branch = stamp.ops.add(OpAppend(bytes([index]))).ops.add(OpSHA256())
            branch.attestations.add(PendingAttestation(url))

    return OpenTimestampsAnchor(ots=ots_file(build))


def calendar_answers() -> dict[str, Answer]:
    return {f"{url}/digest": bytes.fromhex(body) for url, body in PENDING["answers"].items()}


def freeze_nonce(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(secrets, "token_bytes", lambda _size: bytes.fromhex(PENDING["nonce"]))
