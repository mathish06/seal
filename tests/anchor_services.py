# SPDX-License-Identifier: AGPL-3.0-or-later
"""Stand-ins for the calendar and the TSA, and what the anchor command tests share."""

from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path

import pytest
from typer.testing import CliRunner, Result

from seal.anchors.errors import AnchorError
from seal.anchors.providers import PROVIDERS
from seal.cli import app
from seal.core.anchor import Anchor, AnchorDate, OpenTimestampsAnchor, Rfc3161Anchor
from seal.core.codec import decode_proof

runner = CliRunner()
DATE = datetime(2026, 12, 29, 12, 0, tzinfo=UTC)
WAITING = OpenTimestampsAnchor(ots=b"waiting")
CONFIRMED = OpenTimestampsAnchor(ots=b"confirmed", block_header=bytes(80))
TOKEN = Rfc3161Anchor(tsa="freetsa.org", token=b"token")


def run(*args: object) -> Result:
    return runner.invoke(app, [str(arg) for arg in args])


def proof_of(path: Path) -> Path:
    return path.with_name(path.name + ".seal.json")


class Services:
    """Stand-ins for the calendar and the TSA, behind the real providers."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self.monkeypatch = monkeypatch
        self.calls: list[str] = []
        self.down: set[str] = set()
        ots, tsa = PROVIDERS
        for provider, new in ((ots, WAITING), (tsa, TOKEN)):
            monkeypatch.setattr(provider, "request", self._request(provider.anchor_type, new))
        monkeypatch.setattr(ots, "complete", self._complete_ots)
        monkeypatch.setattr(tsa, "complete", self._complete_token)
        monkeypatch.setattr(ots, "verify", _verify_ots)
        monkeypatch.setattr(tsa, "verify", _verify_token)

    def _call(self, name: str, kind: str) -> None:
        self.calls.append(f"{name} {kind}")
        if kind in self.down:
            raise AnchorError(f"{kind} is down\x07")

    def _request(self, kind: str, new: Anchor) -> Callable[[bytes], Anchor]:
        def request(root_hash: bytes) -> Anchor:
            self._call("request", kind)
            return new

        return request

    def _complete_ots(self, anchor: Anchor, root_hash: bytes) -> Anchor:
        self._call("complete", "opentimestamps")
        return CONFIRMED

    def _complete_token(self, anchor: Anchor, root_hash: bytes) -> Anchor:
        self._call("complete", "rfc3161")
        return anchor


def _verify_ots(anchor: Anchor, root_hash: bytes) -> AnchorDate:
    if anchor == WAITING:
        return AnchorDate(time=None)
    if anchor != CONFIRMED:
        raise AnchorError("bad ots")
    return AnchorDate(time=DATE, block_hash=bytes(32))


def _verify_token(anchor: Anchor, root_hash: bytes) -> AnchorDate:
    if anchor != TOKEN:
        raise AnchorError("bad token")
    return AnchorDate(time=DATE, authority="freetsa.org")


def anchors_of(path: Path) -> tuple[Anchor, ...]:
    return decode_proof(proof_of(path).read_bytes()).anchors
