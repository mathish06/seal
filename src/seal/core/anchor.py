# SPDX-License-Identifier: AGPL-3.0-or-later
"""Anchors: what third parties state about the root hash of a tree head.

An anchor covers the root hash only, so one anchor dates every entry of that tree. It is
kept as opaque bytes here: reading a token or an OpenTimestamps file, and deciding
whether it is worth anything, is the work of an AnchorVerifier outside the core.
"""

import re
from dataclasses import dataclass, field
from datetime import datetime
from typing import Final, Protocol

from seal.core.errors import InvalidProofError

OPENTIMESTAMPS: Final = "opentimestamps"
RFC3161: Final = "rfc3161"
# The order anchors have in a proof, one of each at most: a set of anchors then has a
# single spelling, like every other part of a proof.
ANCHOR_ORDER: Final = (OPENTIMESTAMPS, RFC3161)

# Real ones take a few kilobytes. The two together stay far below MAX_PROOF_SIZE.
MAX_ANCHOR_SIZE: Final = 16 * 1024
BLOCK_HEADER_SIZE: Final = 80

# A host name, used as the name of an authority. It is never used as an address.
_TSA_NAME = re.compile(r"[a-z0-9.-]{1,253}")


@dataclass(frozen=True, slots=True)
class OpenTimestampsAnchor:
    """An OpenTimestamps file, and once a block confirms it, the header of that block.

    The header is kept because the date is in it: with the header in the proof, checking
    the date needs no network.
    """

    ots: bytes = field(repr=False)
    block_header: bytes | None = None

    def __post_init__(self) -> None:
        _check_size(self.ots, "ots")
        if self.block_header is not None and len(self.block_header) != BLOCK_HEADER_SIZE:
            raise InvalidProofError(f"block_header must be {BLOCK_HEADER_SIZE} bytes")


@dataclass(frozen=True, slots=True)
class Rfc3161Anchor:
    """A time-stamp token (RFC 3161), and the name of the authority that signed it."""

    tsa: str
    token: bytes = field(repr=False)

    def __post_init__(self) -> None:
        _check_size(self.token, "token")
        if not _TSA_NAME.fullmatch(self.tsa):
            raise InvalidProofError("tsa must be a lowercase host name")


type Anchor = OpenTimestampsAnchor | Rfc3161Anchor


@dataclass(frozen=True, slots=True)
class AnchorDate:
    """What a checked anchor says: the time by which the root hash existed.

    No time means a pending anchor, which dates nothing. `authority` names who time-stamped,
    `block_hash` the Bitcoin block: one of them says where the date comes from.
    """

    time: datetime | None
    authority: str | None = None
    block_hash: bytes | None = None


class AnchorVerifier(Protocol):
    """Checks anchors, offline."""

    def verify(self, anchor: Anchor, root_hash: bytes) -> AnchorDate:
        """Raise SealError unless `anchor` holds for `root_hash`."""
        ...


def anchor_type(anchor: Anchor) -> str:
    """The name a proof gives to this kind of anchor."""
    return OPENTIMESTAMPS if isinstance(anchor, OpenTimestampsAnchor) else RFC3161


def check_anchor_order(anchors: tuple[Anchor, ...]) -> None:
    """Raise unless there is one anchor of each type at most, in ANCHOR_ORDER."""
    ranks = [ANCHOR_ORDER.index(anchor_type(anchor)) for anchor in anchors]
    if ranks != sorted(set(ranks)):
        raise InvalidProofError("anchors must be in order, with one of each type at most")


def _check_size(value: bytes, name: str) -> None:
    if not 1 <= len(value) <= MAX_ANCHOR_SIZE:
        raise InvalidProofError(f"{name} must have 1 to {MAX_ANCHOR_SIZE} bytes")
