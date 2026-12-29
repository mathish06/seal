# SPDX-License-Identifier: AGPL-3.0-or-later
"""Bitcoin block headers: check one offline, or ask two explorers for one.

A header carries its own proof of work, so a proof that stores it can be checked without
any network. That shows the header was expensive to make, not that its block is in the
real chain: the block hash is what a reader compares with a source of their own.

Nothing here hashes by hand: the header is read at fixed offsets and hashed by hashlib.
"""

import hashlib
import hmac
import re
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Final

from seal.anchors.errors import AnchorError
from seal.anchors.http import fetch
from seal.core.anchor import BLOCK_HEADER_SIZE

# Forging a date takes a block of at least this difficulty: about 1 GWh of mining, and the
# reward of a real block given up. The network has stayed above it since 2023; blocks of
# a lower difficulty, older ones included, are refused.
MIN_DIFFICULTY: Final = 5 * 10**13
# Difficulty 1 is the target 0x1d00ffff.
_DIFFICULTY_1_TARGET: Final = 0xFFFF << 208
MAX_TARGET: Final = _DIFFICULTY_1_TARGET // MIN_DIFFICULTY
# No block reached MIN_DIFFICULTY before this: an earlier time can only come from a forgery,
# which is free to write any time it likes.
MIN_TIME: Final = datetime(2023, 1, 1, tzinfo=UTC)
_MANTISSA_BYTES: Final = 3
# A block can be replaced by a competing one while few blocks have been built on it.
CONFIRMATIONS: Final = 6
# Independent operators of the same Esplora API: both must give the same header.
EXPLORERS: Final = ("https://blockstream.info/api", "https://mempool.space/api")

_HEIGHT = re.compile(rb"[0-9]{1,9}")
_BLOCK_HASH = re.compile(rb"[0-9a-f]{64}")
_HEADER = re.compile(rb"[0-9a-f]{160}")


@dataclass(frozen=True, slots=True)
class BlockHeader:
    """What seal reads in a header whose proof of work has been checked."""

    merkle_root: bytes
    time: datetime  # the miner's clock: the network only holds it to about two hours
    block_hash: bytes  # in the order explorers print it


def check_block_header(header: bytes) -> BlockHeader:
    """Read an 80-byte block header, or raise AnchorError if it cannot date anything."""
    if len(header) != BLOCK_HEADER_SIZE:
        raise AnchorError(f"a block header has {BLOCK_HEADER_SIZE} bytes")
    # Fields: version(4) previous(32) merkle_root(32) time(4) bits(4) nonce(4), little-endian.
    target = _target(int.from_bytes(header[72:76], "little"))
    if not 0 < target <= MAX_TARGET:
        raise AnchorError("the block header claims a difficulty below the minimum seal accepts")
    block_hash = hashlib.sha256(hashlib.sha256(header).digest()).digest()
    if int.from_bytes(block_hash, "little") > target:
        raise AnchorError("the block header does not carry the proof of work it claims")
    time = datetime.fromtimestamp(int.from_bytes(header[68:72], "little"), UTC)
    if time < MIN_TIME:
        raise AnchorError("the block header is dated before any block of this difficulty")
    return BlockHeader(
        merkle_root=header[36:68],
        time=time,
        block_hash=block_hash[::-1],
    )


def _target(bits: int) -> int:
    """Expand the compact form of a target (Bitcoin's nBits); 0 for a negative one."""
    exponent, mantissa = bits >> 24, bits & 0x007FFFFF
    if bits & 0x00800000:
        return 0
    if exponent <= _MANTISSA_BYTES:
        return mantissa >> 8 * (_MANTISSA_BYTES - exponent)
    return mantissa << 8 * (exponent - _MANTISSA_BYTES)


def fetch_block_header(height: int, timeout: float) -> bytes | None:
    """The header of the block at `height`, as two explorers give it.

    None means "not yet": the block does not have CONFIRMATIONS blocks, itself included,
    for both explorers. The header is not checked here: call check_block_header.
    """
    headers = []
    for explorer in EXPLORERS:
        tip = int(_ask(f"{explorer}/blocks/tip/height", _HEIGHT, timeout))
        if tip - height + 1 < CONFIRMATIONS:
            return None
        block_hash = _ask(f"{explorer}/block-height/{height}", _BLOCK_HASH, timeout)
        url = f"{explorer}/block/{block_hash.decode('ascii')}/header"
        headers.append(bytes.fromhex(_ask(url, _HEADER, timeout).decode("ascii")))
    if not hmac.compare_digest(headers[0], headers[1]):
        raise AnchorError(f"the explorers disagree about block {height}")
    return headers[0]


def _ask(url: str, expected: re.Pattern[bytes], timeout: float) -> bytes:
    """Fetch a one-value answer. Its form is checked: a part of it goes into the next URL."""
    body = fetch(url, "a block explorer", timeout)
    if not expected.fullmatch(body):
        raise AnchorError("a block explorer sent an unexpected answer")
    return body
