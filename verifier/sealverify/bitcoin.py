# SPDX-License-Identifier: Apache-2.0
"""Check an OpenTimestamps anchor offline, down to the header of a Bitcoin block.

The header carries its own proof of work. That shows it was expensive to make, not that
its block is in the real chain: the block hash is what a reader compares with a source of
their own. Nothing here hashes by hand: hashlib hashes the 80 bytes.
"""

import datetime
import hashlib
import hmac
from typing import Any

from opentimestamps.core.notary import BitcoinBlockHeaderAttestation
from opentimestamps.core.op import OpSHA256
from opentimestamps.core.serialize import BytesDeserializationContext
from opentimestamps.core.timestamp import DetachedTimestampFile

from sealverify.anchors import AnchorDate
from sealverify.errors import InvalidProofError
from sealverify.proof import OtsAnchor

# Difficulty 1 is this target. Forging a date takes a block of difficulty 5e13 at least:
# about 1 GWh of mining, and the reward of a real block given up.
_DIFFICULTY_1_TARGET = 0xFFFF << 208
_MAX_TARGET = _DIFFICULTY_1_TARGET // (5 * 10**13)
# No block reached that difficulty before 2023: an earlier time can only be forged.
_MIN_TIME = datetime.datetime(2023, 1, 1, tzinfo=datetime.UTC)


def check_opentimestamps(anchor: OtsAnchor, root_hash: bytes) -> AnchorDate:
    """The .ots file is about SHA-256(root_hash). A pending anchor dates nothing; a
    confirmed one must lead to the Merkle root of its block header."""
    stamp = _read(anchor.ots, root_hash)
    if anchor.block_header is None:
        return AnchorDate(time=None)
    merkle_root, time, block_hash = _read_header(anchor.block_header)
    for message, attestation in stamp.all_attestations():
        is_bitcoin = isinstance(attestation, BitcoinBlockHeaderAttestation)
        if is_bitcoin and hmac.compare_digest(message, merkle_root):
            return AnchorDate(time=time, block_hash=block_hash)
    raise InvalidProofError("the opentimestamps path does not lead to the block header")


def _read(ots: bytes, root_hash: bytes) -> Any:  # noqa: ANN401 (the library is untyped)
    try:
        file = DetachedTimestampFile.deserialize(BytesDeserializationContext(ots))
    except Exception:
        # Any exception: the file is untrusted, and the library raises unrelated types.
        raise InvalidProofError("the opentimestamps file is not valid") from None
    digest = hashlib.sha256(root_hash).digest()
    same = hmac.compare_digest(file.file_digest, digest)
    if not isinstance(file.file_hash_op, OpSHA256) or not same:
        raise InvalidProofError(
            "the opentimestamps file is about something else than the root hash"
        )
    return file.timestamp


def _read_header(header: bytes) -> tuple[bytes, datetime.datetime, bytes]:
    """The Merkle root, time and hash of an 80-byte header whose proof of work holds.

    Little-endian fields: version(4) previous(32) merkle_root(32) time(4) bits(4) nonce(4).
    """
    target = _target(int.from_bytes(header[72:76], "little"))
    if not 0 < target <= _MAX_TARGET:
        raise InvalidProofError("the block header has a difficulty below the minimum")
    block_hash = hashlib.sha256(hashlib.sha256(header).digest()).digest()
    if int.from_bytes(block_hash, "little") > target:
        raise InvalidProofError("the block header lacks the proof of work it claims")
    seconds = int.from_bytes(header[68:72], "little")
    time = datetime.datetime.fromtimestamp(seconds, datetime.UTC)
    if time < _MIN_TIME:
        raise InvalidProofError("the block header is dated before any block of this difficulty")
    # Explorers print a block hash with its bytes reversed.
    return header[36:68], time, block_hash[::-1]


def _target(bits: int) -> int:
    """Expand the compact form of a target (Bitcoin's nBits); 0 for a negative one."""
    exponent, mantissa = bits >> 24, bits & 0x007FFFFF
    if bits & 0x00800000:
        return 0
    shift = 8 * (exponent - 3)
    return mantissa << shift if shift >= 0 else mantissa >> -shift
