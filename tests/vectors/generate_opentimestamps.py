# SPDX-License-Identifier: AGPL-3.0-or-later
"""Generate opentimestamps.json, the frozen vectors of the OpenTimestamps anchor.

Run once with `uv run python tests/vectors/generate_opentimestamps.py`. It needs the
network (a block explorer and the public calendars) and does not import seal.

The confirmed vector leads to a real Bitcoin block without mining anything: the "root
hash" is SHA-256(left ‖ right) for two transaction ids of the block, so that
SHA-256(root hash) is their parent in the Merkle tree of the block. From there the path
goes up to the Merkle root written in the header.

The pending vector holds genuine answers of the calendars to the digest of a fixed string.
"""

import hashlib
import json
import sys
import urllib.request
from datetime import UTC, datetime
from pathlib import Path

from opentimestamps.core.notary import BitcoinBlockHeaderAttestation, PendingAttestation
from opentimestamps.core.op import OpAppend, OpPrepend, OpSHA256
from opentimestamps.core.serialize import BytesDeserializationContext, BytesSerializationContext
from opentimestamps.core.timestamp import DetachedTimestampFile, Timestamp

EXPLORER = "https://blockstream.info/api"
AGGREGATORS = (
    "https://a.pool.opentimestamps.org",
    "https://b.pool.opentimestamps.org",
    "https://a.pool.eternitywall.com",
    "https://ots.btc.catallaxy.com",
)
CALENDAR = "https://alice.btc.calendar.opentimestamps.org"
DEPTH_BELOW_TIP = 100
PAIR = 5  # binary 101: its path takes siblings on both sides
NONCE = bytes(range(16))


def get(url: str, data: bytes | None = None) -> bytes:
    headers = {"Accept": "application/vnd.opentimestamps.v1", "User-Agent": "test-vectors"}
    request = urllib.request.Request(url, data=data, headers=headers)  # noqa: S310
    with urllib.request.urlopen(request, timeout=30) as response:  # noqa: S310
        return bytes(response.read())


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def detached(stamp: Timestamp) -> str:
    context = BytesSerializationContext()
    DetachedTimestampFile(OpSHA256(), stamp).serialize(context)
    return bytes(context.getbytes()).hex()


def serialized(stamp: Timestamp) -> str:
    context = BytesSerializationContext()
    stamp.serialize(context)
    return bytes(context.getbytes()).hex()


def merkle_levels(leaves: list[bytes]) -> list[list[bytes]]:
    """The Merkle tree of a Bitcoin block (not the RFC 9162 one): the last node is doubled."""
    levels = [leaves]
    while len(levels[-1]) > 1:
        level = levels[-1] + levels[-1][-1:] * (len(levels[-1]) % 2)
        levels.append([sha256(sha256(a + b)) for a, b in zip(level[::2], level[1::2], strict=True)])
    return levels


def climb(stamp: Timestamp, levels: list[list[bytes]], index: int) -> Timestamp:
    """Add the path from node `index` of levels[1] to the root; return the root's node."""
    for level in levels[1:-1]:
        sibling = level[min(index ^ 1, len(level) - 1)]
        step = OpPrepend(sibling) if index % 2 else OpAppend(sibling)
        stamp = stamp.ops.add(step).ops.add(OpSHA256()).ops.add(OpSHA256())
        index //= 2
    return stamp


def confirmed_vector() -> dict[str, object]:
    height = int(get(f"{EXPLORER}/blocks/tip/height")) - DEPTH_BELOW_TIP
    block_hash = get(f"{EXPLORER}/block-height/{height}").decode()
    header = bytes.fromhex(get(f"{EXPLORER}/block/{block_hash}/header").decode())
    txids = json.loads(get(f"{EXPLORER}/block/{block_hash}/txids"))
    levels = merkle_levels([bytes.fromhex(txid)[::-1] for txid in txids])
    if levels[-1][0] != header[36:68]:
        raise SystemExit("the Merkle root computed here is not the one of the header")
    root_hash = sha256(levels[0][2 * PAIR] + levels[0][2 * PAIR + 1])
    digest = sha256(root_hash)

    confirmed = Timestamp(digest)
    climb(confirmed, levels, PAIR).attestations.add(BitcoinBlockHeaderAttestation(height))
    waiting = Timestamp(digest)
    waiting.attestations.add(PendingAttestation(CALENDAR))
    target = int.from_bytes(header[72:75], "little") << 8 * (header[75] - 3)
    sys.stdout.write(f"block {height}: difficulty {(0xFFFF << 208) // target:.3e}\n")
    return {
        "root_hash": root_hash.hex(),
        "height": height,
        "block_hash": block_hash,
        "block_header": header.hex(),
        "time": datetime.fromtimestamp(int.from_bytes(header[68:72], "little"), UTC).isoformat(),
        "ots": detached(confirmed),
        "waiting_ots": detached(waiting),
        "calendar": CALENDAR,
        "calendar_answer": serialized(confirmed),
    }


def pending_vector() -> dict[str, object]:
    root_hash = sha256(b"seal opentimestamps test vector")
    stamp = Timestamp(sha256(root_hash))
    tip = stamp.ops.add(OpAppend(NONCE)).ops.add(OpSHA256())
    answers = {}
    for url in AGGREGATORS:
        answer = get(f"{url}/digest", data=tip.msg)
        tip.merge(Timestamp.deserialize(BytesDeserializationContext(answer), tip.msg))
        answers[url] = answer.hex()
    calendars = sorted(item.uri for _msg, item in tip.all_attestations())
    sys.stdout.write(f"pending with: {calendars}\n")
    return {
        "root_hash": root_hash.hex(),
        "nonce": NONCE.hex(),
        "answers": answers,
        "calendars": calendars,
        "ots": detached(stamp),
    }


def main() -> None:
    genesis = get(f"{EXPLORER}/block-height/0").decode()
    vectors = {
        "confirmed": confirmed_vector(),
        "pending": pending_vector(),
        "easy_block_header": get(f"{EXPLORER}/block/{genesis}/header").decode(),
    }
    target = Path(__file__).with_name("opentimestamps.json")
    target.write_text(json.dumps(vectors, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
