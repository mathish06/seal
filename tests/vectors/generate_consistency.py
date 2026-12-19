# SPDX-License-Identifier: AGPL-3.0-or-later
"""Generate the consistency vectors of merkle.json without the seal package.

A second, deliberately naive implementation of RFC 9162 section 2.1, written from the RFC
text: if seal and this script agree, a bug would have to be made twice. Run it from the
repository root:

    uv run python tests/vectors/generate_consistency.py tests/vectors/merkle.json

It prints the "valid_consistency" and "invalid_consistency" arrays as JSON.
"""

import hashlib
import json
import sys
from pathlib import Path
from typing import Any


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def largest_power_of_two_below(n: int) -> int:
    k = 1
    while k * 2 < n:
        k *= 2
    return k


def mth(entries: list[bytes]) -> bytes:
    """Merkle Tree Hash, RFC 9162 section 2.1.1, over raw entries (not leaf hashes)."""
    if not entries:
        return sha256(b"")
    if len(entries) == 1:
        return sha256(b"\x00" + entries[0])
    k = largest_power_of_two_below(len(entries))
    return sha256(b"\x01" + mth(entries[:k]) + mth(entries[k:]))


def subproof(m: int, entries: list[bytes], complete: bool) -> list[bytes]:
    """SUBPROOF, RFC 9162 section 2.1.4.1."""
    n = len(entries)
    if m == n:
        return [] if complete else [mth(entries)]
    k = largest_power_of_two_below(n)
    if m <= k:
        return [*subproof(m, entries[:k], complete), mth(entries[k:])]
    return [*subproof(m - k, entries[k:], False), mth(entries[:k])]


def proof(m: int, entries: list[bytes]) -> list[bytes]:
    if m in {0, len(entries)}:
        return []
    return subproof(m, entries, True)


def case(m: int, n: int, old: bytes, new: bytes, path: list[bytes], **extra: str) -> dict[str, Any]:
    return {
        **extra,
        "old_size": m,
        "new_size": n,
        "old_root": old.hex(),
        "new_root": new.hex(),
        "consistency_path": [element.hex() for element in path],
    }


def invalid_cases(data: list[bytes]) -> list[dict[str, Any]]:
    def root(size: int) -> bytes:
        return mth(data[:size])

    other = [b"\xff", *data[1:]]
    p68 = proof(6, data[:8])
    return [
        case(6, 8, mth(other[:6]), root(8), p68, reason="old root of another log"),
        case(6, 8, root(6), mth(other[:8]), p68, reason="new root of another log"),
        case(3, 8, mth(other[:3]), root(8), proof(3, other[:8]), reason="old leaf rewritten"),
        case(6, 8, root(6), root(8), [p68[1], p68[0], p68[2]], reason="path element swapped"),
        case(6, 8, root(6), root(8), [*p68, p68[0]], reason="path too long"),
        case(6, 8, root(6), root(8), p68[:-1], reason="path too short"),
        case(3, 8, root(3), root(8), [], reason="empty path between different sizes"),
        case(8, 6, root(8), root(6), p68, reason="old size larger than new size"),
        case(5, 8, root(5), root(8), p68, reason="proof made for another old size"),
        case(6, 7, root(6), root(7), p68, reason="proof made for another new size"),
        case(5, 5, root(4), root(5), [], reason="same size with different roots"),
        case(5, 5, root(5), root(5), [root(5)], reason="same size with a non empty path"),
        case(0, 5, root(1), root(5), [], reason="empty old tree with a wrong root"),
        case(0, 5, root(0), root(5), [root(5)], reason="empty old tree with a non empty path"),
        case(
            4,
            8,
            root(4),
            root(8),
            [root(4), *proof(4, data[:8])],
            reason="power of two old size with the old root repeated",
        ),
    ]


def main(vectors: Path) -> None:
    data = [bytes.fromhex(item) for item in json.loads(vectors.read_text())["leaf_data"]]
    valid = [
        case(m, n, mth(data[:m]), mth(data[:n]), proof(m, data[:n]))
        for n in range(1, 9)
        for m in range(n + 1)
    ]
    document = {"valid_consistency": valid, "invalid_consistency": invalid_cases(data)}
    sys.stdout.write(json.dumps(document, indent=2) + "\n")


if __name__ == "__main__":
    main(Path(sys.argv[1]))
