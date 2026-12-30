# SPDX-License-Identifier: Apache-2.0
"""Read the file to check in chunks, and the files that describe it within their limits."""

import hashlib
from dataclasses import dataclass
from pathlib import Path

import blake3

_CHUNK_SIZE = 1024 * 1024


@dataclass(frozen=True, slots=True)
class Digests:
    sha256: bytes
    blake3: bytes
    size: int


def read_bounded(path: Path, limit: int) -> bytes:
    """One byte more than the limit at most: enough for the parser to refuse the file."""
    with path.open("rb") as stream:
        return stream.read(limit + 1)


def hash_file(path: Path, salt: bytes) -> Digests:
    """Both digests of salt followed by the content, without holding the file in memory."""
    sha256, b3, size = hashlib.sha256(salt), blake3.blake3(salt), 0
    with path.open("rb") as stream:
        while chunk := stream.read(_CHUNK_SIZE):
            sha256.update(chunk)
            b3.update(chunk)
            size += len(chunk)
    return Digests(sha256.digest(), b3.digest(), size)
