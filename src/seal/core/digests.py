# SPDX-License-Identifier: AGPL-3.0-or-later
"""Salted double digest of a file, computed in one streaming pass."""

import hashlib
import secrets
from collections.abc import Iterable
from dataclasses import dataclass

from blake3 import blake3

SALT_SIZE = 32
DIGEST_SIZE = 32


@dataclass(frozen=True, slots=True)
class FileDigests:
    """Two digests from independent hash families: forging a file means breaking both."""

    sha256: bytes
    blake3: bytes
    size: int

    def leaf_data(self) -> bytes:
        """Return what the Merkle tree commits to: both digests, in a fixed order."""
        return self.sha256 + self.blake3


def new_salt() -> bytes:
    """Return a fresh salt, so that nobody can guess a short file from its public digest."""
    return secrets.token_bytes(SALT_SIZE)


def hash_chunks(salt: bytes, chunks: Iterable[bytes]) -> FileDigests:
    """Digest `salt || content`, where content is the concatenation of the chunks.

    The fixed salt length matters: with a variable one, bytes could move between the
    salt and the content without changing the digests.
    """
    if len(salt) != SALT_SIZE:
        raise ValueError(f"salt must be {SALT_SIZE} bytes")
    sha256_hasher = hashlib.sha256(salt)
    blake3_hasher = blake3(salt)
    size = 0
    for chunk in chunks:
        sha256_hasher.update(chunk)
        blake3_hasher.update(chunk)
        size += len(chunk)
    return FileDigests(sha256=sha256_hasher.digest(), blake3=blake3_hasher.digest(), size=size)
