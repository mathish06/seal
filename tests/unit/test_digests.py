# SPDX-License-Identifier: AGPL-3.0-or-later
"""Salted double digest of a stream of chunks."""

import hashlib

import blake3
import pytest

from seal.core.digests import SALT_SIZE, hash_chunks, new_salt

SALT = bytes(range(32))


def test_both_digests_cover_salt_then_content() -> None:
    digests = hash_chunks(SALT, [b"hello ", b"world"])

    assert digests.sha256 == hashlib.sha256(SALT + b"hello world").digest()
    assert digests.blake3 == blake3.blake3(SALT + b"hello world").digest()
    assert digests.size == 11


def test_size_excludes_the_salt_for_an_empty_file() -> None:
    digests = hash_chunks(SALT, [])

    assert digests.size == 0
    assert digests.sha256 == hashlib.sha256(SALT).digest()


def test_leaf_data_is_sha256_then_blake3() -> None:
    digests = hash_chunks(SALT, [b"x"])

    assert digests.leaf_data() == digests.sha256 + digests.blake3
    assert len(digests.leaf_data()) == 64


@pytest.mark.parametrize("size", [0, 31, 33])
def test_wrong_salt_length_is_refused(size: int) -> None:
    with pytest.raises(ValueError, match="salt"):
        hash_chunks(bytes(size), [b"x"])


def test_new_salts_are_32_bytes_and_distinct() -> None:
    salts = {new_salt() for _ in range(100)}

    assert len(salts) == 100
    assert {len(salt) for salt in salts} == {SALT_SIZE} == {32}
