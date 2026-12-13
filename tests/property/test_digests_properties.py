# SPDX-License-Identifier: AGPL-3.0-or-later
"""Properties of the salted double digest."""

from hypothesis import given
from hypothesis import strategies as st

from seal.core.digests import hash_chunks

salts = st.binary(min_size=32, max_size=32)


@given(salt=salts, chunks=st.lists(st.binary(max_size=200), max_size=10))
def test_chunking_does_not_change_the_result(salt: bytes, chunks: list[bytes]) -> None:
    assert hash_chunks(salt, chunks) == hash_chunks(salt, [b"".join(chunks)])


@given(
    salt=salts,
    content=st.binary(min_size=1, max_size=200),
    position=st.integers(min_value=0),
    bit=st.integers(min_value=0, max_value=7),
)
def test_one_flipped_bit_changes_both_digests(
    salt: bytes, content: bytes, position: int, bit: int
) -> None:
    flipped = bytearray(content)
    flipped[position % len(content)] ^= 1 << bit

    before, after = hash_chunks(salt, [content]), hash_chunks(salt, [bytes(flipped)])

    assert before.sha256 != after.sha256
    assert before.blake3 != after.blake3
