# SPDX-License-Identifier: AGPL-3.0-or-later
"""The proof decoder faces untrusted bytes."""

import contextlib
from datetime import UTC, datetime

from hypothesis import given
from hypothesis import strategies as st

from seal.core.anchor import OpenTimestampsAnchor, Rfc3161Anchor
from seal.core.codec import decode_proof, encode_proof
from seal.core.digests import FileDigests
from seal.core.errors import InvalidProofError, UnsupportedVersionError
from seal.core.proof import LogEntry, Proof, Subject, TreeHead

hashes = st.binary(min_size=32, max_size=32)
integers = st.integers(min_value=0, max_value=2**53 - 1)
filenames = st.text(
    st.characters(codec="utf-8", exclude_characters="/\\\0"), min_size=1, max_size=255
).filter(lambda name: name not in {".", ".."})
timestamps = st.datetimes(min_value=datetime(1, 1, 1), timezones=st.just(UTC)).map(
    lambda value: value.replace(microsecond=0)
)
tokens = st.binary(min_size=1, max_size=200)
ots_anchors = st.builds(
    OpenTimestampsAnchor,
    ots=tokens,
    block_header=st.none() | st.binary(min_size=80, max_size=80),
)
rfc3161_anchors = st.builds(
    Rfc3161Anchor, tsa=st.from_regex(r"[a-z0-9.-]{1,253}", fullmatch=True), token=tokens
)
anchors = st.one_of(
    st.just(()),
    st.tuples(ots_anchors),
    st.tuples(rfc3161_anchors),
    st.tuples(ots_anchors, rfc3161_anchors),
)
proofs = st.builds(
    Proof,
    subject=st.builds(
        Subject,
        filename=filenames,
        salt=hashes,
        digests=st.builds(FileDigests, sha256=hashes, blake3=hashes, size=integers),
    ),
    log=st.builds(
        LogEntry,
        leaf_index=integers,
        leaf_hash=hashes,
        inclusion_path=st.lists(hashes, max_size=64).map(tuple),
        tree_head=st.builds(TreeHead, tree_size=integers, root_hash=hashes, timestamp=timestamps),
    ),
    anchors=anchors,
)


@given(proof=proofs)
def test_round_trip(proof: Proof) -> None:
    raw = encode_proof(proof)

    assert decode_proof(raw) == proof
    assert encode_proof(decode_proof(raw)) == raw


@given(raw=st.binary(max_size=300))
def test_arbitrary_bytes_only_raise_seal_errors(raw: bytes) -> None:
    with contextlib.suppress(InvalidProofError, UnsupportedVersionError):
        decode_proof(raw)
