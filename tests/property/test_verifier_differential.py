# SPDX-License-Identifier: AGPL-3.0-or-later
"""seal and the standalone verifier share no code: on any input, both must agree."""

import base64
import json
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

import pytest
from hypothesis import example, given, settings
from hypothesis import strategies as st
from verifier_tools import key_file, load, signed_proof

from seal.anchors.bitcoin import MAX_TARGET, MIN_TIME, check_block_header
from seal.anchors.providers import Anchors
from seal.core.codec import decode_proof, decode_public_key, encode_proof, encode_public_key
from seal.core.digests import hash_chunks
from seal.core.errors import (
    FileMismatchError,
    InvalidProofError,
    SealError,
    UnsupportedVersionError,
)
from seal.core.merkle import inclusion_path, leaf_hash, merkle_root, verify_inclusion
from seal.core.sealing import seal_digests, verify_proof
from seal.signers.slh_dsa import SlhDsaSigner, trusted
from sealverify import bitcoin as verifier_bitcoin
from sealverify.bitcoin import _read_header
from sealverify.check import check_file, check_proof
from sealverify.errors import FileMismatchError as VerifierMismatch
from sealverify.errors import InvalidProofError as VerifierInvalid
from sealverify.errors import UnsupportedVersionError as VerifierUnsupported
from sealverify.files import Digests
from sealverify.merkle import verify_inclusion as verifier_inclusion
from sealverify.proof import parse_proof, parse_public_key

CONTENT = b"hello world"
SALT = bytes(range(32))
DIGESTS = hash_chunks(SALT, [CONTENT])
PROOF = encode_proof(
    seal_digests("piece.pdf", SALT, DIGESTS, datetime(2026, 12, 12, 9, 30, tzinfo=UTC))
)

_LOOKALIKES = [
    "",
    ".",
    "..",
    "a/b",
    "a\\b",
    "a\0",
    "\ud800",
    "seal-proof",
    "2026-12-12T09:30:00Z",
    "2026-02-30T09:30:00Z",
    "2026-12-12T24:00:00Z",
    "0000-01-01T00:00:00Z",
    "2026-12-12T09:30:00+00:00",
    "\u0662026-12-12T09:30:00Z",
    "slh-dsa-sha2-128s",
    "0" * 64,
    "0" * 63,
    "A" * 64,
    " " + "0" * 63,
    "a" * 255,
    "a" * 256,
]
VALUES = st.recursive(
    st.none()
    | st.booleans()
    | st.integers(min_value=-2, max_value=3)
    | st.sampled_from([11, 2**53 - 1, 2**53, 1.0, 11.0])
    | st.sampled_from(_LOOKALIKES)
    | st.text(max_size=8),
    lambda children: (
        st.lists(children, max_size=2)
        | st.dictionaries(st.sampled_from(["type", "alg", "value", "x"]), children, max_size=2)
    ),
    max_leaves=4,
)


def paths(value: object, prefix: tuple[str | int, ...] = ()) -> list[tuple[str | int, ...]]:
    items: list[tuple[str | int, object]] = []
    if isinstance(value, dict):
        items = list(value.items())
    if isinstance(value, list):
        items = list(enumerate(value))
    return [p for key, child in items for p in [(*prefix, key), *paths(child, (*prefix, key))]]


SIGNER = SlhDsaSigner.generate()
KEY = SIGNER.public_key
PUBLIC_KEY_FILE = encode_public_key(KEY)
SIGNED_PROOF = encode_proof(signed_proof(CONTENT, SIGNER, index=2, size=5))


def seal_verdict(raw: bytes, *, signed: bool = False) -> str:
    try:
        proof = decode_proof(raw)
        digests = hash_chunks(proof.subject.salt, [CONTENT])
        verify_proof(proof, digests, trusted_key=trusted(KEY) if signed else None)
    except UnsupportedVersionError:
        return "unsupported"
    except FileMismatchError:
        return "mismatch"
    except InvalidProofError:
        return "invalid"
    return "valid"


def verifier_verdict(raw: bytes, *, signed: bool = False) -> str:
    try:
        proof = parse_proof(raw)
        check_proof(proof, KEY.key if signed else None, allow_unsigned=True)
        found = hash_chunks(proof.subject.salt, [CONTENT])
        check_file(proof, Digests(found.sha256, found.blake3, found.size))
    except VerifierUnsupported:
        return "unsupported"
    except VerifierMismatch:
        return "mismatch"
    except VerifierInvalid:
        return "invalid"
    return "valid"


def damaged(original: bytes, data: st.DataObject) -> bytes:
    """The document with one value replaced or removed, or one field added."""
    document: dict[str, Any] = json.loads(original)
    *parents, last = data.draw(st.sampled_from(paths(document)))
    target: Any = document
    for part in parents:
        target = target[part]
    change = data.draw(st.sampled_from(["replace", "delete", "add"]))
    if change == "delete":
        del target[last]
    elif change == "add" and isinstance(target, dict):
        target[data.draw(st.sampled_from(["log_id", "signature", "x", "alg"]))] = data.draw(VALUES)
    else:
        target[last] = data.draw(VALUES)
    return json.dumps(document).encode("utf-8", "surrogatepass")


@settings(max_examples=600)
@given(data=st.data())
def test_both_agree_on_a_damaged_document(data: st.DataObject) -> None:
    raw = damaged(PROOF, data)

    assert verifier_verdict(raw) == seal_verdict(raw)


@settings(max_examples=300, deadline=None)
@given(data=st.data())
def test_both_agree_on_a_damaged_signed_proof(data: st.DataObject) -> None:
    raw = damaged(SIGNED_PROOF, data)

    assert verifier_verdict(raw, signed=True) == seal_verdict(raw, signed=True)


def reads(parse: Callable[[bytes], object], raw: bytes, *errors: type[Exception]) -> str:
    try:
        parse(raw)
    except errors as error:
        return "unsupported" if "version" in type(error).__name__.lower() else "invalid"
    return "valid"


@settings(max_examples=300)
@given(data=st.data())
def test_both_agree_on_a_damaged_key_file(data: st.DataObject) -> None:
    raw = damaged(PUBLIC_KEY_FILE, data)

    ours = reads(decode_public_key, raw, InvalidProofError, UnsupportedVersionError)

    assert reads(parse_public_key, raw, VerifierInvalid, VerifierUnsupported) == ours


@pytest.mark.parametrize("version", [-1, 0, 2, 2**53, True, "1", 1.0, None])
def test_both_agree_on_any_version(version: object) -> None:
    for original, seal_read, our_read in (
        (PROOF, decode_proof, parse_proof),
        (PUBLIC_KEY_FILE, decode_public_key, parse_public_key),
    ):
        raw = json.dumps(json.loads(original) | {"version": version}).encode()

        ours = reads(seal_read, raw, InvalidProofError, UnsupportedVersionError)

        assert reads(our_read, raw, VerifierInvalid, VerifierUnsupported) == ours


@settings(max_examples=600)
@given(
    position=st.integers(min_value=0, max_value=len(PROOF) - 1),
    inserted=st.binary(max_size=3),
    removed=st.integers(min_value=0, max_value=3),
)
@example(position=PROOF.index(b'"version":1') + 10, inserted=b"-", removed=0)
def test_both_agree_on_damaged_bytes(position: int, inserted: bytes, removed: int) -> None:
    raw = PROOF[:position] + inserted + PROOF[position + removed :]

    assert verifier_verdict(raw) == seal_verdict(raw)


def accepts(check: Callable[[], None], error: type[Exception]) -> bool:
    try:
        check()
    except error:
        return False
    return True


@settings(max_examples=300)
@given(
    size=st.integers(min_value=1, max_value=200),
    data=st.data(),
    index_change=st.integers(min_value=-2, max_value=2),
    size_change=st.integers(min_value=-2, max_value=2),
    path_change=st.sampled_from(["keep", "drop", "repeat", "reverse"]),
)
def test_both_agree_on_inclusion(
    size: int, data: st.DataObject, index_change: int, size_change: int, path_change: str
) -> None:
    leaves = [leaf_hash(number.to_bytes(8, "big")) for number in range(size)]
    index = data.draw(st.integers(min_value=0, max_value=size - 1))
    path = list(inclusion_path(leaves, index))
    changed = {
        "keep": path,
        "drop": path[:-1],
        "repeat": path + path[-1:],
        "reverse": path[::-1],
    }[path_change]
    claim = (leaves[index], index + index_change, size + size_change, changed, merkle_root(leaves))

    ours = accepts(lambda: verify_inclusion(*claim), InvalidProofError)

    assert accepts(lambda: verifier_inclusion(*claim), VerifierInvalid) == ours
    if not (index_change or size_change) and path_change == "keep":
        assert ours


REAL = load("anchored_proof.json")
REAL_CONTENT = bytes.fromhex(REAL["content"])
REAL_KEY = decode_public_key(key_file(REAL["public_key"]))
REAL_PROOF = REAL["proof"].encode()


def real_verdicts(raw: bytes) -> tuple[str, str]:
    """What each says of a variant of the real anchored proof: (seal, verifier)."""
    try:
        proof = decode_proof(raw)
        digests = hash_chunks(proof.subject.salt, [REAL_CONTENT])
        verify_proof(proof, digests, trusted_key=trusted(REAL_KEY), anchor_verifier=Anchors())
        of_seal = "valid"
    except UnsupportedVersionError:
        of_seal = "unsupported"
    except FileMismatchError:
        of_seal = "mismatch"
    except SealError:
        of_seal = "invalid"
    try:
        ours = parse_proof(raw)
        check_proof(ours, REAL_KEY.key, allow_unsigned=False)
        found = hash_chunks(ours.subject.salt, [REAL_CONTENT])
        check_file(ours, Digests(found.sha256, found.blake3, found.size))
        of_verifier = "valid"
    except VerifierUnsupported:
        of_verifier = "unsupported"
    except VerifierMismatch:
        of_verifier = "mismatch"
    except VerifierInvalid:
        of_verifier = "invalid"
    return of_seal, of_verifier


def test_both_accept_the_real_anchored_proof() -> None:
    assert real_verdicts(REAL_PROOF) == ("valid", "valid")


@settings(max_examples=200, deadline=None)
@given(data=st.data())
def test_both_agree_on_a_damaged_anchored_proof(data: st.DataObject) -> None:
    of_seal, of_verifier = real_verdicts(damaged(REAL_PROOF, data))

    assert of_verifier == of_seal


@settings(max_examples=300, deadline=None)
@given(data=st.data(), bit=st.integers(min_value=0, max_value=7))
def test_both_agree_on_damaged_anchor_bytes(data: st.DataObject, bit: int) -> None:
    document = json.loads(REAL_PROOF)
    anchor, field = data.draw(st.sampled_from([(0, "ots"), (1, "token")]))
    raw = bytearray(base64.b64decode(document["anchors"][anchor][field]))
    raw[data.draw(st.integers(min_value=0, max_value=len(raw) - 1))] ^= 1 << bit
    document["anchors"][anchor][field] = base64.b64encode(bytes(raw)).decode("ascii")

    of_seal, of_verifier = real_verdicts(json.dumps(document).encode())

    assert of_verifier == of_seal


REAL_HEADER = bytes.fromhex(json.loads(REAL_PROOF)["anchors"][0]["block_header"])


def header_verdict(check: Callable[[], object], error: type[Exception]) -> str:
    """Which of the three rules refused the header, or none: both messages name it."""
    try:
        check()
    except error as refusal:
        rules = ("below the minimum", "proof of work", "dated before")
        return next(rule for rule in rules if rule in str(refusal))
    return "accepted"


@settings(max_examples=2000)
@given(
    bits=st.integers(min_value=0, max_value=2**32 - 1)
    | st.sampled_from([0x17030000, 0x1703A30C, 0x207FFFFF, 0x17800001, 0x01003456]),
    time=st.integers(min_value=0, max_value=2**32 - 1),
    keep_time=st.booleans(),
)
def test_both_agree_on_a_block_header(bits: int, time: int, keep_time: bool) -> None:
    changed = REAL_HEADER[68:72] if keep_time else time.to_bytes(4, "little")
    header = REAL_HEADER[:68] + changed + bits.to_bytes(4, "little") + REAL_HEADER[76:]

    of_seal = header_verdict(lambda: check_block_header(header), SealError)

    ours = header_verdict(lambda: _read_header(header), VerifierInvalid)
    assert ours == of_seal


def test_both_use_the_same_thresholds() -> None:
    """No damaged header reaches the date rule, its proof of work breaks first: the values
    themselves are compared, and the floor with the one the architecture states."""
    assert verifier_bitcoin._MAX_TARGET == MAX_TARGET == (0xFFFF << 208) // (5 * 10**13)
    assert verifier_bitcoin._MIN_TIME == MIN_TIME == datetime(2023, 1, 1, tzinfo=UTC)
