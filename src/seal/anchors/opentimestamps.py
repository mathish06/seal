# SPDX-License-Identifier: AGPL-3.0-or-later
"""OpenTimestamps anchors: have a root hash committed to Bitcoin, and check it offline.

The anchor holds a standard detached .ots file about SHA-256(root_hash): what `ots` itself
computes when it is given the 32 bytes of the root hash as a file, and the same choice as
for RFC 3161. A new one is pending: calendars promise to put it in a Bitcoin transaction.
Once a block holds it, upgrade() keeps the path to that block and the block header.

The library reads and writes the format only. Requests go through seal.anchors.http, and a
calendar address found inside a proof is contacted only if it is one of CALENDARS.
"""

import hashlib
import hmac
import itertools
import secrets
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Final

from opentimestamps.core.notary import BitcoinBlockHeaderAttestation, PendingAttestation
from opentimestamps.core.op import OpAppend, OpSHA256
from opentimestamps.core.serialize import BytesDeserializationContext, BytesSerializationContext
from opentimestamps.core.timestamp import DetachedTimestampFile, Timestamp

from seal.anchors.bitcoin import check_block_header, fetch_block_header
from seal.anchors.errors import AnchorError, NotFoundError
from seal.anchors.http import DEFAULT_TIMEOUT, fetch
from seal.core.anchor import OpenTimestampsAnchor
from seal.core.errors import InvalidProofError

# Where new timestamps are sent: each of these servers passes them to a calendar.
AGGREGATORS: Final = (
    "https://a.pool.opentimestamps.org",
    "https://b.pool.opentimestamps.org",
    "https://a.pool.eternitywall.com",
    "https://ots.btc.catallaxy.com",
)
# The calendars a pending timestamp may name, and the only ones asked to complete it.
CALENDARS: Final = frozenset(
    {
        "https://alice.btc.calendar.opentimestamps.org",
        "https://bob.btc.calendar.opentimestamps.org",
        "https://finney.calendar.eternitywall.com",
        "https://btc.calendar.catallaxy.com",
    }
)
# A real answer to a new timestamp takes about 200 bytes. Four answers of this size fit in
# an anchor, so one server cannot take the room of the others.
_MAX_SUBMIT_ANSWER: Final = 2048
# A proof from elsewhere could list hundreds of pending entries or blocks. submit() keeps
# one path for each calendar from each answer: none of what it keeps is ever left unasked,
# however many of the servers lie.
_MAX_CALENDAR_REQUESTS: Final = len(AGGREGATORS) * len(CALENDARS)
# One block for each calendar answer, and one for what the file already holds.
_MAX_BLOCKS: Final = _MAX_CALENDAR_REQUESTS + 1
_NONCE_SIZE: Final = 16
_HEADERS: Final = {"Accept": "application/vnd.opentimestamps.v1", "User-Agent": "seal"}


@dataclass(frozen=True, slots=True)
class BitcoinDate:
    """When Bitcoin says the root hash existed, and the block to compare with other sources."""

    time: datetime
    block_hash: bytes


def submit(root_hash: bytes, timeout: float = DEFAULT_TIMEOUT) -> OpenTimestampsAnchor:
    """Send `root_hash` to the calendars and return a pending anchor.

    One answer is enough. The calendars receive neither the root hash nor its digest, but
    a hash of the digest and a random nonce, as the `ots` client does.

    Only the paths to a known calendar are kept from an answer, so that one server cannot
    spoil the anchor with blocks of its own, addresses, or a tree too deep to be read.
    """
    digest = hashlib.sha256(root_hash).digest()
    nonce = secrets.token_bytes(_NONCE_SIZE)
    stamp, tip = _blinded(digest, nonce)
    accepted = False
    for url in AGGREGATORS:
        try:
            paths = _ask_aggregator(url, tip.msg, timeout)
            trial, trial_tip = _blinded(digest, nonce)
            trial_tip.merge(paths)
            _read_ots(_serialize(trial), root_hash)  # it must be readable back
        except AnchorError:
            continue
        tip.merge(paths)
        accepted = True
    if not accepted:
        raise AnchorError("no calendar accepted the timestamp")
    return OpenTimestampsAnchor(ots=_serialize(stamp))


def upgrade(
    anchor: OpenTimestampsAnchor, root_hash: bytes, timeout: float = DEFAULT_TIMEOUT
) -> OpenTimestampsAnchor:
    """Return `anchor` confirmed by a Bitcoin block, or unchanged if none holds it yet.

    An anchor that is already confirmed is checked first. Raise AnchorError if nothing
    confirms it and something is wrong: no calendar answered, or a named block could not
    be checked. One failing calendar among others that answer is not reported.
    """
    if anchor.block_header is not None:
        verify_anchor(anchor, root_hash)
        return anchor
    stamp = _read_ots(anchor.ots, root_hash)
    answers, failure = _ask_calendars(stamp, timeout)
    # Blocks are tried in turns, so that those one calendar names cannot hide another's.
    # The groups with the earliest block go first: that block gives the best date.
    groups = [_candidates(tree) for tree in (stamp, *answers)]
    groups = sorted(filter(None, groups), key=lambda group: group[0][2].height)
    for candidate in _in_turns(groups, _MAX_BLOCKS):
        try:
            confirmed = _confirm(candidate, root_hash, timeout)
        except AnchorError as error:
            failure = error
            continue
        if confirmed is not None:
            return confirmed
    if failure is not None:
        raise failure
    return anchor


def verify_anchor(anchor: OpenTimestampsAnchor, root_hash: bytes) -> BitcoinDate | None:
    """Return the Bitcoin date of `root_hash`, None for a pending anchor, offline.

    AnchorError means the anchor is not about `root_hash` or does not hold. The block
    height written in the .ots file cannot be checked without the chain: it is not used.
    """
    stamp = _read_ots(anchor.ots, root_hash)
    if anchor.block_header is None:
        return None
    header = check_block_header(anchor.block_header)
    for message, _attestation in _bitcoin_attestations(stamp):
        if hmac.compare_digest(message, header.merkle_root):
            return BitcoinDate(time=header.time, block_hash=header.block_hash)
    raise AnchorError("the opentimestamps path does not lead to the block header")


def _read_ots(ots: bytes, root_hash: bytes) -> Any:  # noqa: ANN401 (the library is untyped)
    """Parse an .ots file about `root_hash` and return its Timestamp."""
    try:
        context = BytesDeserializationContext(ots)
        file = DetachedTimestampFile.deserialize(context)
    except Exception as error:
        # Any exception: the file is untrusted, and the library raises many unrelated types.
        raise AnchorError("the opentimestamps file is not valid") from error
    digest = hashlib.sha256(root_hash).digest()
    if not isinstance(file.file_hash_op, OpSHA256) or not hmac.compare_digest(
        file.file_digest, digest
    ):
        raise AnchorError("the opentimestamps file is about something else than the root hash")
    return file.timestamp


def _read_answer(answer: bytes, message: bytes) -> Any:  # noqa: ANN401 (the library is untyped)
    """Parse what a calendar sent about `message`."""
    try:
        context = BytesDeserializationContext(answer)
        stamp = Timestamp.deserialize(context, message)
        context.assert_eof()
    except Exception as error:
        raise AnchorError("a calendar sent an answer that is not a timestamp") from error
    return stamp


def _serialize(stamp: Any) -> bytes:  # noqa: ANN401 (the library is untyped)
    context = BytesSerializationContext()
    DetachedTimestampFile(OpSHA256(), stamp).serialize(context)
    return bytes(context.getbytes())


def _nodes(stamp: Any) -> Iterator[Any]:  # noqa: ANN401 (the library is untyped)
    yield stamp
    for child in stamp.ops.values():
        yield from _nodes(child)


def _bitcoin_attestations(stamp: Any) -> Iterator[tuple[bytes, Any]]:  # noqa: ANN401
    for message, attestation in stamp.all_attestations():
        if isinstance(attestation, BitcoinBlockHeaderAttestation):
            yield message, attestation


def _blinded(digest: bytes, nonce: bytes) -> tuple[Any, Any]:
    """A new timestamp of `digest`, and its node for SHA-256(digest, nonce)."""
    stamp = Timestamp(digest)
    return stamp, stamp.ops.add(OpAppend(nonce)).ops.add(OpSHA256())


def _ask_aggregator(url: str, message: bytes, timeout: float) -> Any:  # noqa: ANN401
    """Send `message` to one server; return the paths of its answer that seal keeps."""
    answer = fetch(f"{url}/digest", url, timeout, message, _HEADERS)
    if len(answer) > _MAX_SUBMIT_ANSWER:
        raise AnchorError(f"{url} sent an answer that is too large")
    stamp = _read_answer(answer, message)
    # One path for each known calendar.
    known = {
        item.uri: (node_message, item)
        for node_message, item in stamp.all_attestations()
        if isinstance(item, PendingAttestation) and item.uri in CALENDARS
    }
    if not known:
        raise AnchorError(f"{url} named no calendar that seal knows")
    paths = Timestamp(message)
    for node_message, item in known.values():
        paths.merge(_path_to(stamp, node_message, item))
    return paths


def _in_turns[T](groups: Sequence[Sequence[T]], limit: int) -> list[T]:
    """The first of each group, then the second of each, and so on: `limit` items at most."""
    turns = itertools.zip_longest(*groups)
    return [item for turn in turns for item in turn if item is not None][:limit]


def _ask_calendars(
    stamp: Any,  # noqa: ANN401 (the library is untyped)
    timeout: float,
) -> tuple[list[Any], AnchorError | None]:
    """What the known calendars add to `stamp`, one tree for each answer.

    The second value says why, if not one of them answered. "Not in a block yet" is an
    answer. The answers are not merged: see upgrade.
    """
    pending: dict[str, list[tuple[Any, str]]] = {url: [] for url in sorted(CALENDARS)}
    for node in _nodes(stamp):
        for item in node.attestations:
            if isinstance(item, PendingAttestation) and item.uri in CALENDARS:
                pending[item.uri].append((node, item.uri))
    requests = _in_turns(list(pending.values()), _MAX_CALENDAR_REQUESTS)
    if not requests and not any(_bitcoin_attestations(stamp)):
        return [], AnchorError("the timestamp names no calendar that seal knows")
    answers, answered, failure = [], False, None
    for node, url in requests:
        try:
            body = fetch(f"{url}/timestamp/{node.msg.hex()}", url, timeout, headers=_HEADERS)
            answers.append(_graft(stamp, node, _read_answer(body, node.msg)))
            answered = True
        except NotFoundError:
            answered = True
        except AnchorError as error:
            failure = error
    return answers, None if answered else failure


def _graft(stamp: Any, node: Any, answer: Any) -> Any:  # noqa: ANN401
    """A copy of the path of `stamp` down to `node`, where `answer` takes its place."""
    if stamp is node:
        return answer
    for op, child in stamp.ops.items():
        rest = _graft(child, node, answer)
        if rest is not None:
            branch = Timestamp(stamp.msg)
            branch.ops[op] = rest
            return branch
    return None


def _candidates(tree: Any) -> list[tuple[Any, bytes, Any]]:  # noqa: ANN401
    """The Bitcoin attestations of `tree`, the earliest block first."""
    found = [(tree, message, item) for message, item in _bitcoin_attestations(tree)]
    return sorted(found, key=lambda candidate: candidate[2].height)


def _confirm(
    candidate: tuple[Any, bytes, Any], root_hash: bytes, timeout: float
) -> OpenTimestampsAnchor | None:
    """The confirmed anchor for one Bitcoin attestation, or None while its block is too new."""
    tree, message, attestation = candidate
    raw = fetch_block_header(attestation.height, timeout)
    if raw is None:
        return None
    if not hmac.compare_digest(check_block_header(raw).merkle_root, message):
        raise AnchorError("a calendar named a block that does not hold the timestamp")
    # Only the path to this block is kept: the other branches are no longer of any use, and
    # nothing would check their bytes.
    kept = _path_to(tree, message, attestation)
    try:
        confirmed = OpenTimestampsAnchor(ots=_serialize(kept), block_header=raw)
    except InvalidProofError as error:
        raise AnchorError("the completed timestamp is too large for a proof") from error
    verify_anchor(confirmed, root_hash)  # it must be readable back
    return confirmed


def _path_to(stamp: Any, message: bytes, attestation: Any) -> Any:  # noqa: ANN401
    """A copy of `stamp` reduced to one path, down to `attestation` on `message`."""
    if hmac.compare_digest(stamp.msg, message) and attestation in stamp.attestations:
        leaf = Timestamp(stamp.msg)
        leaf.attestations.add(attestation)
        return leaf
    for op, child in stamp.ops.items():
        kept = _path_to(child, message, attestation)
        if kept is not None:
            branch = Timestamp(stamp.msg)
            branch.ops[op] = kept
            return branch
    return None
