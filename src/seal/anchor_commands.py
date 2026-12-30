# SPDX-License-Identifier: AGPL-3.0-or-later
"""seal upgrade, and the anchoring that seal file --anchor asks for.

With seal file --server, these are the only commands that use the network. They send hashes
derived from the tree head of a proof, never the file, its name or its salt.
"""

from dataclasses import replace
from pathlib import Path
from typing import Annotated

import typer

from seal.anchors.errors import AnchorError
from seal.anchors.providers import Anchors, complete_anchors
from seal.console import fail, format_time, printable, say
from seal.core.anchor import Anchor, AnchorDate
from seal.core.codec import decode_proof, encode_proof
from seal.core.errors import SealError
from seal.core.proof import Proof
from seal.core.sealing import build_proof
from seal.proof_files import read_proof_bytes, replace_file

ProofPath = Annotated[
    Path, typer.Argument(metavar="PROOF", exists=True, dir_okay=False, show_default=False)
]


def upgrade_proof(proof_path: ProofPath) -> None:
    """Request or complete the anchors of a proof. This uses the network."""
    anchor_proof(proof_path)


def anchor_proof(path: Path) -> None:
    """Anchor the proof at `path` as far as possible today, and say where it stands."""
    try:
        raw = read_proof_bytes(path)
        proof = _coherent(raw)
        root_hash = proof.log.tree_head.root_hash
        anchors, failures = complete_anchors(root_hash, proof.anchors)
        if anchors != proof.anchors:
            replace_file(path, encode_proof(replace(proof, anchors=anchors)), raw)
    except OSError as error:
        fail(f"cannot update the proof: {error.strerror}")
    except SealError as error:
        fail(f"cannot anchor the proof: {error}")
    broken = _report(anchors, root_hash)
    if failures:
        # A message can quote what a server sent.
        problems = "; ".join(printable(str(error)) for error in failures)
        advice = (
            "The proof is kept, but an anchor in it does not verify, and seal does not replace it."
            if broken
            else "The proof is kept: run seal upgrade to try again."
        )
        fail(f"NOT FULLY ANCHORED: {problems}. {advice}")


def describe(date: AnchorDate) -> str:
    """One line about one checked anchor."""
    if date.time is None:
        return (
            "Pending: the OpenTimestamps anchor dates nothing yet. Run seal upgrade in a few hours."
        )
    when = format_time(date.time)
    if date.block_hash is None:
        return f"Time-stamped by {date.authority}: this tree head existed by {when}."
    return (
        f"Anchored in Bitcoin: this tree head existed by {when}, give or take two hours, "
        f"in block {date.block_hash.hex()}. Compare this block hash with a source of your own."
    )


def _coherent(raw: bytes) -> Proof:
    """Decode a proof, and refuse to anchor one whose parts do not hold together."""
    proof = decode_proof(raw)
    build_proof(proof.subject.filename, proof.subject.salt, proof.subject.digests, proof.log)
    return proof


def _report(anchors: tuple[Anchor, ...], root_hash: bytes) -> bool:
    """Say where each anchor stands, and return whether one of them does not hold."""
    verifier = Anchors()
    broken = False
    for anchor in anchors:
        try:
            say(describe(verifier.verify(anchor, root_hash)))
        except AnchorError:
            broken = True  # why is among the failures already
    return broken
