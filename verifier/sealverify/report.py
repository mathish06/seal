# SPDX-License-Identifier: Apache-2.0
"""Say what a VALID verdict rests on, and what it does not cover."""

import datetime
import re
import unicodedata

from sealverify.anchors import AnchorDate
from sealverify.proof import Proof

# Printable as Python sees it, yet blank on screen: braille blank and Hangul fillers.
_BLANKS = "\u115f\u1160\u2800\u3164\uffa0"


def lines(proof: Proof, dates: tuple[AnchorDate, ...]) -> list[str]:
    said = ["VALID: the file matches this proof, byte for byte."]
    dated = any(date.time is not None for date in dates)
    said += _signed(proof, dated) if proof.log_id is not None else _unsigned(proof, dated)
    said += [_anchor(date) for date in dates]
    if dates:
        said.append(
            "Anchors are not signed by the log: one can be removed from a proof unnoticed, "
            "and some of their bytes can change without changing what is said above."
        )
    return said


def _signed(proof: Proof, dated: bool) -> list[str]:
    head = proof.head
    identity = proof.log_id.hex() if proof.log_id is not None else ""
    basis = (
        "The anchors below date this tree head without trusting that key."
        if dated
        else "Whoever holds that key could sign any date, and no anchor dates this tree head."
    )
    return [
        f"Entry {proof.leaf_index} of the {head.tree_size} entries signed by the log "
        f"{identity} on {head.timestamp}.",
        f"The date above is the one the key of the log signed. {basis}",
        f"Not authenticated: {_name(proof)}",
    ]


def _unsigned(proof: Proof, dated: bool) -> list[str]:
    limits = (
        "This proof is not signed: nothing vouches for its origin, and its date rests on "
        "its anchors alone."
        if dated
        else "This proof is not signed: it guarantees neither the origin nor the date of the "
        "file, anyone could have created it at any time."
    )
    return [limits, f"Not authenticated: {_name(proof)}, timestamp {proof.head.timestamp}"]


def _anchor(date: AnchorDate) -> str:
    if date.time is None:
        return (
            "Pending: the OpenTimestamps anchor dates nothing yet. Run seal upgrade in a few hours."
        )
    when = date.time.astimezone(datetime.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    if date.block_hash is None:
        return f"Time-stamped by {date.authority}: this tree head existed by {when}."
    return (
        f"Anchored in Bitcoin: this tree head existed by {when}, give or take two hours, "
        f"in block {date.block_hash.hex()}. Compare this block hash with a source of your own."
    )


def _name(proof: Proof) -> str:
    return f'filename "{_quoted(proof.subject.filename)}"'


def _quoted(name: str) -> str:
    """The file name is not authenticated: nothing in it may pass for a part of the report,
    by a control character, by blank padding that wraps, or by closing the quotes."""
    shown = ""
    # A combining mark belongs after a letter or a digit. Anywhere else it may draw nothing
    # and break up the spaces that would otherwise be escaped.
    follows_text = False
    for char in name:
        mark = unicodedata.category(char).startswith("M")
        if mark and not follows_text:
            shown += f"\\u{ord(char):04x}"
        else:
            shown += _shown(char)
        follows_text = follows_text if mark else char.isalnum() and char not in _BLANKS
    return re.sub(" {2,}", lambda run: "\\x20" * len(run[0]), shown)


def _shown(char: str) -> str:
    if char == '"':
        return '\\"'
    if char in _BLANKS:
        return f"\\u{ord(char):04x}"
    if char.isprintable():
        return char
    return char.encode("unicode_escape").decode("ascii")
