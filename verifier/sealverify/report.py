# SPDX-License-Identifier: Apache-2.0
"""Say what a VALID verdict rests on, and what it does not cover."""

import re
import unicodedata

from sealverify.proof import Proof

# Printable as Python sees it, yet blank on screen: braille blank and Hangul fillers.
_BLANKS = "\u115f\u1160\u2800\u3164\uffa0"


def lines(proof: Proof) -> list[str]:
    name = f'filename "{_quoted(proof.subject.filename)}"'
    head = proof.head
    said = ["VALID: the file matches this proof, byte for byte."]
    if proof.log_id is None:
        said.append(
            "This proof is not signed: it guarantees neither the origin nor the date of the "
            "file, anyone could have created it at any time."
        )
        said.append(f"Not authenticated: {name}, timestamp {head.timestamp}")
        return said
    said.append(
        f"Entry {proof.leaf_index} of the {head.tree_size} entries signed by the log "
        f"{proof.log_id.hex()} on {head.timestamp}."
    )
    said.append(
        "The date above is the one the key of the log signed: whoever holds that key could "
        "sign any date, and no anchor dates this tree head."
    )
    said.append(f"Not authenticated: {name}")
    return said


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
