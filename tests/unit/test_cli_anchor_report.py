# SPDX-License-Identifier: AGPL-3.0-or-later
"""What seal verify says about anchored proofs: each claim only when it is true."""

import json
from dataclasses import replace
from pathlib import Path

import pytest
from anchor_services import TOKEN, WAITING, Services, proof_of, run

from seal import verify_command
from seal.core.codec import decode_proof, encode_proof

ARGUMENTS = {"none": (), "log": ("--log",), "unsigned": ("--allow-unsigned",)}
UNSIGNED_WORDING = {
    "key": ("vouches for its origin, and its date rests on its anchors", "guarantees neither"),
    "log": ("only its anchors say anything", "neither the origin nor the date"),
}


@pytest.mark.parametrize("options", list(ARGUMENTS))
def test_verify_states_what_the_anchors_say(
    document_file: Path, services: Services, private_log: Path, options: str
) -> None:
    assert run("file", document_file, "--anchor").exit_code == 0
    assert run("upgrade", proof_of(document_file)).exit_code == 0
    extra = (private_log,) if options == "log" else ()

    result = run("verify", document_file, *ARGUMENTS[options], *extra)

    assert result.exit_code == 0, result.output
    assert "Anchored in Bitcoin: this tree head existed by 2026-12-29T12:00:00Z" in result.output
    assert "Time-stamped by freetsa.org" in result.output
    assert "Anchors are not signed" in result.output
    assert "without trusting that key" in result.output
    assert "no anchor" not in result.output


def test_a_removed_anchor_goes_unnoticed_and_the_report_says_it(
    document_file: Path, services: Services
) -> None:
    """Anchors are not signed: the one exception that a proof cannot protect against."""
    assert run("file", document_file, "--anchor").exit_code == 0
    path = proof_of(document_file)
    path.write_bytes(encode_proof(replace(decode_proof(path.read_bytes()), anchors=())))

    result = run("verify", document_file)

    assert result.exit_code == 0
    assert "no anchor dates this tree head" in result.output


def test_a_bad_anchor_among_good_ones_gives_no_verdict(
    document_file: Path, services: Services
) -> None:
    assert run("file", document_file, "--anchor").exit_code == 0
    path = proof_of(document_file)
    bad = (WAITING, replace(TOKEN, token=b"tokeo"))
    path.write_bytes(encode_proof(replace(decode_proof(path.read_bytes()), anchors=bad)))

    result = run("verify", document_file)

    assert result.exit_code == 2
    assert "bad token" in result.output
    assert "VALID:" not in result.output


def unsigned(path: Path) -> None:
    proof = decode_proof(proof_of(path).read_bytes())
    head = replace(proof.log.tree_head, signature=None)
    log = replace(proof.log, log_id=None, tree_head=head)
    proof_of(path).write_bytes(encode_proof(replace(proof, log=log)))


@pytest.mark.parametrize("with_log", [False, True])
@pytest.mark.parametrize("dated", [False, True])
def test_the_wording_of_an_unsigned_proof_follows_what_dates_it(
    document_file: Path, services: Services, private_log: Path, dated: bool, with_log: bool
) -> None:
    services.down = set() if dated else {"rfc3161"}
    run("file", document_file, "--anchor")  # pending alone, or pending and a token
    unsigned(document_file)
    extra = ("--log", private_log) if with_log else ()

    result = run("verify", document_file, "--allow-unsigned", *extra)

    assert result.exit_code == 0, result.output
    anchored, undated = UNSIGNED_WORDING["log" if with_log else "key"]
    assert (anchored in result.output) is dated
    assert (undated in result.output) is not dated


def test_a_pending_anchor_alone_dates_nothing(document_file: Path, services: Services) -> None:
    services.down = {"rfc3161"}
    assert run("file", document_file, "--anchor").exit_code == 2

    result = run("verify", document_file)

    assert result.exit_code == 0, result.output
    assert "no anchor dates this tree head" in result.output
    assert "without trusting that key" not in result.output


@pytest.mark.parametrize("padding", [" " * 60, "  ", "\u2800" * 60, "\u3164 \u3164"])
def test_a_file_name_cannot_pass_for_a_line_of_the_report(
    document_file: Path, padding: str
) -> None:
    assert run("file", document_file).exit_code == 0
    path = proof_of(document_file)
    document = json.loads(path.read_bytes())
    document["subject"]["filename"] = f"a{padding}Time-stamped by freetsa.org"
    path.write_text(json.dumps(document))

    result = run("verify", document_file)

    assert result.exit_code == 0, result.output
    assert padding not in result.output
    assert 'Not authenticated: filename "a\\' in result.output


@pytest.mark.parametrize(
    ("name", "shown"),
    [
        ("a \u034fb", "a \\u034fb"),
        ("a \u034f \ufe0f", "a \\u034f \\ufe0f"),
        ("\u0301a", "\\u0301a"),
        ("e\u0301t\u00e9", "e\u0301t\u00e9"),
    ],
)
def test_marks_that_follow_a_blank_are_made_visible(name: str, shown: str) -> None:
    """Such a mark draws nothing: it would break up the spaces that get escaped."""
    assert verify_command._quoted(name) == shown
