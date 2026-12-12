# SPDX-License-Identifier: AGPL-3.0-or-later
"""Command line: seal a file, verify it, and say clearly what is proven."""

import json
import os
import stat
from pathlib import Path

import pytest
from typer.testing import CliRunner, Result

from seal.cli import CHUNK_SIZE, app, read_chunks
from seal.core.codec import decode_proof, encode_proof

runner = CliRunner()


def run(*args: object) -> Result:
    return runner.invoke(app, [str(arg) for arg in args])


@pytest.fixture
def sealed(tmp_path: Path) -> Path:
    """A sealed file, with its proof next to it."""
    path = tmp_path / "piece-12.pdf"
    path.write_bytes(b"hello world")
    assert run("file", path).exit_code == 0
    return path


def proof_of(path: Path) -> Path:
    return path.with_name(path.name + ".seal.json")


def test_seal_then_verify(sealed: Path) -> None:
    result = run("verify", sealed)

    assert result.exit_code == 0
    assert result.output.startswith("VALID")


def test_the_proof_file_is_canonical_and_describes_the_file(sealed: Path) -> None:
    raw = proof_of(sealed).read_bytes()
    proof = decode_proof(raw)

    assert encode_proof(proof) == raw
    assert proof.subject.filename == "piece-12.pdf"
    assert proof.subject.digests.size == 11


def test_two_seals_of_one_file_use_different_salts(sealed: Path, tmp_path: Path) -> None:
    other = tmp_path / "other.json"
    assert run("file", sealed, "--output", other).exit_code == 0

    first, second = decode_proof(proof_of(sealed).read_bytes()), decode_proof(other.read_bytes())
    assert first.subject.salt != second.subject.salt
    assert first.log.leaf_hash != second.log.leaf_hash


def test_verify_states_what_is_not_guaranteed(sealed: Path) -> None:
    output = run("verify", sealed).output

    assert "guarantees neither the origin nor the date" in output
    assert "Not authenticated" in output
    assert "piece-12.pdf" in output


def test_altered_file_exits_with_1(sealed: Path) -> None:
    sealed.write_bytes(b"hello worle")

    result = run("verify", sealed)

    assert result.exit_code == 1
    assert "ALTERED" in result.output
    assert "VALID" not in result.output


def test_renamed_file_is_still_valid(sealed: Path, tmp_path: Path) -> None:
    renamed = sealed.rename(tmp_path / "renamed.pdf")

    assert run("verify", renamed, proof_of(sealed)).exit_code == 0


def test_reformatted_proof_is_accepted(sealed: Path) -> None:
    proof = proof_of(sealed)
    proof.write_text(json.dumps(json.loads(proof.read_bytes()), indent=2), encoding="utf-8")

    assert run("verify", sealed).exit_code == 0


@pytest.mark.parametrize("raw", [b"", b"{}", b"\xff", b" " * 300_000])
def test_invalid_proof_exits_with_2(sealed: Path, raw: bytes) -> None:
    proof_of(sealed).write_bytes(raw)

    result = run("verify", sealed)

    assert result.exit_code == 2
    assert "INVALID PROOF" in result.output


def test_missing_files_exit_with_2(sealed: Path, tmp_path: Path) -> None:
    assert run("file", tmp_path / "absent").exit_code == 2
    assert run("verify", tmp_path / "absent").exit_code == 2
    assert run("verify", sealed, tmp_path / "absent").exit_code == 2
    assert run("file", tmp_path).exit_code == 2


def test_an_existing_proof_is_never_overwritten(sealed: Path) -> None:
    before = proof_of(sealed).read_bytes()

    result = run("file", sealed)

    assert result.exit_code == 2
    assert "already exists" in result.output
    assert proof_of(sealed).read_bytes() == before


def test_the_salt_is_never_displayed(sealed: Path, tmp_path: Path) -> None:
    sealing = run("file", sealed, "--output", tmp_path / "other.json")
    salts = [
        decode_proof(path.read_bytes()).subject.salt.hex()
        for path in (proof_of(sealed), tmp_path / "other.json")
    ]
    outputs = [sealing.output, run("verify", sealed).output]
    sealed.write_bytes(b"altered")
    outputs.append(run("verify", sealed).output)

    for salt in salts:
        assert all(salt not in output for output in outputs)


@pytest.mark.skipif(os.name == "nt", reason="POSIX permissions")
def test_only_the_owner_can_read_the_proof(sealed: Path) -> None:
    """The salt lets a reader confirm a guess about the file: do not share it by default."""
    assert stat.S_IMODE(proof_of(sealed).stat().st_mode) == 0o600


def test_control_characters_of_a_proof_are_not_sent_to_the_terminal(sealed: Path) -> None:
    proof = proof_of(sealed)
    document = json.loads(proof.read_bytes())
    document["subject"]["filename"] = "\x1b[2Jevil‮gpj.exe\n"
    proof.write_text(json.dumps(document), encoding="utf-8")

    result = run("verify", sealed)

    assert result.exit_code == 0
    assert "\\x1b[2Jevil\\u202egpj.exe\\n" in result.output
    assert "\x1b" not in result.output
    assert "‮" not in result.output


def test_files_are_read_in_bounded_chunks(tmp_path: Path) -> None:
    path = tmp_path / "large"
    path.write_bytes(b"x" * (2 * CHUNK_SIZE + 5))

    assert [len(chunk) for chunk in read_chunks(path)] == [1024 * 1024, 1024 * 1024, 5]


def test_a_failed_write_leaves_no_proof_behind(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "a.txt"
    path.write_bytes(b"x")

    def disk_full(_: int) -> None:
        raise OSError(28, "No space left on device")

    monkeypatch.setattr("seal.cli.os.fsync", disk_full)
    result = run("file", path)

    assert result.exit_code == 2
    assert "No space left" in result.output
    assert not proof_of(path).exists()
