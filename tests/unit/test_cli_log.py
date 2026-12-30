# SPDX-License-Identifier: AGPL-3.0-or-later
"""Command line with the log: sealing into it, verifying against it, checking it."""

import json
import re
import sqlite3
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path

import pytest
from typer.testing import CliRunner, Result

from seal.cli import app
from seal.core.codec import decode_proof, encode_proof
from seal.core.digests import hash_chunks
from seal.core.merkle import leaf_hash, merkle_root
from seal.core.proof import LogEntry
from seal.core.sealing import build_proof
from seal.log.log import Log
from seal.signers.key_file import KeyFile, key_path

runner = CliRunner()
SALT = bytes(range(32))
type Tamper = Callable[..., None]


def run(*args: object) -> Result:
    return runner.invoke(app, [str(arg) for arg in args])


def seal(tmp_path: Path, name: str, content: bytes) -> Path:
    path = tmp_path / name
    path.write_bytes(content)
    result = run("file", path)
    assert result.exit_code == 0, result.output
    return path


def head_of(output: str) -> tuple[int, str]:
    size = re.search(r"tree_size: (\d+)", output)
    root = re.search(r"root_hash: ([0-9a-f]{64})", output)
    assert size is not None
    assert root is not None
    return int(size.group(1)), root.group(1)


@pytest.fixture
def three(tmp_path: Path) -> list[Path]:
    return [seal(tmp_path, f"piece-{n}.pdf", f"content {n}".encode()) for n in range(3)]


def test_each_seal_is_a_new_entry_of_the_log(tmp_path: Path, private_log: Path) -> None:
    for index in range(3):
        path = tmp_path / f"{index}.txt"
        path.write_bytes(b"same content")
        result = run("file", path)

        assert result.exit_code == 0
        assert f"Sealed as entry {index} of the log" in result.output
        proof = decode_proof(path.with_name(path.name + ".seal.json").read_bytes())
        assert proof.log.leaf_index == index
        assert proof.log.tree_head.tree_size == index + 1
    with Log.open(private_log, create=False, keys=KeyFile(private_log)) as log:
        head = log.head()
        assert head is not None
        assert head.tree_size == 3


def test_the_log_path_can_be_chosen(tmp_path: Path) -> None:
    path = tmp_path / "a.txt"
    path.write_bytes(b"x")
    chosen = tmp_path / "elsewhere" / "my.db"

    assert run("file", path, "--log", chosen).exit_code == 0
    with Log.open(chosen, create=False, keys=KeyFile(chosen)) as log:
        head = log.head()
        assert head is not None
        assert head.tree_size == 1


def proof_file(path: Path) -> Path:
    return path.with_name(path.name + ".seal.json")


def unsigned(path: Path) -> None:
    """Remove the signature from the proof of `path`, as anyone holding the proof can."""
    document = json.loads(proof_file(path).read_bytes())
    del document["log"]["log_id"], document["log"]["tree_head"]["signature"]
    proof_file(path).write_text(json.dumps(document))


def test_a_signed_proof_from_a_larger_log_needs_no_log(three: list[Path]) -> None:
    """The signature vouches for the size of the log: the key alone is enough."""
    result = run("verify", three[1])

    assert result.exit_code == 0, result.output
    assert "Entry 1 of the 2 entries signed by the log" in result.output
    assert "whoever holds that key could sign any date" in result.output


def test_an_unsigned_proof_from_a_larger_log_needs_the_log(
    three: list[Path], private_log: Path
) -> None:
    unsigned(three[1])

    result = run("verify", three[1], "--allow-unsigned")

    assert result.exit_code == 2
    assert "trusted tree head" in result.output
    assert f"--log {private_log}" in result.output


def test_the_default_log_follows_xdg(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("SEAL_LOG")
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))
    path = tmp_path / "a.txt"
    path.write_bytes(b"x")

    assert run("file", path).exit_code == 0
    assert (tmp_path / "data" / "seal" / "log.db").is_file()


def test_verify_against_the_log(three: list[Path], private_log: Path) -> None:
    for index, path in enumerate(three):
        result = run("verify", path, "--log", private_log)

        assert result.exit_code == 0, result.output
        assert result.output.startswith("VALID")
        assert f"Entry {index} of the {index + 1} entries signed by the log" in result.output
        assert "Your log holds this very tree head" in result.output
        assert "rewritten as a whole" not in result.output  # the signatures would show it
        assert "timestamp" not in result.output


def test_an_unsigned_proof_is_still_checked_against_the_log(
    three: list[Path], private_log: Path
) -> None:
    unsigned(three[1])

    result = run("verify", three[1], "--log", private_log, "--allow-unsigned")

    assert result.exit_code == 0, result.output
    assert "Entry 1 of the 2 entries recorded in your log" in result.output
    assert "vouches for it to you alone" in result.output
    assert "rewritten as a whole would too" in result.output


def test_an_altered_file_is_still_altered_with_the_log(
    three: list[Path], private_log: Path
) -> None:
    three[2].write_bytes(b"content 3")

    result = run("verify", three[2], "--log", private_log)

    assert result.exit_code == 1
    assert "ALTERED" in result.output


def test_a_proof_from_another_log_is_refused(tmp_path: Path, three: list[Path]) -> None:
    other = tmp_path / "other.db"
    seal_elsewhere = tmp_path / "z.txt"
    seal_elsewhere.write_bytes(b"z")
    assert run("file", seal_elsewhere, "--log", other).exit_code == 0

    result = run("verify", three[0], "--log", other)

    assert result.exit_code == 2
    assert "INVALID PROOF" in result.output


def test_a_proof_from_a_larger_tree_than_the_log_is_refused(
    three: list[Path], tmp_path: Path
) -> None:
    small = tmp_path / "small.db"
    lonely = tmp_path / "lonely.txt"
    lonely.write_bytes(b"alone")
    assert run("file", lonely, "--log", small).exit_code == 0

    result = run("verify", three[2], "--log", small)

    assert result.exit_code == 2
    assert "does not come from this log" in result.output


def test_verify_with_a_missing_log_is_an_error(three: list[Path], tmp_path: Path) -> None:
    result = run("verify", three[1], "--log", tmp_path / "missing.db")

    assert result.exit_code == 2
    assert "cannot use the log" in result.output
    assert not (tmp_path / "missing.db").exists()


def test_a_file_that_is_not_a_log_is_an_error(three: list[Path], tmp_path: Path) -> None:
    junk = tmp_path / "junk.db"
    junk.write_bytes(b"this is not sqlite" * 100)

    result = run("verify", three[1], "--log", junk)

    assert result.exit_code == 2
    assert "cannot use the log" in result.output


def test_log_head_of_a_missing_log(tmp_path: Path) -> None:
    result = run("log", "head", "--log", tmp_path / "none.db")

    assert result.exit_code == 2


def test_log_head_of_an_empty_log(tmp_path: Path) -> None:
    empty = tmp_path / "empty.db"
    Log.open(empty, create=True, keys=KeyFile(empty)).close()

    result = run("log", "head", "--log", empty)

    assert result.exit_code == 0
    assert "empty" in result.output


def test_log_head_shows_the_latest_head(three: list[Path], private_log: Path) -> None:
    result = run("log", "head")

    assert result.exit_code == 0
    with Log.open(private_log, create=False, keys=KeyFile(private_log)) as log:
        head = log.head()
        assert head is not None
    assert head_of(result.output) == (3, head.root_hash.hex())
    assert re.search(r"timestamp: \d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", result.output)


def test_log_check_accepts_a_log_that_only_grew(tmp_path: Path, three: list[Path]) -> None:
    kept = head_of(run("log", "head").output)
    seal(tmp_path, "later.txt", b"later")

    result = run("log", "check", *kept)

    assert result.exit_code == 0, result.output
    assert result.output.startswith("CONSISTENT")


def test_log_check_detects_a_rewritten_log(
    tmp_path: Path, three: list[Path], private_log: Path, tamper: Tamper
) -> None:
    """Milestone 2 criterion, end to end: a kept tree head exposes a rewritten entry."""
    kept = head_of(run("log", "head").output)
    seal(tmp_path, "later.txt", b"later")
    tamper(private_log, ("UPDATE leaves SET leaf_hash = ? WHERE leaf_index = 0", (bytes(32),)))

    result = run("log", "check", *kept)

    assert result.exit_code == 1
    assert "INCONSISTENT" in result.output


def test_removed_safeguards_are_reported_as_tampering(three: list[Path], private_log: Path) -> None:
    with sqlite3.connect(private_log, isolation_level=None) as db:
        db.execute("DROP TRIGGER leaves_are_final_update")
    db.close()

    result = run("log", "head")

    assert result.exit_code == 1
    assert "TAMPERED" in result.output


def test_a_deleted_entry_is_a_negative_verdict(
    three: list[Path], private_log: Path, tamper: Tamper
) -> None:
    kept = head_of(run("log", "head").output)
    tamper(private_log, ("DELETE FROM leaves WHERE leaf_index = 1", ()))

    result = run("log", "check", *kept)

    assert result.exit_code == 1
    assert "INCONSISTENT" in result.output


def test_a_forged_proof_against_a_rewritten_head_is_refused(
    tmp_path: Path, three: list[Path], private_log: Path, tamper: Tamper
) -> None:
    """The forger rewrites head 2 so that it covers a file that was never sealed."""
    leaf_a = decode_proof(three[0].with_name("piece-0.pdf.seal.json").read_bytes()).log.leaf_hash
    stored = decode_proof(three[1].with_name("piece-1.pdf.seal.json").read_bytes())
    forged_file = tmp_path / "forged.txt"
    forged_file.write_bytes(b"never sealed")
    digests = hash_chunks(SALT, [b"never sealed"])
    forged_leaf = leaf_hash(digests.leaf_data())
    forged_root = merkle_root([leaf_a, forged_leaf])
    head = replace(stored.log.tree_head, root_hash=forged_root)
    entry = LogEntry(1, forged_leaf, (leaf_a,), head, stored.log.log_id)
    proof_path = tmp_path / "forged.txt.seal.json"
    proof_path.write_bytes(encode_proof(build_proof("forged.txt", SALT, digests, entry)))
    latest = head_of(run("log", "head").output)
    tamper(private_log, ("UPDATE tree_heads SET root_hash = ? WHERE tree_size = 2", (forged_root,)))

    verified = run("verify", forged_file, "--log", private_log)
    checked = run("log", "check", *latest)

    assert verified.exit_code == 1
    assert "VALID" not in verified.output.replace("INVALID", "")
    assert "REWRITTEN" in verified.output
    assert checked.exit_code == 1
    assert "size 2" in checked.output


def test_log_check_detects_a_replaced_log(
    tmp_path: Path, three: list[Path], private_log: Path
) -> None:
    kept = head_of(run("log", "head").output)
    private_log.unlink()
    key_path(private_log).unlink()  # a new log, with a new key
    for n in range(5):
        seal(tmp_path, f"new-{n}.txt", f"new {n}".encode())

    result = run("log", "check", *kept)

    assert result.exit_code == 1


def test_log_check_rejects_a_malformed_root(three: list[Path]) -> None:
    result = run("log", "check", "3", "ABCD")

    assert result.exit_code == 2
    assert "64 lowercase" in result.output


def test_log_check_rejects_a_negative_size(three: list[Path]) -> None:
    assert run("log", "check", "-1", "00" * 32).exit_code == 2


def test_a_coherent_rewrite_is_caught_by_the_signatures(
    tmp_path: Path, three: list[Path], private_log: Path, tamper: Tamper
) -> None:
    """The limit of milestone 2: a log rewritten as a whole agreed with itself. Without
    the private key, the forger cannot sign the heads again."""
    kept = head_of(run("log", "head").output)
    leaf_a = decode_proof(three[0].with_name("piece-0.pdf.seal.json").read_bytes()).log.leaf_hash
    stored = decode_proof(three[1].with_name("piece-1.pdf.seal.json").read_bytes())
    forged_file = tmp_path / "forged.txt"
    forged_file.write_bytes(b"never sealed")
    digests = hash_chunks(SALT, [b"never sealed"])
    forged_leaf = leaf_hash(digests.leaf_data())
    with Log.open(private_log, create=False, keys=KeyFile(private_log)) as log:
        path = log.consistency_proof(2, 3)
    assert path is not None
    leaf_c = path[-1]  # the third leaf, a full subtree of one
    leaves = [leaf_a, forged_leaf, leaf_c]
    head = replace(stored.log.tree_head, root_hash=merkle_root(leaves[:2]))
    entry = LogEntry(1, forged_leaf, (leaf_a,), head, stored.log.log_id)
    proof_path = tmp_path / "forged.txt.seal.json"
    proof_path.write_bytes(encode_proof(build_proof("forged.txt", SALT, digests, entry)))
    tamper(
        private_log,
        ("UPDATE leaves SET leaf_hash = ? WHERE leaf_index = 1", (forged_leaf,)),
        ("UPDATE tree_heads SET root_hash = ? WHERE tree_size = 2", (merkle_root(leaves[:2]),)),
        ("UPDATE tree_heads SET root_hash = ? WHERE tree_size = 3", (merkle_root(leaves),)),
    )

    verified = run("verify", forged_file, "--log", private_log)
    alone = run("verify", forged_file)
    checked = run("log", "check", *kept)

    assert verified.exit_code == 1
    assert "not signed by the key of the log" in verified.output
    assert alone.exit_code == 2
    assert "signature of the tree head is not valid" in alone.output
    assert checked.exit_code == 1


def test_a_missing_tree_head_is_tampering(
    three: list[Path], private_log: Path, tamper: Tamper
) -> None:
    kept = head_of(run("log", "head").output)
    tamper(private_log, ("DELETE FROM tree_heads WHERE tree_size = 2", ()))

    checked = run("log", "check", *kept)
    verified = run("verify", three[0], "--log", private_log)

    assert checked.exit_code == 1
    assert "size 2 is missing" in checked.output
    assert verified.exit_code == 1


def test_a_deleted_leaf_makes_verify_fail_with_1(
    three: list[Path], private_log: Path, tamper: Tamper
) -> None:
    tamper(private_log, ("DELETE FROM leaves WHERE leaf_index = 1", ()))

    result = run("verify", three[2], "--log", private_log)

    assert result.exit_code == 1
    assert "REWRITTEN" in result.output


def test_check_of_an_empty_log_against_the_empty_tree(tmp_path: Path) -> None:
    empty = tmp_path / "empty.db"
    Log.open(empty, create=True, keys=KeyFile(empty)).close()
    empty_root = merkle_root([]).hex()

    assert run("log", "check", "0", empty_root, "--log", empty).exit_code == 0
    assert run("log", "check", "0", "00" * 32, "--log", empty).exit_code == 1
    assert run("log", "check", "1", empty_root, "--log", empty).exit_code == 1


def test_a_deleted_latest_head_makes_verify_fail_with_1(
    three: list[Path], private_log: Path, tamper: Tamper
) -> None:
    tamper(private_log, ("DELETE FROM tree_heads WHERE tree_size = 3", ()))

    result = run("verify", three[2], "--log", private_log)

    assert result.exit_code == 1
    assert "REWRITTEN" in result.output
    assert "does not come from this log" not in result.output


def test_a_malformed_head_row_is_a_negative_verdict(
    three: list[Path], private_log: Path, tamper: Tamper
) -> None:
    kept = head_of(run("log", "head").output)
    tamper(private_log, ("UPDATE tree_heads SET timestamp = 'garbage' WHERE tree_size = 1", ()))

    assert run("verify", three[1], "--log", private_log).exit_code == 1
    assert run("log", "check", *kept).exit_code == 1


def test_log_head_refuses_to_show_a_head_of_a_tampered_log(
    three: list[Path], private_log: Path, tamper: Tamper
) -> None:
    tamper(private_log, ("UPDATE tree_heads SET timestamp = 'garbage' WHERE tree_size = 3", ()))

    result = run("log", "head")

    assert result.exit_code == 1
    assert "TAMPERED" in result.output
    assert "root_hash" not in result.output


def test_sealing_into_a_tampered_log_fails_with_1(
    tmp_path: Path, three: list[Path], private_log: Path, tamper: Tamper
) -> None:
    tamper(private_log, ("INSERT INTO leaves VALUES (?, zeroblob(32))", (2**63 - 1,)))
    path = tmp_path / "late.txt"
    path.write_bytes(b"late")

    result = run("file", path)

    assert result.exit_code == 1
    assert "TAMPERED" in result.output
    assert not path.with_name("late.txt.seal.json").exists()


def test_log_head_audits_before_offering_a_head_to_keep(
    three: list[Path], private_log: Path, tamper: Tamper
) -> None:
    """Every row is well formed, but a leaf no longer matches the heads after it."""
    tamper(private_log, ("UPDATE leaves SET leaf_hash = zeroblob(32) WHERE leaf_index = 2", ()))

    result = run("log", "head")

    assert result.exit_code == 1
    assert "root_hash" not in result.output


def test_sealing_never_extends_a_log_that_contradicts_itself(
    tmp_path: Path, three: list[Path], private_log: Path, tamper: Tamper
) -> None:
    tamper(private_log, ("UPDATE leaves SET leaf_hash = zeroblob(32) WHERE leaf_index = 0", ()))
    path = tmp_path / "late.txt"
    path.write_bytes(b"late")

    result = run("file", path)

    assert result.exit_code == 1
    assert "Nothing was sealed" in result.output
    assert not path.with_name("late.txt.seal.json").exists()


def corrupt_schema(log: Path) -> None:
    """Flip one byte of the stored schema into invalid UTF-8, as bit rot could."""
    data = bytearray(log.read_bytes())
    data[data.index(b"leaf_index >= 0") + 3] = 0xE1
    log.write_bytes(bytes(data))


@pytest.mark.parametrize(
    "command",
    [("log", "head"), ("log", "check", "1", "0" * 64), ("file", "{new}"), ("verify", "{old}")],
    ids=["head", "check", "file", "verify"],
)
def test_a_corrupted_log_is_a_clean_error(
    tmp_path: Path, three: list[Path], private_log: Path, command: tuple[str, ...]
) -> None:
    corrupt_schema(private_log)
    new = tmp_path / "new.txt"
    new.write_bytes(b"new")
    names = {"{new}": str(new), "{old}": str(three[1])}
    args = [names.get(arg, arg) for arg in command]
    if command[0] == "verify":
        args += ["--log", str(private_log)]

    result = run(*args)

    assert result.exit_code == 2
    assert "not a seal log" in result.output
    assert "internal error" not in result.output


@pytest.mark.parametrize(
    ("command", "method"),
    [(("log", "head"), "audited_head"), (("log", "check", "0", "{empty}"), "check")],
)
def test_a_database_failure_while_reading_is_an_error(
    three: list[Path], monkeypatch: pytest.MonkeyPatch, command: tuple[str, ...], method: str
) -> None:
    def broken(*_args: object) -> None:
        raise sqlite3.OperationalError("disk I/O error")

    monkeypatch.setattr(Log, method, broken)
    args = [merkle_root([]).hex() if arg == "{empty}" else arg for arg in command]

    result = run(*args)

    assert result.exit_code == 2
    assert "cannot read the log" in result.output
    assert "disk I/O" not in result.output


def test_a_database_failure_while_sealing_is_an_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def broken(*_args: object) -> None:
        raise sqlite3.OperationalError("disk I/O error")

    monkeypatch.setattr(Log, "append", broken)
    path = tmp_path / "a.txt"
    path.write_bytes(b"a")

    result = run("file", path)

    assert result.exit_code == 2
    assert "cannot add the file to the log" in result.output
    assert not path.with_name("a.txt.seal.json").exists()
