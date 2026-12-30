# SPDX-License-Identifier: AGPL-3.0-or-later
"""Command line with signatures, end to end with SLH-DSA: seal log key, verify --key,
and the private key file next to the log."""

import json
import os
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner, Result

from seal.cli import app
from seal.core.codec import MAX_PUBLIC_KEY_SIZE, decode_proof, decode_public_key
from seal.core.errors import InvalidProofError
from seal.log.log import Log
from seal.signers import slh_dsa
from seal.signers.errors import SignerError
from seal.signers.key_file import KeyFile, key_path

runner = CliRunner()
posix_only = pytest.mark.skipif(os.name != "posix", reason="POSIX permissions")


def run(*args: object) -> Result:
    return runner.invoke(app, [str(arg) for arg in args])


def proof_file(path: Path) -> Path:
    return path.with_name(path.name + ".seal.json")


def new_file(tmp_path: Path, name: str, content: bytes = b"x") -> Path:
    path = tmp_path / name
    path.write_bytes(content)
    return path


@pytest.fixture
def sealed(tmp_path: Path) -> Path:
    path = new_file(tmp_path, "piece.pdf", b"hello world")
    result = run("file", path)
    assert result.exit_code == 0, result.output
    return path


def public_key_of(log: Path | None, target: Path) -> Path:
    """What the owner of a log does: seal log key > log.pub."""
    result = run("log", "key", *(() if log is None else ("--log", log)))
    assert result.exit_code == 0, result.output
    target.write_text(result.stdout)
    return target


def flip_hex(value: str) -> str:
    return ("1" if value[0] == "0" else "0") + value[1:]


def edit_proof(path: Path, change: Any) -> None:  # noqa: ANN401
    document = json.loads(proof_file(path).read_bytes())
    change(document)
    proof_file(path).write_text(json.dumps(document))


def test_log_key_prints_the_public_key_of_the_log_and_nothing_else(sealed: Path) -> None:
    result = run("log", "key")

    assert result.exit_code == 0
    key = decode_public_key(result.stdout.encode())
    assert key.alg == "slh-dsa-sha2-128s"
    assert decode_proof(proof_file(sealed).read_bytes()).log.log_id == key.log_id
    assert result.stdout.count("\n") == 1


def test_log_head_names_the_log(sealed: Path, tmp_path: Path) -> None:
    key = decode_public_key(public_key_of(None, tmp_path / "log.pub").read_bytes())

    assert f"log_id: {key.log_id.hex()}" in run("log", "head").output


def test_a_log_without_key_has_no_key_to_print(tmp_path: Path) -> None:
    result = run("log", "key", "--log", tmp_path / "none.db")

    assert result.exit_code == 2


def test_a_proof_verifies_offline_with_the_public_key_alone(
    sealed: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Milestone 3: whoever receives the proof needs the public key, not the log."""
    public_key = public_key_of(None, tmp_path / "log.pub")
    monkeypatch.setenv("SEAL_LOG", str(tmp_path / "no-log-here.db"))

    verified = run("verify", sealed, "--key", public_key)
    without_key = run("verify", sealed)

    assert verified.exit_code == 0, verified.output
    assert "signed by the log" in verified.output
    assert 'Not authenticated: filename "piece.pdf"' in verified.output
    assert without_key.exit_code == 2
    assert "needs the key of its log" in without_key.output
    assert "--key" in without_key.output


def test_the_key_of_another_log_is_refused(sealed: Path, tmp_path: Path) -> None:
    other = tmp_path / "other.db"
    assert run("file", new_file(tmp_path, "z.txt"), "--log", other).exit_code == 0

    result = run("verify", sealed, "--key", public_key_of(other, tmp_path / "other.pub"))

    assert result.exit_code == 2
    assert "another log" in result.output


def test_a_key_given_for_an_unsigned_proof_is_refused(sealed: Path, tmp_path: Path) -> None:
    """Otherwise removing the signature would be a way around the key."""
    public_key = public_key_of(None, tmp_path / "log.pub")

    def strip(document: dict[str, Any]) -> None:
        del document["log"]["log_id"], document["log"]["tree_head"]["signature"]

    edit_proof(sealed, strip)
    result = run("verify", sealed, "--key", public_key, "--allow-unsigned")

    assert result.exit_code == 2
    assert "this proof is not signed, so --key cannot check it" in result.output


def test_allow_unsigned_does_not_relax_a_signed_proof(
    sealed: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The flag is for proofs without signature: a signed one still needs its key."""
    monkeypatch.setenv("SEAL_LOG", str(tmp_path / "no-log-here.db"))

    result = run("verify", sealed, "--allow-unsigned")

    assert result.exit_code == 2
    assert "needs the key of its log" in result.output


def strip_and_backdate(document: dict[str, Any]) -> None:
    del document["log"]["log_id"], document["log"]["tree_head"]["signature"]
    document["log"]["tree_head"]["timestamp"] = "2001-01-01T00:00:00Z"


def test_removing_the_signature_is_no_way_to_a_valid_verdict(sealed: Path) -> None:
    """Anyone can write an unsigned proof for any file, with any date: exit code 0 must
    not mean "signature checked" for one proof and "nothing checked" for another."""
    edit_proof(sealed, strip_and_backdate)

    result = run("verify", sealed)

    assert result.exit_code == 2
    assert "not signed" in result.output
    assert "--allow-unsigned" in result.output
    assert result.output.startswith("INVALID PROOF")


def test_an_unsigned_proof_is_checked_only_when_asked_and_says_so(sealed: Path) -> None:
    edit_proof(sealed, strip_and_backdate)

    result = run("verify", sealed, "--allow-unsigned")

    assert result.exit_code == 0, result.output
    assert "This proof is not signed" in result.output
    assert (
        'Not authenticated: filename "piece.pdf", timestamp 2001-01-01T00:00:00Z' in result.output
    )


def test_the_report_names_where_the_key_comes_from(sealed: Path, tmp_path: Path) -> None:
    public_key = public_key_of(None, tmp_path / "log.pub")

    assert "Key of the log: taken from your log." in run("verify", sealed).output
    assert "Key of the log: taken from --key." in run("verify", sealed, "--key", public_key).output
    with_log = run("verify", sealed, "--log", os.environ["SEAL_LOG"])
    assert "Key of the log: taken from the log given with --log." in with_log.output


def test_key_and_log_must_name_the_same_log(sealed: Path, tmp_path: Path) -> None:
    """Otherwise the report would say that the log holds a head signed by its key."""
    other = tmp_path / "other.db"
    assert run("file", new_file(tmp_path, "z.txt"), "--log", other).exit_code == 0
    own_key = public_key_of(None, tmp_path / "log.pub")

    result = run("verify", sealed, "--key", own_key, "--log", other)

    assert result.exit_code == 2
    assert "--key is not the key of the log given with --log" in result.output


@pytest.mark.parametrize(
    "change",
    [
        lambda head: head.update(timestamp="2020-01-01T00:00:00Z"),
        lambda head: head["signature"].update(value=flip_hex(head["signature"]["value"])),
        lambda head: head["signature"].update(value="ab" * 7856),
    ],
    ids=["backdated", "flipped", "replaced"],
)
def test_an_altered_signed_head_is_refused(sealed: Path, change: Any) -> None:  # noqa: ANN401
    edit_proof(sealed, lambda document: change(document["log"]["tree_head"]))

    result = run("verify", sealed)

    assert result.exit_code == 2
    assert "INVALID PROOF" in result.output
    assert "signature of the tree head is not valid" in result.output


def test_a_malformed_public_key_file_is_a_clean_error(sealed: Path, tmp_path: Path) -> None:
    bad = new_file(tmp_path, "bad.pub", b'{"format": "seal-public-key"}')

    result = run("verify", sealed, "--key", bad)

    assert result.exit_code == 2
    assert "cannot use the key" in result.output


def test_the_private_key_is_private_and_never_shown(
    sealed: Path, tmp_path: Path, private_log: Path
) -> None:
    path = key_path(private_log)
    secret = json.loads(path.read_bytes())["secret_key"]

    if os.name == "posix":
        assert path.stat().st_mode & 0o777 == 0o600
    other = tmp_path / "again.seal.json"
    for args in (
        ("log", "head"),
        ("log", "key"),
        ("verify", sealed),
        ("file", sealed, "-o", other),
    ):
        assert secret[:32] not in run(*args).output
    assert secret[:32] not in proof_file(sealed).read_text()


@posix_only
def test_a_private_key_that_others_can_read_is_refused(
    sealed: Path, tmp_path: Path, private_log: Path
) -> None:
    key_path(private_log).chmod(0o644)
    other = new_file(tmp_path, "b.txt")

    result = run("file", other)

    assert result.exit_code == 2
    assert "other users can access" in result.output
    assert not proof_file(other).exists()


def test_a_log_whose_private_key_is_lost_can_still_be_read(
    sealed: Path, tmp_path: Path, private_log: Path
) -> None:
    key_path(private_log).unlink()
    other = new_file(tmp_path, "b.txt")

    sealing = run("file", other)

    assert sealing.exit_code == 2
    assert "missing" in sealing.output
    assert run("verify", sealed).exit_code == 0
    assert run("log", "key").exit_code == 0


def test_a_key_left_without_its_log_is_not_reused(
    sealed: Path, tmp_path: Path, private_log: Path
) -> None:
    """One key, one log: a new log under an old key would share its identity."""
    private_log.unlink()
    other = new_file(tmp_path, "b.txt")

    result = run("file", other)

    assert result.exit_code == 2
    assert "already there" in result.output
    assert not private_log.exists() or run("log", "key").exit_code == 2


def test_a_proof_is_never_written_over_the_private_key(
    sealed: Path, tmp_path: Path, private_log: Path
) -> None:
    before = key_path(private_log).read_bytes()

    result = run("file", new_file(tmp_path, "b.txt"), "-o", key_path(private_log))

    assert result.exit_code == 2
    assert "next to the log" in result.output
    assert key_path(private_log).read_bytes() == before


def test_without_liboqs_the_error_says_what_to_do(
    sealed: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def missing() -> None:
        raise SignerError("liboqs is not installed: run scripts/install-liboqs.sh")

    monkeypatch.setattr(slh_dsa, "_oqs", missing)

    for args in (("verify", sealed), ("log", "head"), ("file", sealed, "-o", tmp_path / "y")):
        result = run(*args)
        assert result.exit_code == 2, args
        assert "install-liboqs.sh" in result.output
        assert "internal error" not in result.output


def kept_head() -> tuple[str, str]:
    """tree_size and root_hash, as someone would note them down from seal log head."""
    lines = dict(line.split(": ", 1) for line in run("log", "head").output.splitlines()[:4])
    return lines["tree_size"], lines["root_hash"]


def test_log_check_with_the_kept_key_exposes_a_log_signed_again(
    sealed: Path, tmp_path: Path, private_log: Path
) -> None:
    """Whoever can write the folder of the log replaces the log and its key: same leaves,
    so same root, but dates of their choice."""
    kept, public_key = kept_head(), public_key_of(None, tmp_path / "log.pub")
    leaf = decode_proof(proof_file(sealed).read_bytes()).log.leaf_hash
    private_log.unlink()
    key_path(private_log).unlink()
    with Log.open(private_log, create=True, keys=KeyFile(private_log)) as forged:
        forged.append(leaf, datetime(2001, 1, 1, tzinfo=UTC))

    without_key = run("log", "check", *kept)
    with_key = run("log", "check", *kept, "--key", public_key)

    assert without_key.exit_code == 0
    assert "as the log states it" in without_key.output
    assert with_key.exit_code == 1
    assert "INCONSISTENT: the key of the log is not the key you kept" in with_key.output


def test_log_check_accepts_the_kept_key(sealed: Path, tmp_path: Path) -> None:
    kept, public_key = kept_head(), public_key_of(None, tmp_path / "log.pub")
    log_id = decode_public_key(public_key.read_bytes()).log_id.hex()

    result = run("log", "check", *kept, "--key", public_key)

    assert result.exit_code == 0, result.output
    assert result.output.startswith("CONSISTENT")
    assert f"log_id: {log_id}, the key you kept" in result.output


def test_log_check_with_an_unusable_key_gives_no_verdict(sealed: Path, tmp_path: Path) -> None:
    """Code 2, not 1: nothing was learned about the log."""
    kept, garbage = kept_head(), new_file(tmp_path, "log.pub", b"{}")

    malformed = run("log", "check", *kept, "--key", garbage)
    missing = run("log", "check", *kept, "--key", tmp_path / "none.pub")

    assert malformed.exit_code == 2
    assert "cannot use the key" in malformed.output
    assert missing.exit_code == 2
    assert "cannot read the key" in missing.output
    assert "CONSISTENT" not in malformed.output + missing.output


def test_a_huge_key_file_is_not_loaded(
    sealed: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    kept, huge = kept_head(), new_file(tmp_path, "log.pub", b" " * (4 * MAX_PUBLIC_KEY_SIZE))
    sizes = []

    def record(raw: bytes) -> None:
        sizes.append(len(raw))
        raise InvalidProofError("stop here")

    monkeypatch.setattr("seal.files.decode_public_key", record)

    assert run("log", "check", *kept, "--key", huge).exit_code == 2
    assert sizes == [MAX_PUBLIC_KEY_SIZE + 1]


@pytest.mark.parametrize("options", ["none", "log", "key", "unsigned"])
def test_a_proof_with_a_bad_anchor_gives_no_verdict(
    sealed: Path, tmp_path: Path, private_log: Path, options: str
) -> None:
    key = public_key_of(None, tmp_path / "log.pub")
    arguments = {
        "none": (),
        "log": ("--log", private_log),
        "key": ("--key", key),
        "unsigned": ("--allow-unsigned",),
    }[options]
    assert run("verify", sealed, *arguments).exit_code == 0
    anchor = {"type": "rfc3161", "tsa": "freetsa.org", "token": "AAAA"}
    edit_proof(sealed, lambda document: document.update(anchors=[anchor]))

    result = run("verify", sealed, *arguments)

    assert result.exit_code == 2
    assert "the rfc3161 token is not valid" in result.output
    assert "VALID:" not in result.output
