# SPDX-License-Identifier: AGPL-3.0-or-later
"""Command line: seal a file, verify it, and say clearly what is proven."""

import json
import os
import signal
import stat
import subprocess
import sys
from importlib.metadata import entry_points
from pathlib import Path

import pytest
from typer.testing import CliRunner, Result

from seal.cli import app, main
from seal.core.codec import MAX_PROOF_SIZE, decode_proof, encode_proof
from seal.core.errors import InvalidProofError
from seal.files import CHUNK_SIZE, read_chunks
from seal.log.log import Log
from seal.signers.key_file import KeyFile

runner = CliRunner()


@pytest.fixture
def log_ready(private_log: Path) -> None:
    """Create the log and its key first, for tests that replace functions of os: the key
    file is written with the same fsync, link and unlink as the proof."""
    Log.open(private_log, create=True, keys=KeyFile(private_log)).close()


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

    assert "whoever holds that key could sign any date" in output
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


@pytest.mark.parametrize("failure", [OSError(28, "No space left on device"), KeyboardInterrupt()])
def test_a_failed_write_leaves_no_proof_behind(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, failure: BaseException
) -> None:
    path = tmp_path / "a.txt"
    path.write_bytes(b"x")

    def fail(_: int) -> None:
        raise failure

    monkeypatch.setattr("seal.cli.os.fsync", fail)
    result = run("file", path)

    assert result.exit_code not in {0, 1}
    assert list(tmp_path.iterdir()) == [path]


KILLED_WHILE_WRITING = """
import os, signal
from seal.cli import main

def lose_power(descriptor):
    os.ftruncate(descriptor, 100)  # only part of the proof reached the disk
    os.kill(os.getpid(), signal.SIGKILL)

os.fsync = lose_power
main()
"""


@pytest.mark.skipif(os.name == "nt", reason="POSIX signals")
@pytest.mark.usefixtures("log_ready")
def test_a_kill_during_the_write_leaves_no_partial_proof(tmp_path: Path) -> None:
    """SIGKILL runs no cleanup code, like a power cut: only an atomic write survives it."""
    path = tmp_path / "a.txt"
    path.write_bytes(b"x")

    command = [sys.executable, "-c", KILLED_WHILE_WRITING, "file", str(path)]
    result = subprocess.run(command, check=False)  # noqa: S603

    assert result.returncode == -signal.SIGKILL
    assert not proof_of(path).exists()
    assert run("file", path).exit_code == 0
    # The killed run had already added its entry to the log: harmless, but the log now has
    # two entries, so the new proof is checked against it.
    assert run("verify", path, "--log", os.environ["SEAL_LOG"]).exit_code == 0
    # The leftover is next to the proof, since a rename is only atomic within a file system.
    # It holds a salt, so its name must match the *.seal.json rule of .gitignore.
    (leftover,) = set(tmp_path.iterdir()) - {path, proof_of(path)}
    assert leftover.name.endswith(".seal.json")


@pytest.mark.parametrize("already_sealed", [False, True])
def test_sealing_works_without_hard_links(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, already_sealed: bool
) -> None:
    path = tmp_path / "a.txt"
    path.write_bytes(b"x")

    def unsupported(*_: object) -> None:
        if already_sealed:
            proof_of(path).write_bytes(b"precious")
        raise PermissionError(1, "Operation not permitted")

    monkeypatch.setattr("seal.cli.os.link", unsupported)
    result = run("file", path)

    assert set(tmp_path.iterdir()) == {path, proof_of(path)}
    if already_sealed:
        assert result.exit_code == 2
        assert proof_of(path).read_bytes() == b"precious"
    else:
        assert result.exit_code == 0
        assert run("verify", path).exit_code == 0


@pytest.mark.usefixtures("log_ready")
def test_the_whole_proof_is_flushed_before_fsync(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """fsync only saves what left Python's buffer: too early, it would sync an empty file."""
    path = tmp_path / "a.txt"
    path.write_bytes(b"x")
    sizes = []

    def record(descriptor: int) -> None:
        status = os.fstat(descriptor)
        if stat.S_ISREG(status.st_mode):  # the folder is synced too, once it is published
            sizes.append(status.st_size)

    monkeypatch.setattr("seal.cli.os.fsync", record)

    assert run("file", path).exit_code == 0
    assert sizes == [proof_of(path).stat().st_size]


@pytest.mark.skipif(os.name == "nt", reason="Windows cannot sync a folder")
@pytest.mark.usefixtures("log_ready")
def test_the_folder_is_synced_once_the_proof_has_its_name(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Syncing the file saves its content, not its name: after a power cut, a proof
    reported as written could be missing from its folder, and its salt with it."""
    path = tmp_path / "a.txt"
    path.write_bytes(b"x")
    synced = []

    def record(descriptor: int) -> None:
        status = os.fstat(descriptor)
        folder = stat.S_ISDIR(status.st_mode)
        if folder:
            assert os.path.samestat(status, tmp_path.stat())
        synced.append(("folder" if folder else "file", set(tmp_path.iterdir())))

    monkeypatch.setattr("seal.cli.os.fsync", record)

    assert run("file", path).exit_code == 0
    (first, during), (second, after) = synced
    assert (first, second) == ("file", "folder")
    assert proof_of(path) not in during
    assert after == {path, proof_of(path)}  # published, and the temporary file is gone


@pytest.mark.skipif(os.name == "nt", reason="Windows cannot sync a folder")
@pytest.mark.usefixtures("log_ready")
def test_a_folder_that_cannot_be_synced_is_a_warning_not_a_failed_seal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Some network file systems refuse it. The proof exists: reporting a failure would
    invite the user to delete it, and its salt with it."""
    path = tmp_path / "a.txt"
    path.write_bytes(b"x")
    sync = os.fsync

    def refuse_folders(descriptor: int) -> None:
        if stat.S_ISDIR(os.fstat(descriptor).st_mode):
            raise OSError(22, "Invalid argument")
        sync(descriptor)

    monkeypatch.setattr("seal.cli.os.fsync", refuse_folders)
    result = run("file", path)

    assert result.exit_code == 0
    assert "Sealed" in result.stdout
    assert "warning: the proof is written" in result.stderr
    assert run("verify", path).exit_code == 0


def test_without_hard_links_a_dangling_symlink_is_not_replaced(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "a.txt"
    path.write_bytes(b"x")

    def unsupported(*_: object) -> None:
        proof_of(path).symlink_to(tmp_path / "elsewhere")
        raise PermissionError(1, "Operation not permitted")

    monkeypatch.setattr("seal.cli.os.link", unsupported)

    assert run("file", path).exit_code == 2
    assert proof_of(path).is_symlink()


@pytest.mark.usefixtures("log_ready")
def test_a_failed_cleanup_is_a_warning_not_a_failed_seal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "a.txt"
    path.write_bytes(b"x")

    def locked(*_: object, **__: object) -> None:
        raise PermissionError(13, "Permission denied")

    monkeypatch.setattr("seal.cli.Path.unlink", locked)
    result = run("file", path)

    assert result.exit_code == 0
    assert "Sealed" in result.output
    assert "warning: delete .tmp-" in result.output
    assert run("verify", path).exit_code == 0


@pytest.mark.usefixtures("log_ready")
def test_a_failed_cleanup_does_not_hide_a_failed_write(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "a.txt"
    path.write_bytes(b"x")

    def disk_full(_: int) -> None:
        raise OSError(28, "No space left on device")

    def locked(*_: object, **__: object) -> None:
        raise PermissionError(13, "Permission denied")

    monkeypatch.setattr("seal.cli.os.fsync", disk_full)
    monkeypatch.setattr("seal.cli.Path.unlink", locked)
    result = run("file", path)

    assert result.exit_code == 2
    assert "No space left on device" in result.output
    assert "Sealed" not in result.output
    assert not proof_of(path).exists()


def test_a_proof_created_during_sealing_is_not_overwritten(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "a.txt"
    path.write_bytes(b"x")

    def another_process_seals_first() -> bytes:
        proof_of(path).write_bytes(b"precious")
        return bytes(32)

    monkeypatch.setattr("seal.cli.new_salt", another_process_seals_first)
    result = run("file", path)

    assert result.exit_code == 2
    assert "already exists" in result.output
    assert proof_of(path).read_bytes() == b"precious"


def test_a_proof_is_not_written_through_a_dangling_symlink(tmp_path: Path) -> None:
    path, elsewhere = tmp_path / "a.txt", tmp_path / "elsewhere"
    path.write_bytes(b"x")
    proof_of(path).symlink_to(elsewhere)

    assert run("file", path).exit_code == 2
    assert not elsewhere.exists()


def test_a_name_too_long_for_its_proof_is_a_clean_error(tmp_path: Path) -> None:
    path = tmp_path / ("x" * 250)
    path.write_bytes(b"x")

    result = run("file", path)

    assert result.exit_code == 2
    assert "cannot seal the file" in result.output
    assert run("file", path, "--output", tmp_path / "short.json").exit_code == 0


def test_an_oversized_proof_is_not_read_entirely(
    sealed: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    sizes = []

    def record(raw: bytes) -> None:
        sizes.append(len(raw))
        raise InvalidProofError("stop here")

    proof_of(sealed).write_bytes(b" " * (2 * MAX_PROOF_SIZE))
    monkeypatch.setattr("seal.verify_command.decode_proof", record)
    run("verify", sealed)

    assert sizes == [MAX_PROOF_SIZE + 1]


def test_a_crash_is_not_reported_as_an_altered_file(
    sealed: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Python exits with 1 on a crash, and 1 means ALTERED here."""

    def crash(salt: bytes, _: object) -> None:
        raise RuntimeError(salt.hex())

    salt = decode_proof(proof_of(sealed).read_bytes()).subject.salt
    monkeypatch.setattr("seal.verify_command.hash_chunks", crash)
    monkeypatch.setattr(sys, "argv", ["seal", "verify", str(sealed)])
    with pytest.raises(SystemExit) as caught:
        main()

    captured = capsys.readouterr()
    assert caught.value.code == 2
    assert "internal error: RuntimeError" in captured.err
    assert salt.hex() not in captured.out + captured.err


def start(*args: object, **options: object) -> "subprocess.CompletedProcess[str]":
    """Run the real entry point, to observe the exit code a script would see."""
    command = [sys.executable, "-m", "seal.cli", *map(str, args)]
    return subprocess.run(command, text=True, check=False, **options)  # type: ignore[call-overload, no-any-return]  # noqa: S603


@pytest.mark.parametrize("encoding", ["ascii", "cp1252"])
def test_a_filename_the_terminal_cannot_encode_is_escaped(tmp_path: Path, encoding: str) -> None:
    path = tmp_path / "家.txt"
    path.write_bytes(b"x")
    assert run("file", path).exit_code == 0

    environment = {**os.environ, "PYTHONIOENCODING": encoding}
    result = start("verify", path, env=environment, capture_output=True)

    assert result.returncode == 0
    assert 'filename "\\u5bb6.txt"' in result.stdout
    assert result.stderr == ""


@pytest.mark.parametrize(
    ("content", "stream", "code"), [(b"hello world", "stdout", 2), (b"altered", "stderr", 1)]
)
def test_a_closed_pipe_never_changes_the_verdict(
    sealed: Path, content: bytes, stream: str, code: int
) -> None:
    """An undelivered VALID is an error, never ALTERED; ALTERED stays ALTERED."""
    sealed.write_bytes(content)
    reader, writer = os.pipe()
    os.close(reader)
    try:
        result = start(
            "verify",
            sealed,
            **{"stdout": subprocess.PIPE, "stderr": subprocess.PIPE, stream: writer},
        )
    finally:
        os.close(writer)

    assert result.returncode == code
    assert "Traceback" not in (result.stderr or "")


@pytest.mark.parametrize("closed", [">&-", "2>&-", ">&- 2>&-"])
@pytest.mark.parametrize(
    ("content", "proof", "code"),
    [(b"hello world", None, 0), (b"hello world", b"{}", 2), (b"altered", None, 1)],
    ids=["valid", "invalid-proof", "altered"],
)
def test_closed_descriptors_never_change_the_verdict(
    sealed: Path, content: bytes, proof: bytes | None, code: int, closed: str
) -> None:
    """A daemon can start seal without stdout or stderr: Python then sets them to None."""
    sealed.write_bytes(content)
    if proof is not None:
        proof_of(sealed).write_bytes(proof)
    command = [sys.executable, "-m", "seal.cli", "verify", str(sealed)]

    result = subprocess.run(  # noqa: S603
        ["/bin/sh", "-c", f'exec "$@" {closed}', "sh", *command], check=False, capture_output=True
    )

    undelivered = code == 0 and closed.startswith(">&-")
    assert result.returncode == (2 if undelivered else code)


def test_an_undelivered_success_is_explained(sealed: Path, tmp_path: Path) -> None:
    with Path("/dev/full").open("w") as full:
        result = start(
            "file", sealed, "-o", tmp_path / "b.json", stdout=full, stderr=subprocess.PIPE
        )

    assert result.returncode == 2
    assert "cannot write to the standard output" in result.stderr


def test_the_installed_command_goes_through_main() -> None:
    (command,) = entry_points(group="console_scripts", name="seal")

    assert command.load() is main
