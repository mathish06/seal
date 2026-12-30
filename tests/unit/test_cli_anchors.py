# SPDX-License-Identifier: AGPL-3.0-or-later
"""seal file --anchor and seal upgrade: what is asked for, kept and written, with no network.

The real providers are used where a fake network is enough. A confirmed date needs a
block that holds this very tree head, so those tests replace the providers' methods.
"""

import json
import os
import sys
import threading
from dataclasses import replace
from pathlib import Path

import pytest
from anchor_services import CONFIRMED, TOKEN, WAITING, Services, anchors_of, proof_of, run
from fake_network import Answer, Network
from ots_vectors import PENDING

from seal.anchors.errors import AnchorError
from seal.anchors.opentimestamps import AGGREGATORS
from seal.anchors.providers import PROVIDERS
from seal.anchors.tsa import FREETSA
from seal.core.anchor import Anchor
from seal.core.codec import decode_proof, encode_proof
from seal.proof_files import ProofChangedError, replace_file

if sys.platform != "win32":
    import fcntl


def test_sealing_and_verifying_use_no_network(
    document_file: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    Network(monkeypatch, {})

    assert run("file", document_file).exit_code == 0
    result = run("verify", document_file)

    assert result.exit_code == 0
    assert "no anchor dates this tree head" in result.output
    assert anchors_of(document_file) == ()


def test_only_hashes_of_the_tree_head_are_sent(
    document_file: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calendars: dict[str, Answer] = {
        f"{url}/digest": bytes.fromhex(body) for url, body in PENDING["answers"].items()
    }
    network = Network(monkeypatch, calendars | {FREETSA.url: 500})

    result = run("file", document_file, "--anchor")

    assert result.exit_code == 2
    assert "NOT FULLY ANCHORED" in result.output
    assert "Pending" in result.output
    assert set(network.urls) == {FREETSA.url, *(f"{url}/digest" for url in AGGREGATORS)}
    subject = decode_proof(proof_of(document_file).read_bytes()).subject
    secrets = (subject.salt, subject.digests.sha256, subject.digests.blake3, b"secret-contract")
    for body in network.sent.values():
        assert isinstance(body, bytes)
        assert not any(secret in body for secret in secrets)
    network.answers = {}  # from here on, any request fails the test
    checked = run("verify", document_file)
    assert checked.exit_code == 0, checked.output
    assert "Pending" in checked.output


def test_file_anchor_asks_both_and_keeps_what_they_give(
    document_file: Path, services: Services
) -> None:
    result = run("file", document_file, "--anchor")

    assert result.exit_code == 0, result.output
    assert anchors_of(document_file) == (WAITING, TOKEN)
    assert "Time-stamped by freetsa.org" in result.output
    assert "Pending" in result.output


def test_upgrade_confirms_and_changes_nothing_else(document_file: Path, services: Services) -> None:
    assert run("file", document_file, "--anchor").exit_code == 0
    before = decode_proof(proof_of(document_file).read_bytes())

    result = run("upgrade", proof_of(document_file))

    assert result.exit_code == 0, result.output
    assert "Anchored in Bitcoin" in result.output
    after = decode_proof(proof_of(document_file).read_bytes())
    assert after == replace(before, anchors=(CONFIRMED, TOKEN))
    assert proof_of(document_file).stat().st_mode & 0o077 == 0
    assert sorted(path.name for path in document_file.parent.iterdir()) == [
        "secret-contract.pdf",
        "secret-contract.pdf.seal.json",
    ]


def test_an_upgrade_with_nothing_new_does_not_rewrite(
    document_file: Path, services: Services
) -> None:
    assert run("file", document_file, "--anchor").exit_code == 0
    assert run("upgrade", proof_of(document_file)).exit_code == 0
    inode = proof_of(document_file).stat().st_ino

    assert run("upgrade", proof_of(document_file)).exit_code == 0
    assert proof_of(document_file).stat().st_ino == inode


def test_upgrade_requests_the_anchors_that_are_missing(
    document_file: Path, services: Services
) -> None:
    services.down = {"rfc3161"}
    failed = run("file", document_file, "--anchor")
    assert failed.exit_code == 2
    assert "rfc3161 is down\\x07" in failed.output
    assert "\x07" not in failed.output
    assert "run seal upgrade to try again" in failed.output
    assert anchors_of(document_file) == (WAITING,)

    services.down = set()
    assert run("upgrade", proof_of(document_file)).exit_code == 0
    assert anchors_of(document_file) == (CONFIRMED, TOKEN)


def test_upgrade_refuses_a_proof_that_does_not_hold_together(
    document_file: Path, services: Services
) -> None:
    assert run("file", document_file).exit_code == 0
    path = proof_of(document_file)
    document = json.loads(path.read_bytes())
    document["log"]["leaf_hash"] = "00" * 32
    path.write_text(json.dumps(document))
    before = path.read_bytes()

    assert run("upgrade", path).exit_code == 2
    assert services.calls == []
    assert path.read_bytes() == before


@pytest.mark.parametrize("content", [b"", b"{}", b"not json", bytes(300_000)])
def test_upgrade_refuses_what_is_not_a_proof(
    tmp_path: Path, services: Services, content: bytes
) -> None:
    path = tmp_path / "broken.seal.json"
    path.write_bytes(content)

    assert run("upgrade", path).exit_code == 2
    assert services.calls == []
    assert path.read_bytes() == content


def test_upgrade_does_not_overwrite_a_proof_changed_in_the_meantime(
    document_file: Path, services: Services, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert run("file", document_file).exit_code == 0
    path = proof_of(document_file)

    def meanwhile(root_hash: bytes) -> Anchor:
        path.write_bytes(path.read_bytes() + b"\n")
        return TOKEN

    monkeypatch.setattr(PROVIDERS[1], "request", meanwhile)
    changed = path.read_bytes() + b"\n"

    result = run("upgrade", path)

    assert result.exit_code == 2
    assert "changed in the meantime" in result.output
    assert path.read_bytes() == changed


@pytest.mark.parametrize("broken", ["fsync", "replace"])
def test_a_failed_write_leaves_the_proof_as_it_was(
    document_file: Path, services: Services, monkeypatch: pytest.MonkeyPatch, broken: str
) -> None:
    assert run("file", document_file).exit_code == 0
    path = proof_of(document_file)
    before = path.read_bytes()

    def disk_full(*_args: object) -> None:
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(os, broken, disk_full)
    result = run("upgrade", path)

    assert result.exit_code == 2
    assert "No space left" in result.output
    assert path.read_bytes() == before
    assert len(list(path.parent.iterdir())) == 2  # no temporary file, which holds the salt


@pytest.mark.skipif(os.name != "posix", reason="symbolic links")
def test_upgrade_through_a_link_updates_the_proof_itself(
    document_file: Path, services: Services, tmp_path: Path
) -> None:
    assert run("file", document_file).exit_code == 0
    link = tmp_path / "link.seal.json"
    link.symlink_to(proof_of(document_file))

    assert run("upgrade", link).exit_code == 0
    assert link.is_symlink()
    assert anchors_of(document_file) == (WAITING, TOKEN)


def test_an_anchor_that_does_not_verify_is_not_said_to_be_repairable(
    document_file: Path, services: Services
) -> None:
    assert run("file", document_file, "--anchor").exit_code == 0
    path = proof_of(document_file)
    bad = (WAITING, replace(TOKEN, token=b"tokeo"))
    path.write_bytes(encode_proof(replace(decode_proof(path.read_bytes()), anchors=bad)))

    def refuse(anchor: Anchor, root_hash: bytes) -> Anchor:
        raise AnchorError("bad token")

    services.monkeypatch.setattr(PROVIDERS[1], "complete", refuse)
    result = run("upgrade", path)

    assert result.exit_code == 2
    assert "seal does not replace it" in result.output
    assert "try again" not in result.output


@pytest.mark.skipif(sys.platform == "win32", reason="flock")
def test_replacing_a_proof_waits_for_another_writer(tmp_path: Path) -> None:
    """Without the lock, the second of two upgrades could discard what the first wrote."""
    path, theirs = tmp_path / "proof.seal.json", tmp_path / "theirs"
    path.write_bytes(b"old")
    theirs.write_bytes(b"theirs")
    errors: list[Exception] = []

    def replace_mine() -> None:
        try:
            replace_file(path, b"mine", b"old")
        except ProofChangedError as error:
            errors.append(error)

    writer = threading.Thread(target=replace_mine)
    held = os.open(tmp_path, os.O_RDONLY)
    try:
        fcntl.flock(held, fcntl.LOCK_EX)
        writer.start()
        writer.join(0.5)
        assert writer.is_alive()
        os.replace(theirs, path)  # what the holder of the lock does before letting go
    finally:
        os.close(held)
    writer.join(10)

    assert len(errors) == 1
    assert path.read_bytes() == b"theirs"


@pytest.mark.skipif(sys.platform == "win32", reason="flock")
def test_a_file_system_without_locks_still_gets_the_new_proof(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "proof.seal.json"
    path.write_bytes(b"old")

    def unsupported(*_args: object) -> None:
        raise OSError(37, "No locks available")

    monkeypatch.setattr(fcntl, "flock", unsupported)
    replace_file(path, b"new", b"old")

    assert path.read_bytes() == b"new"
