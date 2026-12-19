# SPDX-License-Identifier: AGPL-3.0-or-later
"""The private key file of a log: private, never replaced, strictly read, never quoted."""

import json
import os
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from seal.signers.errors import SignerError
from seal.signers.key_file import (
    MAX_KEY_FILE_SIZE,
    key_path,
    load_key_file,
    write_key_file,
)
from seal.signers.slh_dsa import SlhDsaSigner

posix_only = pytest.mark.skipif(os.name != "posix", reason="POSIX permissions")


@pytest.fixture(scope="module")
def key() -> SlhDsaSigner:
    return SlhDsaSigner.generate()


@pytest.fixture(scope="module")
def other_key() -> SlhDsaSigner:
    return SlhDsaSigner.generate()


def write_raw(path: Path, data: bytes) -> None:
    path.write_bytes(data)
    path.chmod(0o600)


def document(key: SlhDsaSigner) -> dict[str, Any]:
    return {
        "format": "seal-private-key",
        "version": 1,
        "alg": "slh-dsa-sha2-128s",
        "public_key": key.public_key.key.hex(),
        "secret_key": key.secret_key.hex(),
    }


def test_the_key_file_sits_next_to_the_log(tmp_path: Path) -> None:
    assert key_path(tmp_path / "log.db") == tmp_path.resolve() / "log.db.key"


@posix_only
def test_the_key_file_sits_next_to_the_file_the_log_links_to(tmp_path: Path) -> None:
    """The key goes with the log SQLite really opens, not with a link to it."""
    (tmp_path / "real").mkdir()
    (tmp_path / "log.db").symlink_to(tmp_path / "real" / "log.db")

    assert key_path(tmp_path / "log.db") == tmp_path.resolve() / "real" / "log.db.key"


def test_a_key_file_round_trips(tmp_path: Path, key: SlhDsaSigner) -> None:
    path = tmp_path / "log.db.key"
    write_key_file(path, key)
    loaded = load_key_file(path)

    assert loaded.public_key == key.public_key
    assert loaded.secret_key == key.secret_key
    assert json.loads(path.read_bytes()) == document(key)


@posix_only
def test_the_key_file_is_private_and_alone(tmp_path: Path, key: SlhDsaSigner) -> None:
    path = tmp_path / "log.db.key"
    old = os.umask(0)  # the most permissive umask: the mode must not depend on it
    try:
        write_key_file(path, key)
    finally:
        os.umask(old)

    assert path.stat().st_mode & 0o777 == 0o600
    assert list(tmp_path.iterdir()) == [path]  # no temporary file left behind


def test_an_existing_key_is_never_replaced(
    tmp_path: Path, key: SlhDsaSigner, other_key: SlhDsaSigner
) -> None:
    path = tmp_path / "log.db.key"
    write_key_file(path, key)

    with pytest.raises(FileExistsError):
        write_key_file(path, other_key)
    assert load_key_file(path).public_key == key.public_key
    assert list(tmp_path.iterdir()) == [path]


@posix_only
@pytest.mark.parametrize("mode", [0o640, 0o604, 0o620, 0o602, 0o610, 0o601, 0o644])
def test_a_key_that_others_can_access_is_refused(
    tmp_path: Path, key: SlhDsaSigner, mode: int
) -> None:
    path = tmp_path / "log.db.key"
    write_key_file(path, key)
    path.chmod(mode)

    with pytest.raises(SignerError, match="other users can access"):
        load_key_file(path)


@posix_only
def test_a_key_that_belongs_to_another_user_is_refused(
    tmp_path: Path, key: SlhDsaSigner, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Planted by another user next to a log of theirs, it would sign with their key."""
    path = tmp_path / "log.db.key"
    write_key_file(path, key)
    monkeypatch.setattr(os, "geteuid", lambda: path.stat().st_uid + 1)

    with pytest.raises(SignerError, match="belongs to another user"):
        load_key_file(path)


def test_a_missing_key_is_reported(tmp_path: Path) -> None:
    with pytest.raises(SignerError, match="missing"):
        load_key_file(tmp_path / "log.db.key")


@posix_only
def test_a_link_is_refused(tmp_path: Path, key: SlhDsaSigner) -> None:
    real = tmp_path / "elsewhere.key"
    write_key_file(real, key)
    link = tmp_path / "log.db.key"
    link.symlink_to(real)

    with pytest.raises(SignerError, match="cannot be opened"):
        load_key_file(link)


@posix_only
def test_a_named_pipe_or_a_folder_is_refused(tmp_path: Path) -> None:
    os.mkfifo(pipe := tmp_path / "pipe.key", 0o600)
    (folder := tmp_path / "folder.key").mkdir(mode=0o700)

    for path in (pipe, folder):
        with pytest.raises(SignerError, match="not a regular file"):
            load_key_file(path)


type Change = Callable[[dict[str, Any], SlhDsaSigner], object]


@pytest.mark.parametrize(
    ("change", "error"),
    [
        (lambda d, _: d.update(version=2), "unknown version"),
        (lambda d, _: d.update(version=True), "unknown version"),
        (lambda d, _: d.update(version="1"), "unknown version"),
        (lambda d, _: d.update(alg="ed25519"), "algorithm"),
        (lambda d, _: d.update(format="seal-proof"), "damaged"),
        (lambda d, _: d.update(note="x"), "damaged"),
        (lambda d, _: d.pop("public_key"), "damaged"),
        (lambda d, _: d.update(secret_key=d["secret_key"][:-2]), "damaged"),
        (lambda d, _: d.update(secret_key=d["secret_key"].upper()), "damaged"),
        (lambda d, other: d.update(public_key=other.public_key.key.hex()), "does not match"),
    ],
    ids=[
        "version-2",
        "version-true",
        "version-string",
        "alg",
        "format",
        "extra",
        "missing",
        "short",
        "uppercase",
        "mismatch",
    ],
)
def test_a_malformed_key_file_is_refused_without_quoting_it(
    tmp_path: Path, key: SlhDsaSigner, other_key: SlhDsaSigner, change: Change, error: str
) -> None:
    content = document(key)
    change(content, other_key)
    path = tmp_path / "log.db.key"
    write_raw(path, json.dumps(content).encode())

    with pytest.raises(SignerError, match=error) as caught:
        load_key_file(path)
    assert key.secret_key.hex()[:16] not in str(caught.value)


@pytest.mark.parametrize(
    "build",
    [
        lambda raw: raw[:-1],
        lambda raw: b"[" + raw + b"]",
        lambda raw: raw.replace(b'"alg"', b'"alg":"x","alg"'),
        lambda raw: raw.ljust(MAX_KEY_FILE_SIZE + 1),
        lambda raw: b"\xff" + raw,
        lambda _: b"[" * 100_000,
    ],
    ids=["truncated", "array", "duplicate", "too-large", "not-utf8", "deep"],
)
def test_a_damaged_key_file_is_refused(
    tmp_path: Path, key: SlhDsaSigner, build: Callable[[bytes], bytes]
) -> None:
    path = tmp_path / "log.db.key"
    write_raw(path, build(json.dumps(document(key)).encode()))

    with pytest.raises(SignerError, match="damaged") as caught:
        load_key_file(path)
    assert key.secret_key.hex()[:16] not in str(caught.value)
    # A JSON decoding error holds the whole file: it must not hang on to the SignerError.
    assert caught.value.__context__ is None
    assert caught.value.__cause__ is None
