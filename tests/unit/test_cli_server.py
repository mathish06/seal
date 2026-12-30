# SPDX-License-Identifier: AGPL-3.0-or-later
"""seal file --server: against the real server application, without any socket."""

import contextlib
import io
import json
import os
import subprocess
import sys
import urllib.error
import urllib.request
from collections.abc import Callable, Iterator
from http.client import HTTPMessage
from pathlib import Path
from typing import Any

import pytest
from anchor_services import proof_of, run
from fastapi.testclient import TestClient

from seal.anchors.errors import AnchorError
from seal.anchors.http import _LOCAL_OPENER, _OPENER, _is_this_computer, fetch, send
from seal.api.app import create_app
from seal.core.codec import decode_proof
from seal.signers import slh_dsa
from seal.signers.errors import SignerError
from seal.signers.key_file import KeyFile

LOCAL = "http://127.0.0.1:8000"
type Change = Callable[[dict[str, Any]], object]


class Server:
    """A log server behind the openers of seal, which can also lie."""

    def __init__(self, folder: Path) -> None:
        self.log = folder / "server.db"
        self.client = TestClient(create_app(self.log, KeyFile(self.log)), base_url=LOCAL)
        self.sent: list[tuple[str, bytes]] = []
        self.openers: list[str] = []
        self.lie: Change | None = None
        self.answer: bytes | None = None
        self.key = folder / "server.pub"
        self.key.write_text(run("log", "key", "--log", self.log).stdout)

    def open(self, request: urllib.request.Request, opener: str) -> io.BytesIO:
        assert isinstance(request.data, bytes)
        self.sent.append((request.full_url, request.data))
        self.openers.append(opener)
        response = self.client.post(
            "/seal", content=request.data, headers=dict(request.header_items())
        )
        if response.status_code != 201:
            raise urllib.error.HTTPError(
                request.full_url, response.status_code, "", HTTPMessage(), io.BytesIO()
            )
        document = response.json()
        if self.lie is not None:
            self.lie(document)
        return io.BytesIO(self.answer or json.dumps(document).encode())


@pytest.fixture
def server(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Server]:
    server = Server(tmp_path)
    for opener, name in ((_LOCAL_OPENER, "local"), (_OPENER, "https")):
        monkeypatch.setattr(
            opener, "open", lambda request, timeout, name=name: server.open(request, name)
        )
    with server.client:
        yield server


@pytest.fixture
def piece(tmp_path: Path) -> Path:
    path = tmp_path / "secret-client.pdf"
    path.write_bytes(b"hello world")
    return path


def test_a_file_sealed_by_a_server_verifies_offline(server: Server, piece: Path) -> None:
    for number in range(2):
        server.client.post("/seal", json={"leaf_hash": f"{number:064x}"})

    result = run("file", piece, "--server", LOCAL, "--key", server.key)

    assert result.exit_code == 0, result.output
    assert "The server dated this seal " in result.output
    assert "Sealed as entry 2 of the log" in result.output
    verified = run("verify", piece, "--key", server.key)
    assert verified.exit_code == 0, verified.output


def test_the_server_receives_a_leaf_hash_and_nothing_else(server: Server, piece: Path) -> None:
    run("file", piece, "--server", LOCAL + "/", "--key", server.key)

    ((url, body),) = server.sent
    proof = decode_proof(proof_of(piece).read_bytes())
    assert url == f"{LOCAL}/seal"
    assert json.loads(body) == {"leaf_hash": proof.log.leaf_hash.hex()}


def test_the_local_log_is_left_alone(
    server: Server, piece: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """$SEAL_LOG may be set for good: it does not contradict --server."""
    monkeypatch.setenv("SEAL_LOG", str(tmp_path / "mine.db"))

    result = run("file", piece, "--server", LOCAL, "--key", server.key)

    assert result.exit_code == 0, result.output
    assert not (tmp_path / "mine.db").exists()


def flip(value: str) -> str:
    return ("1" if value[0] == "0" else "0") + value[1:]


def set_in(*path: str, value: object = None) -> Change:
    """Change one field of the answer: to `value`, or else its first hex digit."""

    def change(document: dict[str, Any]) -> None:
        *parents, last = path
        for name in parents:
            document = document[name]
        document[last] = flip(document[last]) if value is None else value

    return change


LIES: dict[str, Change] = {
    "leaf hash": set_in("log", "leaf_hash"),
    "log id": set_in("log", "log_id"),
    "root": set_in("log", "tree_head", "root_hash"),
    "size": set_in("log", "tree_head", "tree_size", value=2),
    "date": set_in("log", "tree_head", "timestamp", value="2020-01-01T00:00:00Z"),
    "signature": set_in("log", "tree_head", "signature", "value"),
    "no signature": lambda document: document["log"]["tree_head"].pop("signature"),
    "path": set_in("log", "inclusion_path", value=["ab" * 32]),
    "index": lambda document: document.update(id=1, log=document["log"] | {"leaf_index": 1}),
    "id": set_in("id", value=7),
    "unknown field": set_in("note", value="hello"),
    "no log": lambda document: document.pop("log"),
}


@pytest.mark.parametrize("lie", LIES.values(), ids=LIES)
def test_an_answer_that_does_not_hold_gives_no_proof(
    server: Server, piece: Path, lie: Change
) -> None:
    server.lie = lie

    result = run("file", piece, "--server", LOCAL, "--key", server.key)

    assert result.exit_code == 2, result.output
    assert len(server.sent) == 1
    assert not proof_of(piece).exists()


@pytest.mark.parametrize("answer", [b"<html>", b"[]", b"{", b'{"id": 0, "id": 0}', b" " * 70_000])
def test_an_answer_that_is_not_one_gives_no_proof(
    server: Server, piece: Path, answer: bytes
) -> None:
    server.answer = answer

    result = run("file", piece, "--server", LOCAL, "--key", server.key)

    assert result.exit_code == 2, result.output
    assert "log server" in result.output
    assert not proof_of(piece).exists()


def test_a_server_with_another_key_is_refused(server: Server, piece: Path, tmp_path: Path) -> None:
    other = tmp_path / "other"
    other.mkdir()

    result = run("file", piece, "--server", LOCAL, "--key", Server(other).key)

    assert result.exit_code == 2
    assert "does not hold" in result.output
    assert not proof_of(piece).exists()


def test_a_server_that_fails_gives_no_proof(server: Server, piece: Path) -> None:
    server.log.write_bytes(b"not a database" * 100)

    result = run("file", piece, "--server", LOCAL, "--key", server.key)

    assert result.exit_code == 2
    assert "HTTP 503" in result.output
    assert not proof_of(piece).exists()


@pytest.mark.parametrize(
    "address",
    [
        "http://example.org",
        "http://127.0.0.1.example.org",
        "http://192.0.2.1:8000",
        "ftp://127.0.0.1",
        "file:///etc/passwd",
        "http://localhost@example.org",
        "https://user:password@example.org",
        "https://example.org/?a=b",
        "https://example.org/#a",
        "http://example.org\\@127.0.0.1",
        "https://example.org\n",
        "http://[:::]:1",
        "https://example.org:99999",
        "127.0.0.1:8000",
        "",
    ],
)
def test_nothing_is_sent_to_an_address_that_is_not_safe(
    server: Server, piece: Path, address: str
) -> None:
    result = run("file", piece, "--server", address, "--key", server.key)

    assert result.exit_code == 2, result.output
    assert "internal error" not in result.output
    assert "password" not in result.output
    assert not server.sent
    assert not proof_of(piece).exists()


@pytest.mark.parametrize(
    ("address", "opener"),
    [
        ("https://seal.example.org/api", "https"),
        ("http://localhost:8000", "local"),
        ("http://[::1]:8000", "local"),
    ],
)
def test_a_proxy_is_never_used_for_this_computer(
    server: Server, piece: Path, address: str, opener: str
) -> None:
    result = run("file", piece, "--server", address, "--key", server.key)

    assert result.exit_code == 0, result.output
    assert server.openers == [opener]


def test_the_local_opener_ignores_the_proxy_of_the_environment() -> None:
    """In another process: the openers read the environment once, when imported."""
    code = (
        "from seal.anchors.http import _LOCAL_OPENER, _OPENER\n"
        "names = [{type(h).__name__ for h in o.handlers} for o in (_OPENER, _LOCAL_OPENER)]\n"
        "assert 'ProxyHandler' in names[0] and 'ProxyHandler' not in names[1]\n"
        "assert all('HTTPRedirectHandler' not in n for n in names)\n"
    )
    environment = {**os.environ, "http_proxy": "http://127.0.0.1:9"}

    result = subprocess.run(  # noqa: S603
        [sys.executable, "-c", code], env=environment, capture_output=True, check=False
    )

    assert result.returncode == 0, result.stderr


def test_an_answer_is_not_read_past_its_limit(monkeypatch: pytest.MonkeyPatch) -> None:
    body = io.BytesIO(bytes(1_000_000))
    monkeypatch.setattr(_OPENER, "open", lambda *_, **__: contextlib.nullcontext(body))

    with pytest.raises(AnchorError, match="larger than 5000 bytes"):
        send(urllib.request.Request("https://example.org/"), "it", 5.0, limit=5000)
    assert body.tell() == 5001


def test_anchors_never_use_plain_http_even_here(server: Server) -> None:
    with pytest.raises(AnchorError, match="https"):
        fetch("http://127.0.0.1:8000/seal", "it", 1.0, data=b"x")
    assert not server.sent


def test_plain_http_stays_on_this_computer() -> None:
    with pytest.raises(AnchorError, match="https"):
        send(urllib.request.Request("http://example.org/seal"), "it", 1.0)
    assert not _is_this_computer("http:///seal")


@pytest.mark.parametrize(
    ("options", "message"),
    [
        (["--server", LOCAL], "--key"),
        (["--server", LOCAL, "--key", "KEY", "--log", "mine.db"], "choose one"),
        (["--key", "KEY"], "--key goes with --server"),
        (["--server", LOCAL, "--key", "missing.pub"], "cannot read the key"),
    ],
)
def test_options_that_do_not_go_together(
    server: Server, piece: Path, options: list[str], message: str
) -> None:
    options = [str(server.key) if option == "KEY" else option for option in options]

    result = run("file", piece, *options)

    assert result.exit_code == 2
    assert message in result.output
    assert not server.sent
    assert not proof_of(piece).exists()


def test_without_the_signature_library_nothing_is_sent(
    server: Server, piece: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def missing() -> None:
        raise SignerError("liboqs is missing")

    monkeypatch.setattr(slh_dsa, "_oqs", missing)

    result = run("file", piece, "--server", LOCAL, "--key", server.key)

    assert result.exit_code == 2
    assert "liboqs is missing" in result.output
    assert not server.sent


def test_an_existing_proof_is_kept_and_nothing_is_sent(server: Server, piece: Path) -> None:
    proof_of(piece).write_text("mine")

    result = run("file", piece, "--server", LOCAL, "--key", server.key)

    assert result.exit_code == 2
    assert proof_of(piece).read_text() == "mine"
    assert not server.sent


@pytest.mark.parametrize("local", [False, True])
@pytest.mark.parametrize("problem", ["no folder", "read-only folder", "dangling link", "name"])
def test_nothing_is_added_when_the_proof_could_not_be_written(
    server: Server, piece: Path, tmp_path: Path, problem: str, local: bool
) -> None:
    folder = tmp_path / "proofs"
    target = folder / "piece.seal.json"
    if problem != "no folder":
        folder.mkdir()
    if problem == "dangling link":
        target.symlink_to(tmp_path / "nowhere")
    if problem == "name":
        piece = piece.rename(tmp_path / "a\\b.pdf")
    if problem == "read-only folder":
        if os.name != "posix" or os.geteuid() == 0:
            pytest.skip("the permissions of a folder do not stop this user")
        folder.chmod(0o500)
    mine = tmp_path / "mine.db"
    where = ["--log", mine] if local else ["--server", LOCAL, "--key", server.key]

    result = run("file", piece, "-o", target, *where)

    assert result.exit_code == 2, result.output
    assert not server.sent
    assert not mine.exists()
