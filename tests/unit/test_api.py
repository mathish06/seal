# SPDX-License-Identifier: AGPL-3.0-or-later
"""The log server: what a client gets back verifies, and nothing else is accepted."""

import asyncio
import json
from collections.abc import Callable, Iterator, MutableMapping
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from verifier_tools import SALT, Verifier

from seal.api.app import create_app
from seal.core.codec import decode_proof, encode_public_key
from seal.core.digests import hash_chunks
from seal.core.merkle import leaf_hash, verify_consistency
from seal.core.sealing import verify_proof
from seal.core.signature import PublicKey
from seal.log.errors import InconsistentLogError
from seal.log.log import Log
from seal.signers.key_file import KeyFile
from seal.signers.slh_dsa import trusted

type Tamper = Callable[..., None]

BASE_URL = "http://127.0.0.1:8000"
CONTENT = b"hello world"
JSON = {"content-type": "application/json"}


@pytest.fixture
def log_path(tmp_path: Path) -> Path:
    return tmp_path / "server" / "log.db"


@pytest.fixture
def client(log_path: Path) -> Iterator[TestClient]:
    log_path.parent.mkdir()
    app = create_app(log_path, KeyFile(log_path))
    # Server exceptions are raised here: nothing may escape the application.
    with TestClient(app, base_url=BASE_URL) as client:
        yield client


def public_key(log_path: Path) -> PublicKey:
    with Log.open(log_path, create=False, keys=KeyFile(log_path)) as log:
        key = log.public_key()
    assert key is not None
    return key


def leaf_of(content: bytes) -> str:
    return leaf_hash(hash_chunks(SALT, [content]).leaf_data()).hex()


def deposit(client: TestClient, content: bytes = CONTENT) -> dict[str, Any]:
    response = client.post("/seal", json={"leaf_hash": leaf_of(content)})
    assert response.status_code == 201, response.text
    answer: dict[str, Any] = response.json()
    return answer


def as_proof(answer: dict[str, Any], content: bytes = CONTENT) -> bytes:
    """The proof the client assembles: the server never had its subject."""
    digests = hash_chunks(SALT, [content])
    subject = {
        "filename": "piece.pdf",
        "size": digests.size,
        "salt": SALT.hex(),
        "digests": {"sha256": digests.sha256.hex(), "blake3": digests.blake3.hex()},
    }
    proof = {"format": "seal-proof", "version": 1, "subject": subject, "log": answer["log"]}
    return json.dumps(proof).encode()


def test_a_deposit_gives_a_proof_that_both_implementations_accept(
    client: TestClient, log_path: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    for number in range(3):
        deposit(client, bytes([number]))
    answer = deposit(client)
    key = public_key(log_path)
    proof = decode_proof(as_proof(answer))

    verify_proof(proof, hash_chunks(SALT, [CONTENT]), trusted_key=trusted(key))
    verdict = Verifier(tmp_path, capsys).check(CONTENT, as_proof(answer), encode_public_key(key))

    assert answer["id"] == 3
    assert (verdict.code, verdict.err) == (0, "")


def test_a_proof_can_be_fetched_again_as_it_was(client: TestClient) -> None:
    given = [deposit(client, bytes([number])) for number in range(5)]

    for number, answer in enumerate(given):
        assert client.get(f"/proof/{number}").json() == answer


@pytest.mark.parametrize(
    ("path", "status"),
    [
        ("/proof/1", 404),
        ("/proof/-1", 422),
        ("/proof/x", 422),
        (f"/proof/{2**53}", 422),
        ("/nothing", 404),
        ("/seal", 405),
    ],
)
def test_requests_about_nothing(client: TestClient, path: str, status: int) -> None:
    deposit(client)

    response = client.get(path)

    assert response.status_code == status
    assert set(response.json()) == {"error"}


def test_the_tree_head_is_the_latest_one(client: TestClient, log_path: Path) -> None:
    assert client.get("/tree-head").status_code == 404

    deposit(client)
    last = deposit(client, b"two")

    head = client.get("/tree-head").json()
    assert head["tree_head"] == last["log"]["tree_head"]
    assert head["log_id"] == public_key(log_path).log_id.hex()


def test_a_consistency_proof_links_two_tree_heads(client: TestClient) -> None:
    heads = [deposit(client, bytes([n]))["log"]["tree_head"] for n in range(7)]

    for old in range(1, 8):
        for new in range(old, 8):
            answer = client.get(f"/consistency?old_size={old}&new_size={new}").json()
            verify_consistency(
                old,
                new,
                bytes.fromhex(heads[old - 1]["root_hash"]),
                bytes.fromhex(heads[new - 1]["root_hash"]),
                [bytes.fromhex(element) for element in answer["consistency_path"]],
            )


@pytest.mark.parametrize(
    ("query", "status"),
    [
        ("old_size=2&new_size=1", 422),
        ("old_size=-1&new_size=1", 422),
        ("old_size=0", 422),
        ("old_size=a&new_size=1", 422),
        ("old_size=1&new_size=2", 404),
    ],
)
def test_impossible_consistency_requests(client: TestClient, query: str, status: int) -> None:
    deposit(client)

    assert client.get(f"/consistency?{query}").status_code == status


@pytest.mark.parametrize(
    "body",
    [
        {},
        {"leaf_hash": "ab" * 31},
        {"leaf_hash": "AB" * 32},
        {"leaf_hash": "ab" * 32 + "\n"},
        {"leaf_hash": "gg" * 32},
        {"leaf_hash": 5},
        {"leaf_hash": None},
        {"leaf_hash": "ab" * 32, "salt": "cd" * 32},
        {"leaf_hash": "ab" * 32, "filename": "secret-client.pdf"},
        [],
        "ab",
    ],
)
def test_anything_but_a_leaf_hash_is_refused_without_being_repeated(
    client: TestClient, body: object
) -> None:
    response = client.post("/seal", content=json.dumps(body), headers=JSON)

    assert response.status_code == 422
    assert response.json() == {"error": "invalid request"}
    assert client.get("/tree-head").status_code == 404  # nothing was added


def test_a_body_that_is_not_json_is_refused(client: TestClient) -> None:
    assert client.post("/seal", content=b"{", headers=JSON).status_code == 422


@pytest.mark.parametrize("content_type", ["text/plain", "application/x-www-form-urlencoded", ""])
def test_only_json_can_be_posted(client: TestClient, content_type: str) -> None:
    """A form or a plain request of another web site needs no preflight: it is refused."""
    body = json.dumps({"leaf_hash": "ab" * 32})

    response = client.post("/seal", content=body, headers={"content-type": content_type})

    assert response.status_code == 415


@pytest.mark.parametrize("chunked", [False, True])
def test_a_large_body_is_refused(client: TestClient, chunked: bool) -> None:
    body = json.dumps({"leaf_hash": "ab" * 32}).encode() + b" " * 2000
    content = iter([body[:100], body[100:]]) if chunked else body

    response = client.post("/seal", content=content, headers=JSON)

    assert response.status_code == 413


def test_telemetry_is_off_whatever_the_environment_says(
    log_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("FASTAPI_OTEL_AUTO_CONFIGURE", "true")
    monkeypatch.setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "http://127.0.0.1:9")
    log_path.parent.mkdir()

    config = create_app(log_path, KeyFile(log_path))._telemetry

    signals = ("tracing", "metrics", "logs", "operation_spans", "auto_configure")
    assert [config.get(signal) for signal in signals] == [False] * 5


def test_no_documentation_page_is_served(client: TestClient) -> None:
    for path in ("/docs", "/redoc", "/openapi.json"):
        assert client.get(path).status_code == 404


FIRST_LEAF_CHANGED = ("UPDATE leaves SET leaf_hash = ? WHERE leaf_index = 0", (bytes(32),))


@pytest.mark.parametrize("path", ["/tree-head", "/proof/0", "/consistency?old_size=1&new_size=2"])
def test_a_log_that_contradicts_itself_is_served_to_nobody(
    client: TestClient,
    log_path: Path,
    caplog: pytest.LogCaptureFixture,
    tamper: Tamper,
    path: str,
) -> None:
    deposit(client)
    deposit(client, b"two")
    tamper(log_path, FIRST_LEAF_CHANGED)

    for response in (client.get(path), client.post("/seal", json={"leaf_hash": "ab" * 32})):
        assert response.status_code == 500
        assert response.json() == {"error": "internal error"}
    assert "THE LOG WAS TAMPERED WITH" in caplog.text


def test_a_log_that_cannot_be_used_is_unavailable(client: TestClient, log_path: Path) -> None:
    log_path.write_bytes(b"not a database, and long enough to be read as one" * 10)

    response = client.get("/tree-head")

    assert response.status_code == 503
    assert response.json() == {"error": "the log is unavailable, try again later"}


def test_an_unexpected_failure_says_nothing_even_in_the_logs(
    client: TestClient, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    def broken(*_: object) -> None:
        raise ZeroDivisionError("a detail nobody outside should read")

    monkeypatch.setattr(Log, "append", broken)

    response = client.post("/seal", json={"leaf_hash": "ab" * 32})

    assert response.status_code == 500
    assert response.json() == {"error": "internal error"}
    assert "ZeroDivisionError" in caplog.text
    assert "a detail nobody outside" not in caplog.text


def test_a_key_given_twice_is_refused(client: TestClient) -> None:
    body = '{"leaf_hash": "secret-client.pdf", "leaf_hash": "' + "ab" * 32 + '"}'

    assert client.post("/seal", content=body, headers=JSON).status_code == 422
    assert client.get("/tree-head").status_code == 404


@pytest.mark.parametrize(
    "host",
    ["attacker.example:8000", "attacker.example", "127.0.0.1.attacker.example", "192.0.2.1", ""],
)
def test_a_site_pointing_its_name_here_is_refused(client: TestClient, host: str) -> None:
    """DNS rebinding: for the browser, the page and the server are then the same site."""
    headers = {**JSON, "host": host, "origin": f"http://{host}"}
    body = json.dumps({"leaf_hash": "ab" * 32})

    assert client.post("/seal", content=body, headers=headers).status_code == 400
    assert client.get("/tree-head", headers=headers).status_code == 400
    assert client.get("/tree-head").status_code == 404  # nothing was added


@pytest.mark.parametrize("host", ["127.0.0.1:8000", "localhost", "LOCALHOST:8000", "[::1]:8000"])
def test_this_computer_can_be_called_by_its_names(client: TestClient, host: str) -> None:
    assert client.get("/tree-head", headers={"host": host}).status_code == 404


def test_a_request_never_finished_adds_nothing(client: TestClient) -> None:
    body = json.dumps({"leaf_hash": "ab" * 32}).encode()
    events: list[MutableMapping[str, Any]] = [
        {"type": "http.disconnect"},
        {"type": "http.request", "body": body, "more_body": True},
    ]
    sent = []

    async def receive() -> MutableMapping[str, Any]:
        return events.pop()

    async def send(message: MutableMapping[str, Any]) -> None:
        sent.append(message)

    headers = [(b"host", b"localhost"), (b"content-type", b"application/json")]
    scope = {"type": "http", "method": "POST", "path": "/seal", "headers": headers}
    asyncio.run(client.app(scope, receive, send))  # type: ignore[arg-type]

    assert sent == []
    assert client.get("/tree-head").status_code == 404


def test_a_proof_whose_own_head_is_forged_is_not_served(
    client: TestClient, log_path: Path, tamper: Tamper
) -> None:
    head = deposit(client)["log"]["tree_head"]
    deposit(client, b"two")
    signature = bytearray.fromhex(head["signature"]["value"])
    signature[0] ^= 1
    tamper(
        log_path,
        ("UPDATE tree_heads SET signature = ? WHERE tree_size = 1", (bytes(signature),)),
    )

    assert client.get("/proof/0").status_code == 500


def test_a_log_that_disappeared_is_not_replaced(client: TestClient, log_path: Path) -> None:
    """A new log would have another key, and give the first places again."""
    deposit(client)
    for file in log_path.parent.iterdir():
        file.unlink()

    response = client.post("/seal", json={"leaf_hash": "ab" * 32})

    assert response.status_code == 503
    assert list(log_path.parent.iterdir()) == []


def test_a_rewritten_log_is_not_even_opened(
    client: TestClient, log_path: Path, tamper: Tamper
) -> None:
    deposit(client)
    tamper(log_path, FIRST_LEAF_CHANGED)

    with pytest.raises(InconsistentLogError):
        create_app(log_path, KeyFile(log_path))


def test_a_missing_private_key_is_told_to_the_operator_only(
    client: TestClient, log_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    Path(f"{log_path}.key").unlink()

    response = client.post("/seal", json={"leaf_hash": "ab" * 32})

    assert response.status_code == 503
    assert response.json() == {"error": "the log is unavailable, try again later"}
    assert "the log cannot be used: " in caplog.text
