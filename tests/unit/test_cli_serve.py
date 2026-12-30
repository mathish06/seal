# SPDX-License-Identifier: AGPL-3.0-or-later
"""seal serve: what it starts, and on which address."""

import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
import uvicorn
from anchor_services import run
from fastapi.testclient import TestClient


@pytest.fixture
def started(monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    """What seal serve would have run: no socket is opened."""
    calls: dict[str, Any] = {}

    def fake_run(app: object, **options: object) -> None:
        calls.update(options, app=app)

    monkeypatch.setattr(uvicorn, "run", fake_run)
    return calls


def test_it_listens_on_this_computer_only(tmp_path: Path, started: dict[str, Any]) -> None:
    result = run("serve", "--log", tmp_path / "server.db")

    assert result.exit_code == 0, result.output
    assert (started["host"], started["port"]) == ("127.0.0.1", 8000)
    assert (started["server_header"], started["workers"]) == (False, 1)
    assert "Warning" not in result.output
    assert (tmp_path / "server.db.key").exists()
    assert run("log", "key", "--log", tmp_path / "server.db").exit_code == 0


@pytest.mark.parametrize(
    ("host", "exposed"),
    [
        ("0.0.0.0", True),  # noqa: S104 (nothing is bound: uvicorn is faked)
        ("192.0.2.1", True),
        ("example.org", True),
        ("::1", False),
        ("localhost", False),
        ("LOCALHOST", False),
        ("127.1", False),
        ("127.0.0.2", False),
    ],
)
def test_it_warns_when_others_can_reach_it(
    tmp_path: Path, started: dict[str, Any], host: str, exposed: bool
) -> None:
    result = run("serve", "--log", tmp_path / "server.db", "--host", host)

    assert result.exit_code == 0, result.output
    assert started["host"] == host
    assert ("no authentication" in result.output) == exposed
    url = f"http://[{host}]" if ":" in host else f"http://{host}"
    with TestClient(started["app"], base_url=url) as client:
        assert client.get("/tree-head").status_code == 404  # reachable by the name it was given
        rebound = client.get("/tree-head", headers={"host": "attacker.example"})
    assert rebound.status_code == (404 if exposed else 400)


def test_the_log_must_be_named(started: dict[str, Any]) -> None:
    """A server adding the entries of others to one's own log would be a surprise."""
    assert run("serve").exit_code == 2
    assert not started


def test_a_log_that_cannot_be_used_starts_nothing(tmp_path: Path, started: dict[str, Any]) -> None:
    (tmp_path / "server.db").write_bytes(b"not a database" * 100)

    result = run("serve", "--log", tmp_path / "server.db")

    assert result.exit_code == 2
    assert not started


def test_without_the_server_libraries_it_says_how_to_get_them(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setitem(sys.modules, "uvicorn", None)  # importing it raises ImportError

    result = run("serve", "--log", tmp_path / "server.db")

    assert result.exit_code == 2
    assert "seal[server]" in result.output
    assert not (tmp_path / "server.db").exists()


def test_the_other_commands_load_no_server_library() -> None:
    code = "import sys, seal.cli; assert not {'fastapi', 'uvicorn', 'starlette'} & set(sys.modules)"

    result = subprocess.run([sys.executable, "-c", code], capture_output=True, check=False)  # noqa: S603

    assert result.returncode == 0, result.stderr
