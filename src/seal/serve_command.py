# SPDX-License-Identifier: AGPL-3.0-or-later
"""seal serve: run the log server of seal.api over one log file.

The server libraries are an extra of seal, imported only here and only when asked: the
other commands neither need them nor load them.
"""

import ipaddress
import socket
import sqlite3
from pathlib import Path
from typing import Annotated

import typer

from seal.console import EXIT_FAILED, fail, printable, say
from seal.log.errors import InconsistentLogError, LogError
from seal.signers.errors import SignerError
from seal.signers.key_file import KeyFile

_MISSING = "the server needs more libraries: install seal[server] (uv sync --extra server)"
_EXPOSED = (
    "Warning: the server has no authentication. Anyone who reaches it can add entries to the "
    "log, it speaks plain HTTP, and it answers whatever name it is called by."
)


def serve(
    log_path: Annotated[
        Path, typer.Option("--log", help="Log file of the server, created if needed.")
    ],
    host: Annotated[str, typer.Option(help="Address to listen on.")] = "127.0.0.1",
    port: Annotated[int, typer.Option(min=1, max=65535)] = 8000,
) -> None:
    """Run a log server: clients add the hash of a file, and get the proof of its place."""
    try:
        import uvicorn

        from seal.api.app import LOOPBACK_HOSTS, create_app
    except ImportError:
        fail(_MISSING)
    try:
        hosts = (*LOOPBACK_HOSTS, _host_header(host)) if _is_local(host) else ("*",)
        app = create_app(log_path, KeyFile(log_path), hosts)
    except InconsistentLogError as error:
        fail(f"THE LOG WAS TAMPERED WITH: {error}.", EXIT_FAILED)
    except (LogError, SignerError) as error:
        fail(f"cannot use the log: {error}")
    except (OSError, sqlite3.Error, UnicodeError):
        fail("cannot use the log: the file cannot be opened as a seal log")
    if not _is_local(host):
        say(_EXPOSED, err=True)
    say(f"Log: {printable(str(log_path))}")
    say(f"Give its public key to your clients: seal log key --log {printable(str(log_path))}")
    # One process, whatever WEB_CONCURRENCY says: uvicorn cannot share an application object.
    uvicorn.run(app, host=host, port=port, server_header=False, workers=1)


def _host_header(host: str) -> str:
    return f"[{host}]" if ":" in host else host


def _is_local(host: str) -> bool:
    """Tell whether only this computer can reach the address."""
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        pass
    try:  # the short spellings that the system accepts too, such as 127.1
        return ipaddress.ip_address(socket.inet_aton(host)).is_loopback
    except OSError:
        return host.lower() == "localhost"
