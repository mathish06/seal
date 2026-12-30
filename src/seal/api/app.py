# SPDX-License-Identifier: AGPL-3.0-or-later
"""The log server: POST /seal, GET /proof/{id}, GET /tree-head, GET /consistency.

A client sends only the leaf hash of its file, so the server never sees the salt, the
digests or the name: the client assembles the proof itself. There is no account and no
authentication: whoever reaches the server can add entries.

Every answer about an error is generic: it never repeats what was sent, nor what failed.
"""

import logging
import sqlite3
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from pathlib import Path as FilePath
from typing import Annotated, Any, Final

from fastapi import Depends, FastAPI, HTTPException, Path, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.telemetry import TelemetryConfig
from pydantic import BaseModel, ConfigDict, Field, ValidationError
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.middleware.trustedhost import TrustedHostMiddleware

from seal.api.guards import MAX_BODY_SIZE, BodyGuard, LastResort
from seal.core.codec import encode_log_entry, encode_tree_head, parse_json
from seal.core.errors import SealError
from seal.core.proof import MAX_INTEGER
from seal.log.errors import InconsistentLogError
from seal.log.keys import LogKeys
from seal.log.log import Log

_LOGGER: Final = logging.getLogger("seal.api")

# FastAPI traces requests and records exceptions, messages and stacks included, to whatever
# OpenTelemetry provider the process has, and can add exporters from environment variables.
# A log server sends nothing anywhere.
_NO_TELEMETRY: Final[TelemetryConfig] = {
    "tracing": False,
    "metrics": False,
    "logs": False,
    "operation_spans": False,
    "auto_configure": False,
}

# The names of this computer, as a Host header spells them.
LOOPBACK_HOSTS: Final = ("localhost", "127.0.0.1", "[::1]")

TreeSize = Annotated[int, Query(ge=0, le=MAX_INTEGER)]


class Deposit(BaseModel):
    """What a client sends. Nothing else is accepted, so that a client that sent a salt or
    a file name by mistake is told, not silently obliged."""

    model_config = ConfigDict(extra="forbid", strict=True)

    leaf_hash: str = Field(pattern=r"^[0-9a-f]{64}$")


async def _read_deposit(request: Request) -> Deposit:
    """Parsed like a proof rather than by FastAPI, which accepts a key given twice."""
    try:
        return Deposit.model_validate(parse_json(await request.body(), MAX_BODY_SIZE))
    except (SealError, ValidationError):
        raise HTTPException(422) from None


def create_app(
    log_path: FilePath, keys: LogKeys, allowed_hosts: Sequence[str] = LOOPBACK_HOSTS
) -> FastAPI:
    """The application serving one log, which is created with its key if needed.

    Only requests naming one of `allowed_hosts` are answered. A web site can point its own
    name at 127.0.0.1 (DNS rebinding): the browser then lets its pages use a local server
    as if it were theirs, and only the Host header tells.
    """
    with Log.open(log_path, create=True, keys=keys) as log:
        log.audited_head()  # a rewritten log is reported now rather than at a request
    # No documentation pages: they load scripts from another site into the server's origin.
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None, telemetry=_NO_TELEMETRY)
    app.add_middleware(BodyGuard)
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=list(allowed_hosts), www_redirect=False)
    app.add_middleware(LastResort)  # the last one added is the outermost
    _add_error_handlers(app)
    _add_routes(app, log_path, keys)
    return app


@contextmanager
def _log(path: FilePath, keys: LogKeys, *, write: bool = False) -> Iterator[Log]:
    """One connection for one request: a SQLite connection stays in its thread.

    Never created here: a log that disappeared must stop the deposits, not be replaced by
    a new one with another key.
    """
    with Log.open(path, create=False, keys=keys, write=write) as log:
        yield log


def _add_routes(app: FastAPI, path: FilePath, keys: LogKeys) -> None:
    # Plain functions, not coroutines: the log blocks, and signing takes a while.
    @app.post("/seal", status_code=201)
    def seal(deposit: Annotated[Deposit, Depends(_read_deposit)]) -> dict[str, Any]:
        with _log(path, keys, write=True) as log:
            entry = log.append(bytes.fromhex(deposit.leaf_hash))
        return {"id": entry.leaf_index, "log": encode_log_entry(entry)}

    @app.get("/proof/{entry_id}")
    def proof(entry_id: Annotated[int, Path(ge=0, le=MAX_INTEGER)]) -> dict[str, Any]:
        with _log(path, keys) as log:
            entry = log.entry(entry_id)
        if entry is None:
            raise HTTPException(404)
        return {"id": entry.leaf_index, "log": encode_log_entry(entry)}

    @app.get("/tree-head")
    def tree_head() -> dict[str, Any]:
        with _log(path, keys) as log:
            head, key = log.audited_head(), log.public_key()
        if head is None or key is None:
            raise HTTPException(404)
        return {"log_id": key.log_id.hex(), "tree_head": encode_tree_head(head)}

    @app.get("/consistency")
    def consistency(old_size: TreeSize, new_size: TreeSize) -> dict[str, Any]:
        if old_size > new_size:
            raise HTTPException(422)
        with _log(path, keys) as log:
            hashes = log.consistency_proof(old_size, new_size)
        if hashes is None:
            raise HTTPException(404)
        return {
            "old_size": old_size,
            "new_size": new_size,
            "consistency_path": [element.hex() for element in hashes],
        }


def _add_error_handlers(app: FastAPI) -> None:
    messages = {404: "not found", 405: "method not allowed", 422: "invalid request"}

    def answer(status: int, message: str) -> JSONResponse:
        return JSONResponse({"error": message}, status_code=status)

    @app.exception_handler(StarletteHTTPException)
    def http_error(_: Request, error: StarletteHTTPException) -> JSONResponse:
        return answer(error.status_code, messages.get(error.status_code, "request refused"))

    # The default answer quotes the input back.
    @app.exception_handler(RequestValidationError)
    def invalid(_: Request, __: RequestValidationError) -> JSONResponse:
        return answer(422, "invalid request")

    @app.exception_handler(InconsistentLogError)
    def tampered(_: Request, error: InconsistentLogError) -> JSONResponse:
        _LOGGER.critical("THE LOG WAS TAMPERED WITH: %s", error)
        return answer(500, "internal error")

    # Messages written by seal, a missing private key included: they hold no secret.
    @app.exception_handler(SealError)
    @app.exception_handler(sqlite3.Error)
    def unavailable(_: Request, error: Exception) -> JSONResponse:
        _LOGGER.error("the log cannot be used: %s", error)
        return answer(503, "the log is unavailable, try again later")
