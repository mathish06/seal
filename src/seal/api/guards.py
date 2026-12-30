# SPDX-License-Identifier: AGPL-3.0-or-later
"""ASGI layers around the application: what is refused before it, and what never leaves it."""

import logging
from collections.abc import Awaitable, Callable, MutableMapping
from typing import Any, Final

# The one request body of the API is a hash: far below this.
MAX_BODY_SIZE: Final = 1024

Scope = MutableMapping[str, Any]
Message = MutableMapping[str, Any]
Receive = Callable[[], Awaitable[Message]]
Send = Callable[[Message], Awaitable[None]]
App = Callable[[Scope, Receive, Send], Awaitable[None]]

_LOGGER: Final = logging.getLogger("seal.api")


class _TooLarge(Exception):
    pass


class _Disconnected(Exception):
    pass


class LastResort:
    """The outermost layer: an unexpected exception stops here.

    An exception handler of the application is not enough: Starlette raises the exception
    again after it, and the server then logs its message and stack, which could hold
    anything. Only its type is logged here.
    """

    def __init__(self, app: App) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        started = False

        async def watched(message: Message) -> None:
            nonlocal started
            started = True
            await send(message)

        try:
            await self.app(scope, receive, watched)
        except Exception as error:
            _LOGGER.error("request failed: %s", type(error).__name__)
            if not started:
                await _refuse(send, 500, b'{"error":"internal error"}')


class BodyGuard:
    """Refuse a request before its body is parsed: too large, or not declared as JSON.

    Bytes are counted as they arrive, so that a body without Content-Length, or with a false
    one, is cut off too. Requiring the JSON content type keeps another web site open in a
    browser from posting to a local server: such a request is preflighted, and no
    cross-origin permission is ever given. A site that points its own name at this computer
    is not cross-origin: the check of the Host header is what stops it (seal.api.app).
    """

    def __init__(self, app: App) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or scope["method"] != "POST":
            await self.app(scope, receive, send)
            return
        headers = dict(scope["headers"])
        if headers.get(b"content-type", b"").split(b";")[0].strip() != b"application/json":
            await _refuse(send, 415, b'{"error":"the body must be application/json"}')
            return
        try:
            body = await _read(receive)
        except _TooLarge:
            await _refuse(send, 413, b'{"error":"the request is too large"}')
            return
        except _Disconnected:
            return  # nobody to answer, and half a request is not a request
        await self.app(scope, _replay(body, receive), send)


async def _read(receive: Receive) -> bytes:
    body = b""
    more = True
    while more:
        message = await receive()
        if message["type"] == "http.disconnect":
            raise _Disconnected
        body += message.get("body", b"")
        more = message.get("more_body", False)
        if len(body) > MAX_BODY_SIZE:
            raise _TooLarge
    return body


def _replay(body: bytes, receive: Receive) -> Receive:
    pending = [{"type": "http.request", "body": body, "more_body": False}]

    async def replayed() -> Message:
        return pending.pop() if pending else await receive()

    return replayed


async def _refuse(send: Send, status: int, content: bytes) -> None:
    headers = [(b"content-type", b"application/json"), (b"content-length", b"%d" % len(content))]
    await send({"type": "http.response.start", "status": status, "headers": headers})
    await send({"type": "http.response.body", "body": content})
