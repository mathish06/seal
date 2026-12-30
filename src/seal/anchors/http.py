# SPDX-License-Identifier: AGPL-3.0-or-later
"""The only network code of seal: a bounded https request, for the anchors and for the
client of a log server.

No redirect is followed, the body is bounded in size, and every failure is an AnchorError:
what a server sends is as untrusted as a proof. The time is not strictly bounded, see _read.
"""

import ipaddress
import time
import urllib.error
import urllib.request
from collections.abc import Mapping
from http import HTTPStatus
from http.client import HTTPException, HTTPMessage, HTTPResponse
from typing import IO
from urllib.parse import urlparse

from seal.anchors.errors import AnchorError, NotFoundError
from seal.core.anchor import MAX_ANCHOR_SIZE

DEFAULT_TIMEOUT: float = 10.0


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Refuse every redirect: these services answer on the spot, and a 3xx could point
    elsewhere.

    Without this, urlopen's default handler would follow a redirect to any scheme or
    address a response names, defeating the https check below (SSRF via redirect).
    """

    def redirect_request(  # noqa: PLR0913, PLR0917 (matches HTTPRedirectHandler's own signature)
        self,
        req: urllib.request.Request,
        fp: IO[bytes],
        code: int,
        msg: str,
        headers: HTTPMessage,
        newurl: str,
    ) -> urllib.request.Request | None:
        return None


_OPENER = urllib.request.build_opener(_NoRedirect)
# For this computer: a proxy named in the environment would receive the request instead.
_LOCAL_OPENER = urllib.request.build_opener(_NoRedirect, urllib.request.ProxyHandler({}))


def fetch(
    url: str,
    who: str,
    timeout: float,
    data: bytes | None = None,
    headers: Mapping[str, str] | None = None,
) -> bytes:
    """GET `url`, or POST `data` to it, and return at most MAX_ANCHOR_SIZE bytes.

    `who` names the server in error messages. NotFoundError stands for a 404.
    """
    if urlparse(url).scheme != "https":
        raise AnchorError(f"{who} must be reached over https")
    try:
        # The scheme check above rules out file:// and the other schemes ruff warns about.
        request = urllib.request.Request(url, data=data, headers=dict(headers or {}))  # noqa: S310
    except ValueError as error:
        raise AnchorError(f"could not reach {who}") from error
    return send(request, who, timeout)


def send(
    request: urllib.request.Request, who: str, timeout: float, limit: int = MAX_ANCHOR_SIZE
) -> bytes:
    """Send a request, over https or to this computer, and return at most `limit` bytes."""
    local = request.type == "http" and _is_this_computer(request.full_url)
    if request.type != "https" and not local:
        raise AnchorError(f"{who} must be reached over https")
    opener = _LOCAL_OPENER if local else _OPENER
    try:
        with opener.open(request, timeout=timeout) as response:
            body = _read(response, timeout, limit)
    except urllib.error.HTTPError as error:
        kind = NotFoundError if error.code == HTTPStatus.NOT_FOUND else AnchorError
        raise kind(f"could not reach {who} (HTTP {error.code})") from error
    except (OSError, HTTPException, ValueError) as error:
        # OSError covers URLError, timeouts, TLS errors and connections cut while reading.
        # ValueError comes from malformed URLs and headers (Location, Content-Length).
        raise AnchorError(f"could not reach {who}") from error
    if len(body) > limit:
        raise AnchorError(f"{who} sent a response larger than {limit} bytes")
    return body


def _is_this_computer(url: str) -> bool:
    host = urlparse(url).hostname or ""
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return host == "localhost"


def _read(response: HTTPResponse, timeout: float, limit: int) -> bytes:
    """Read the body, up to one byte past the limit: enough to know that it is too large.

    The timeout of a socket starts again with every byte received. A deadline keeps a
    server from holding the caller by sending its body slowly. It cannot see the time spent
    inside http.client: headers, chunk sizes and trailers sent slowly or without end can
    still hold the caller, who then has to interrupt. Only the servers that seal or the user
    names can try.
    """
    deadline = time.monotonic() + timeout
    body = b""
    while len(body) <= limit:
        chunk = response.read1(limit + 1 - len(body))
        if not chunk:
            break
        body += chunk
        if time.monotonic() > deadline:
            raise TimeoutError
    return body
