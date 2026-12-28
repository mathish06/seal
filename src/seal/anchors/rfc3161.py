# SPDX-License-Identifier: AGPL-3.0-or-later
"""RFC 3161 time-stamp anchors: ask a TSA to date a root hash, and check its token offline.

A TSA signs a hash of the data to date, the message imprint (RFC 3161 §2.4.1). The data is
the root hash here, so the imprint is SHA-256(root_hash): what any RFC 3161 tool computes
when it is given the 32 bytes of the root hash as a file.

The TSA name stored in an anchor is never used to build an address: a URL comes from the
caller (a known TSA, mapped to a pinned endpoint), never from data read back out of a proof.
"""

import hashlib
import hmac
import time
import urllib.request
from collections.abc import Sequence
from datetime import datetime
from http.client import HTTPException, HTTPMessage, HTTPResponse
from typing import IO
from urllib.parse import urlparse

import rfc3161_client as rfc3161
from cryptography.x509 import Certificate

from seal.anchors.errors import AnchorError
from seal.core.anchor import MAX_ANCHOR_SIZE, Rfc3161Anchor
from seal.core.errors import InvalidProofError

_CONTENT_TYPE: str = "application/timestamp-query"
DEFAULT_TIMEOUT: float = 10.0
_SHA256_OID: str = "2.16.840.1.101.3.4.2.1"


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Refuse every redirect: a TSA answers on the spot, and a 3xx could point elsewhere.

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


def request_anchor(
    root_hash: bytes, tsa: str, url: str, timeout: float = DEFAULT_TIMEOUT
) -> Rfc3161Anchor:
    """Ask the TSA at `url` to time-stamp `root_hash`.

    The signature is not checked here, since that takes a trusted root: call verify_anchor
    before keeping the anchor.
    """
    query = rfc3161.TimestampRequestBuilder(
        data=root_hash, hash_algorithm=rfc3161.HashAlgorithm.SHA256
    ).build()
    body = _post(url, tsa, query.as_bytes(), timeout)
    try:
        response = rfc3161.decode_timestamp_response(body)
        if rfc3161.PKIStatus(response.status) != rfc3161.PKIStatus.GRANTED:
            raise AnchorError(f"{tsa} refused to time-stamp: {response.status_string}")
        _check_answers(response, query, root_hash, tsa)
        return Rfc3161Anchor(tsa=tsa, token=body)
    except (ValueError, InvalidProofError) as error:
        raise AnchorError(f"{tsa} sent a response that is not a valid time-stamp token") from error


def _post(url: str, tsa: str, query: bytes, timeout: float) -> bytes:
    """The only network call in this module."""
    if urlparse(url).scheme != "https":
        raise AnchorError("a TSA must be reached over https")
    # The scheme check above rules out file:// and the other schemes that ruff warns about.
    request = urllib.request.Request(  # noqa: S310
        url, data=query, headers={"Content-Type": _CONTENT_TYPE}, method="POST"
    )
    try:
        with _OPENER.open(request, timeout=timeout) as response:
            body = _read(response, timeout)
    except (OSError, HTTPException, ValueError) as error:
        # OSError covers URLError, timeouts, TLS errors and connections cut while reading.
        # ValueError comes from malformed headers (Location, Content-Length).
        raise AnchorError(f"could not reach {tsa}") from error
    if len(body) > MAX_ANCHOR_SIZE:
        raise AnchorError(f"{tsa} sent a response larger than {MAX_ANCHOR_SIZE} bytes")
    return body


def _read(response: HTTPResponse, timeout: float) -> bytes:
    """Read the body, up to one byte past the limit: enough to know that it is too large.

    The timeout of a socket starts again with every byte received. A deadline keeps a TSA
    from holding the caller by sending its body slowly; it does not cover the headers.
    """
    deadline = time.monotonic() + timeout
    body = b""
    while len(body) <= MAX_ANCHOR_SIZE:
        chunk = response.read1(MAX_ANCHOR_SIZE + 1 - len(body))
        if not chunk:
            break
        body += chunk
        if time.monotonic() > deadline:
            raise TimeoutError
    return body


def _check_answers(
    response: rfc3161.TimeStampResponse,
    query: rfc3161.TimeStampRequest,
    root_hash: bytes,
    tsa: str,
) -> None:
    """Refuse a token about something else than this query (RFC 3161 §2.2).

    Kept in a proof, it would only fail later, when the root hash can no longer be dated.
    """
    if not _is_about(response, root_hash):
        raise AnchorError(f"{tsa} time-stamped something else than the root hash")
    if response.tst_info.nonce != query.nonce:
        raise AnchorError(f"{tsa} sent the answer to another request")


def _is_about(response: rfc3161.TimeStampResponse, root_hash: bytes) -> bool:
    """Tell whether the imprint is SHA-256(root_hash), under that very algorithm name."""
    imprint = response.tst_info.message_imprint
    return imprint.hash_algorithm.dotted_string == _SHA256_OID and hmac.compare_digest(
        imprint.message, hashlib.sha256(root_hash).digest()
    )


def verify_anchor(
    anchor: Rfc3161Anchor, root_hash: bytes, roots: Sequence[Certificate]
) -> datetime:
    """Return the UTC time `anchor` vouches for `root_hash`, or raise AnchorError.

    `roots` are the root certificates the caller trusts, with every TSA under them: trust
    comes from outside the anchor, never from a certificate the anchor itself carries.
    Checked offline: the chain only needs to be valid at the token's own time, not now.

    The name in `anchor.tsa` is not checked: the caller must pick the roots that go with it.

    Parts of a token are not signed, like the copy of the root certificate some TSAs add:
    changing them can go unnoticed, but never changes the time or the hash it is about.
    """
    if not roots:
        raise AnchorError("no trusted TSA root certificate was given")
    try:
        token = rfc3161.decode_timestamp_response(anchor.token)
        verifier = rfc3161.VerifierBuilder(roots=list(roots)).build()
        verifier.verify_message(token, root_hash)
        # verify_message also accepts SHA-384 and SHA-512, which the proof format does not.
        if not _is_about(token, root_hash):
            raise AnchorError("the rfc3161 token does not use sha256")
        return token.tst_info.gen_time
    except AnchorError:
        raise
    except Exception as error:
        # Any exception: the token is untrusted, and parsing its certificates raises types
        # of cryptography that share no base class (InvalidVersion, DuplicateExtension...).
        raise AnchorError("the rfc3161 token is not valid") from error
