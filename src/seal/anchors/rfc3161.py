# SPDX-License-Identifier: AGPL-3.0-or-later
"""RFC 3161 time-stamp anchors: ask a TSA to date a root hash, and check its token offline.

A time-stamp request names the data to be timed, not a digest of it: the client hashes it
and the server signs that hash (RFC 3161 §2.4.2). So the token below vouches for
SHA-256(root_hash), not for root_hash directly; verifying goes through the same hash.

The TSA name stored in an anchor is never used to build an address: a URL comes from the
caller (a known TSA, mapped to a pinned endpoint), never from data read back out of a proof.
"""

import urllib.error
import urllib.request
from collections.abc import Sequence
from datetime import datetime
from http.client import HTTPMessage
from typing import IO
from urllib.parse import urlparse

import rfc3161_client as rfc3161
from cryptography.x509 import Certificate

from seal.anchors.errors import AnchorError
from seal.core.anchor import MAX_ANCHOR_SIZE, Rfc3161Anchor
from seal.core.errors import InvalidProofError

_CONTENT_TYPE: str = "application/timestamp-query"
DEFAULT_TIMEOUT: float = 10.0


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
    """Ask the TSA at `url` to time-stamp `root_hash`. The only network call in this module."""
    if urlparse(url).scheme != "https":
        raise AnchorError("a TSA must be reached over https")
    query = rfc3161.TimestampRequestBuilder(
        data=root_hash, hash_algorithm=rfc3161.HashAlgorithm.SHA256
    ).build()
    # The scheme check above rules out file:// and other schemes ruff (S310) and bandit
    # (B310) warn about: this is the one network call seal makes on purpose.
    request = urllib.request.Request(  # noqa: S310 # nosec B310
        url, data=query.as_bytes(), headers={"Content-Type": _CONTENT_TYPE}, method="POST"
    )
    try:
        with _OPENER.open(request, timeout=timeout) as response:  # nosec B310
            # One byte past the limit is enough to know the body is too large, without
            # buffering a response a hostile or misbehaving TSA could make arbitrarily big.
            body = response.read(MAX_ANCHOR_SIZE + 1)
    except (urllib.error.URLError, TimeoutError) as error:
        raise AnchorError(f"could not reach {tsa}") from error
    if len(body) > MAX_ANCHOR_SIZE:
        raise AnchorError(f"{tsa} sent a response larger than {MAX_ANCHOR_SIZE} bytes")
    try:
        token = rfc3161.decode_timestamp_response(body)
        if rfc3161.PKIStatus(token.status) != rfc3161.PKIStatus.GRANTED:
            raise AnchorError(f"{tsa} refused to time-stamp: {token.status_string}")
        return Rfc3161Anchor(tsa=tsa, token=body)
    except (ValueError, InvalidProofError) as error:
        raise AnchorError(f"{tsa} sent a response that is not a valid time-stamp token") from error


def verify_anchor(
    anchor: Rfc3161Anchor, root_hash: bytes, roots: Sequence[Certificate]
) -> datetime:
    """Return the UTC time `anchor` vouches for `root_hash`, or raise AnchorError.

    `roots` is the certificate of every TSA the caller trusts: trust comes from outside
    the anchor, never from a certificate the anchor itself carries. Checked offline: the
    certificate chain only needs to be valid at the token's own time, not now.
    """
    if not roots:
        raise AnchorError("no trusted TSA root certificate was given")
    try:
        token = rfc3161.decode_timestamp_response(anchor.token)
        verifier = rfc3161.VerifierBuilder(roots=list(roots)).build()
        verifier.verify_message(token, root_hash)
    except (ValueError, rfc3161.VerificationError) as error:
        raise AnchorError("the rfc3161 token is not valid") from error
    return token.tst_info.gen_time
