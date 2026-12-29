# SPDX-License-Identifier: AGPL-3.0-or-later
"""RFC 3161 anchors: requesting a token from a TSA, and checking one offline.

Built on tests/vectors/rfc3161.json, genuine tokens frozen by generate_rfc3161.py: no
test here reaches the network, including the ones that exercise request_anchor.
"""

import hashlib
import io
import json
import ssl
import time
import urllib.error
import urllib.request
from http.client import HTTPMessage, IncompleteRead
from pathlib import Path
from typing import Any
from urllib.response import addinfourl

import pytest
import rfc3161_client as rfc3161
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509 import Certificate, load_pem_x509_certificates

from seal.anchors.errors import AnchorError
from seal.anchors.http import _OPENER
from seal.anchors.rfc3161 import request_anchor, verify_anchor
from seal.core.anchor import MAX_ANCHOR_SIZE, Rfc3161Anchor

Case = dict[str, Any]

VECTORS: dict[str, Any] = json.loads(
    (Path(__file__).parents[1] / "vectors" / "rfc3161.json").read_text(encoding="utf-8")
)
TSA: str = VECTORS["tsa"]
URL: str = VECTORS["url"]
ROOT_HASH = bytes.fromhex(VECTORS["root_hash"])
VALID_TOKEN = bytes.fromhex(VECTORS["valid_token"])
REJECTED_TOKEN = bytes.fromhex(VECTORS["rejected_token"])
CA_ROOTS = load_pem_x509_certificates(VECTORS["ca_cert_pem"].encode())
OTHER_ROOTS = load_pem_x509_certificates(VECTORS["other_ca_cert_pem"].encode())


def anchor(token: bytes) -> Rfc3161Anchor:
    return Rfc3161Anchor(tsa=TSA, token=token)


def roots_of(case: Case) -> list[Certificate]:
    return CA_ROOTS if case["roots"] == "ca" else OTHER_ROOTS


def _respond_with(monkeypatch: pytest.MonkeyPatch, body: bytes) -> None:
    monkeypatch.setattr(_OPENER, "open", lambda *_args, **_kwargs: io.BytesIO(body))


def _expect_nonce(monkeypatch: pytest.MonkeyPatch, nonce: int | None) -> None:
    """Make every query carry this nonce: a frozen token answers one query only."""

    class Query:
        def __init__(self) -> None:
            self.nonce = nonce

        def as_bytes(self) -> bytes:
            return b"query"

    monkeypatch.setattr(rfc3161.TimestampRequestBuilder, "build", lambda _self: Query())


def _frozen_nonce() -> int | None:
    return rfc3161.decode_timestamp_response(VALID_TOKEN).tst_info.nonce


def test_a_genuine_token_verifies() -> None:
    gen_time = verify_anchor(anchor(VALID_TOKEN), ROOT_HASH, CA_ROOTS)
    assert gen_time.isoformat() == VECTORS["gen_time"]


@pytest.mark.parametrize("case", VECTORS["invalid"], ids=lambda case: str(case["reason"]))
def test_invalid_tokens_are_rejected(case: Case) -> None:
    with pytest.raises(AnchorError):
        verify_anchor(
            anchor(bytes.fromhex(case["token"])), bytes.fromhex(case["root_hash"]), roots_of(case)
        )


@pytest.mark.filterwarnings("ignore::cryptography.utils.CryptographyDeprecationWarning")
def test_no_flipped_bit_changes_the_time() -> None:
    """One bit of every byte. Some are not signed: flipping one of these may be accepted.

    They are the copy of the root certificate, which is not the one trusted, and a few
    fields of the CMS envelope. What must hold: AnchorError, or the very same time.
    """
    accepted = set()
    for index in range(len(VALID_TOKEN)):
        token = bytearray(VALID_TOKEN)
        token[index] ^= 1
        try:
            gen_time = verify_anchor(anchor(bytes(token)), ROOT_HASH, CA_ROOTS)
        except AnchorError:
            continue
        assert gen_time.isoformat() == VECTORS["gen_time"]
        accepted.add(index)

    root = CA_ROOTS[0].public_bytes(Encoding.DER)
    start = VALID_TOKEN.index(root)
    outside = {index for index in accepted if not start <= index < start + len(root)}
    signed = rfc3161.decode_timestamp_response(VALID_TOKEN).tst_info
    imprint = VALID_TOKEN.index(signed.message_imprint.message)
    assert outside.isdisjoint(range(imprint, imprint + 32))
    assert len(outside) < 20  # version numbers and algorithm names of the envelope


def test_a_certificate_of_an_unknown_version_is_an_anchor_error() -> None:
    # cryptography raises InvalidVersion for it, which is not a ValueError.
    version = bytes.fromhex("a003020102")  # [0] { INTEGER 2 }: X.509 v3
    token = VALID_TOKEN.replace(version, bytes.fromhex("a003020103"))
    assert token != VALID_TOKEN
    with pytest.raises(AnchorError, match="not valid"):
        verify_anchor(anchor(token), ROOT_HASH, CA_ROOTS)


def test_no_trusted_root_is_rejected() -> None:
    with pytest.raises(AnchorError):
        verify_anchor(anchor(VALID_TOKEN), ROOT_HASH, [])


def test_a_granted_response_becomes_an_anchor(monkeypatch: pytest.MonkeyPatch) -> None:
    _respond_with(monkeypatch, VALID_TOKEN)
    _expect_nonce(monkeypatch, _frozen_nonce())
    result = request_anchor(ROOT_HASH, TSA, URL)
    assert result.tsa == TSA
    assert result.token == VALID_TOKEN


def test_a_token_for_another_root_hash_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    _respond_with(monkeypatch, VALID_TOKEN)
    _expect_nonce(monkeypatch, _frozen_nonce())
    with pytest.raises(AnchorError, match="something else"):
        request_anchor(bytes(32), TSA, URL)


def test_an_imprint_under_another_algorithm_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    # The right 32 bytes, said to be SHA3-256. The OID just before the imprint is changed.
    before, imprint, after = VALID_TOKEN.partition(hashlib.sha256(ROOT_HASH).digest())
    sha256, sha3_256 = bytes.fromhex("608648016503040201"), bytes.fromhex("608648016503040208")
    start, oid, end = before.rpartition(sha256)
    assert oid == sha256
    _respond_with(monkeypatch, start + sha3_256 + end + imprint + after)
    _expect_nonce(monkeypatch, _frozen_nonce())
    with pytest.raises(AnchorError, match="something else"):
        request_anchor(ROOT_HASH, TSA, URL)


def test_the_answer_to_another_request_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    _respond_with(monkeypatch, VALID_TOKEN)  # the query has a fresh random nonce
    with pytest.raises(AnchorError, match="another request"):
        request_anchor(ROOT_HASH, TSA, URL)


def test_a_tsa_rejection_is_not_granted_as_an_anchor(monkeypatch: pytest.MonkeyPatch) -> None:
    _respond_with(monkeypatch, REJECTED_TOKEN)
    with pytest.raises(AnchorError, match="refused"):
        request_anchor(ROOT_HASH, TSA, URL)


def test_a_malformed_response_is_rejected(monkeypatch: pytest.MonkeyPatch) -> None:
    _respond_with(monkeypatch, b"not a time-stamp response")
    with pytest.raises(AnchorError):
        request_anchor(ROOT_HASH, TSA, URL)


def test_a_connection_failure_is_an_anchor_error(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(*_args: object, **_kwargs: object) -> io.BytesIO:
        raise urllib.error.URLError("no route")

    monkeypatch.setattr(_OPENER, "open", fail)
    with pytest.raises(AnchorError, match="could not reach"):
        request_anchor(ROOT_HASH, TSA, URL)


@pytest.mark.parametrize(
    "error",
    [ConnectionResetError(), TimeoutError(), ssl.SSLError(), IncompleteRead(b""), ValueError()],
    ids=repr,
)
def test_a_failure_while_reading_is_an_anchor_error(
    monkeypatch: pytest.MonkeyPatch, error: Exception
) -> None:
    class Broken(io.BytesIO):
        def read1(self, _size: int | None = -1) -> bytes:
            raise error

    monkeypatch.setattr(_OPENER, "open", lambda *_args, **_kwargs: Broken())
    with pytest.raises(AnchorError, match="could not reach"):
        request_anchor(ROOT_HASH, TSA, URL)


def test_a_body_sent_slowly_does_not_hold_the_caller(monkeypatch: pytest.MonkeyPatch) -> None:
    clock = [0.0]

    class Slow(io.BytesIO):
        def read1(self, _size: int | None = -1) -> bytes:
            clock[0] += 0.9  # under the timeout, every time
            return super().read1(1)

    monkeypatch.setattr(time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(_OPENER, "open", lambda *_args, **_kwargs: Slow(VALID_TOKEN))
    with pytest.raises(AnchorError, match="could not reach"):
        request_anchor(ROOT_HASH, TSA, URL, timeout=1.0)
    assert clock[0] < 3


def test_only_https_is_requested(monkeypatch: pytest.MonkeyPatch) -> None:
    def must_not_connect(*_args: object, **_kwargs: object) -> io.BytesIO:
        raise AssertionError("must not open a connection for a non-https url")

    monkeypatch.setattr(_OPENER, "open", must_not_connect)
    with pytest.raises(AnchorError, match="https"):
        request_anchor(ROOT_HASH, TSA, "http://freetsa.org/tsr")


def test_an_oversized_response_is_rejected(monkeypatch: pytest.MonkeyPatch) -> None:
    _respond_with(monkeypatch, bytes(MAX_ANCHOR_SIZE + 1))
    with pytest.raises(AnchorError, match="larger"):
        request_anchor(ROOT_HASH, TSA, URL)


def test_an_unexpected_status_value_is_an_anchor_error(monkeypatch: pytest.MonkeyPatch) -> None:
    # SEQUENCE { SEQUENCE { INTEGER 99 } }: decodes as a PKIStatusInfo whose status is
    # outside PKIStatus's range, so the status check itself must not escape as ValueError.
    _respond_with(monkeypatch, bytes.fromhex("30053003020163"))
    with pytest.raises(AnchorError):
        request_anchor(ROOT_HASH, TSA, URL)


@pytest.mark.parametrize("code", [301, 302, 303, 307, 308])
@pytest.mark.parametrize(
    "location", ["https://attacker.example/", "http://127.0.0.1/", "https://["]
)
def test_a_redirect_is_never_followed(
    monkeypatch: pytest.MonkeyPatch, code: int, location: str
) -> None:
    requested = []

    def redirect(_self: object, request: urllib.request.Request) -> addinfourl:
        requested.append(request.full_url)
        headers = HTTPMessage()
        headers["Location"] = location
        response = addinfourl(io.BytesIO(), headers, request.full_url, code)
        response.msg = "Found"  # type: ignore[attr-defined]  # set by the real https_open
        return response

    # Below the opener, so that its real handlers deal with the redirect.
    monkeypatch.setattr(urllib.request.HTTPSHandler, "https_open", redirect)
    monkeypatch.setattr(urllib.request.HTTPHandler, "http_open", redirect)
    with pytest.raises(AnchorError, match="could not reach"):
        request_anchor(ROOT_HASH, TSA, URL)
    assert requested == [URL]
