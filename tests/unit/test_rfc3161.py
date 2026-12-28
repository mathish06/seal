# SPDX-License-Identifier: AGPL-3.0-or-later
"""RFC 3161 anchors: requesting a token from a TSA, and checking one offline.

Built on tests/vectors/rfc3161.json, genuine tokens frozen by generate_rfc3161.py: no
test here reaches the network, including the ones that exercise request_anchor.
"""

import io
import json
import urllib.error
import urllib.request
from http.client import HTTPMessage
from pathlib import Path
from typing import Any

import pytest
from cryptography.x509 import Certificate, load_pem_x509_certificates

from seal.anchors.errors import AnchorError
from seal.anchors.rfc3161 import _OPENER, _NoRedirect, request_anchor, verify_anchor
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


class _FakeResponse:
    def __init__(self, body: bytes) -> None:
        self._body = body

    def __enter__(self) -> "_FakeResponse":
        return self

    def __exit__(self, *_exc_info: object) -> None:
        return None

    def read(self, size: int = -1) -> bytes:
        return self._body if size < 0 else self._body[:size]


def _respond_with(monkeypatch: pytest.MonkeyPatch, body: bytes) -> None:
    def fake_open(*_args: object, **_kwargs: object) -> _FakeResponse:
        return _FakeResponse(body)

    monkeypatch.setattr(_OPENER, "open", fake_open)


def test_a_genuine_token_verifies() -> None:
    gen_time = verify_anchor(anchor(VALID_TOKEN), ROOT_HASH, CA_ROOTS)
    assert gen_time.isoformat() == VECTORS["gen_time"]


@pytest.mark.parametrize("case", VECTORS["invalid"], ids=lambda case: str(case["reason"]))
def test_invalid_tokens_are_rejected(case: Case) -> None:
    with pytest.raises(AnchorError):
        verify_anchor(
            anchor(bytes.fromhex(case["token"])), bytes.fromhex(case["root_hash"]), roots_of(case)
        )


def test_no_trusted_root_is_rejected() -> None:
    with pytest.raises(AnchorError):
        verify_anchor(anchor(VALID_TOKEN), ROOT_HASH, [])


def test_a_granted_response_becomes_an_anchor(monkeypatch: pytest.MonkeyPatch) -> None:
    _respond_with(monkeypatch, VALID_TOKEN)
    result = request_anchor(ROOT_HASH, TSA, URL)
    assert result.tsa == TSA
    assert result.token == VALID_TOKEN


def test_a_tsa_rejection_is_not_granted_as_an_anchor(monkeypatch: pytest.MonkeyPatch) -> None:
    _respond_with(monkeypatch, REJECTED_TOKEN)
    with pytest.raises(AnchorError, match="refused"):
        request_anchor(ROOT_HASH, TSA, URL)


def test_a_malformed_response_is_rejected(monkeypatch: pytest.MonkeyPatch) -> None:
    _respond_with(monkeypatch, b"not a time-stamp response")
    with pytest.raises(AnchorError):
        request_anchor(ROOT_HASH, TSA, URL)


def test_a_connection_failure_is_an_anchor_error(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_open(*_args: object, **_kwargs: object) -> _FakeResponse:
        raise urllib.error.URLError("no route")

    monkeypatch.setattr(_OPENER, "open", fake_open)
    with pytest.raises(AnchorError):
        request_anchor(ROOT_HASH, TSA, URL)


def test_only_https_is_requested(monkeypatch: pytest.MonkeyPatch) -> None:
    def must_not_connect(*_args: object, **_kwargs: object) -> _FakeResponse:
        raise AssertionError("must not open a connection for a non-https url")

    monkeypatch.setattr(_OPENER, "open", must_not_connect)
    with pytest.raises(AnchorError):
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


def test_the_redirect_handler_never_redirects() -> None:
    request = urllib.request.Request(URL)  # noqa: S310 (not opened: the handler is tested directly)
    headers = HTTPMessage()
    redirected = _NoRedirect().redirect_request(
        request, io.BytesIO(), 302, "Found", headers, "https://attacker.example/"
    )
    assert redirected is None
