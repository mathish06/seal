# SPDX-License-Identifier: AGPL-3.0-or-later
"""Generate rfc3161.json: genuine FreeTSA tokens, frozen so tests never touch the network.

Running it again would give other, still valid, tokens: gen_time would differ, and so
would the signature. The frozen file is the reference, not the script. Needs network
access to freetsa.org. Run it from the repository root:

    uv run python tests/vectors/generate_rfc3161.py tests/vectors/rfc3161.json
"""

import json
import sys
import urllib.request
from datetime import UTC, datetime, timedelta
from pathlib import Path

import rfc3161_client as rfc3161
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509.oid import NameOID

TSA = "freetsa.org"
URL = "https://freetsa.org/tsr"
CACERT_URL = "https://freetsa.org/files/cacert.pem"
ROOT_HASH = bytes(range(32))  # a fixed, published value: this vector dates nothing real
WRONG_ROOT_HASH = bytes(32)


def fetch(url: str) -> bytes:
    with urllib.request.urlopen(url, timeout=10) as response:  # noqa: S310
        return bytes(response.read())


def query_tsa(data: bytes) -> bytes:
    """One real time-stamp request. FreeTSA also answers invalid ones, with a rejection."""
    request = urllib.request.Request(
        URL,
        data=data,
        headers={"Content-Type": "application/timestamp-query"},
        method="POST",
    )
    with urllib.request.urlopen(request, timeout=10) as response:  # noqa: S310
        return bytes(response.read())


def flip(token: bytes, index: int) -> str:
    mutated = bytearray(token)
    mutated[index] ^= 1
    return mutated.hex()


def other_root_cert() -> bytes:
    """A self-signed root unrelated to FreeTSA, to test that trust is never implicit."""
    key = ed25519.Ed25519PrivateKey.generate()
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "not freetsa")])
    now = datetime.now(UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=1))
        .sign(key, None)
    )
    return cert.public_bytes(Encoding.PEM)


def main(target: Path) -> None:
    query = rfc3161.TimestampRequestBuilder(
        data=ROOT_HASH, hash_algorithm=rfc3161.HashAlgorithm.SHA256
    ).build()
    valid_token = query_tsa(query.as_bytes())
    decoded = rfc3161.decode_timestamp_response(valid_token)
    if rfc3161.PKIStatus(decoded.status) != rfc3161.PKIStatus.GRANTED:
        raise RuntimeError(f"freetsa did not grant the vector request: {decoded.status_string}")
    sha512_query = rfc3161.TimestampRequestBuilder(
        data=ROOT_HASH, hash_algorithm=rfc3161.HashAlgorithm.SHA512
    ).build()
    sha512_token = query_tsa(sha512_query.as_bytes())
    rejected_token = query_tsa(b"not a time-stamp request")
    ca_cert_pem = fetch(CACERT_URL).decode("ascii")

    invalid = [
        {
            "reason": "root hash does not match",
            "root_hash": WRONG_ROOT_HASH.hex(),
            "token": valid_token.hex(),
            "roots": "ca",
        },
        {
            "reason": "first byte of the token flipped",
            "root_hash": ROOT_HASH.hex(),
            "token": flip(valid_token, 0),
            "roots": "ca",
        },
        {
            "reason": "last byte of the token flipped",
            "root_hash": ROOT_HASH.hex(),
            "token": flip(valid_token, len(valid_token) - 1),
            "roots": "ca",
        },
        {
            "reason": "truncated token",
            "root_hash": ROOT_HASH.hex(),
            "token": valid_token[:-20].hex(),
            "roots": "ca",
        },
        {
            "reason": "untrusted root",
            "root_hash": ROOT_HASH.hex(),
            "token": valid_token.hex(),
            "roots": "other",
        },
        {
            "reason": "imprint is SHA-512 of the root hash",
            "root_hash": ROOT_HASH.hex(),
            "token": sha512_token.hex(),
            "roots": "ca",
        },
    ]
    vectors = {
        "description": (
            "Genuine RFC 3161 tokens from freetsa.org, frozen so tests never touch the "
            "network. valid_token times ROOT_HASH and verifies with ca_cert_pem. "
            "rejected_token is a real PKIStatus-REJECTION reply, from a request that was "
            "not well formed. Each invalid case gives root_hash, token and which root "
            "('ca': the real freetsa.org root, 'other': an unrelated self-signed root) to "
            "verify with; all must be rejected."
        ),
        "tsa": TSA,
        "url": URL,
        "root_hash": ROOT_HASH.hex(),
        "gen_time": decoded.tst_info.gen_time.isoformat(),
        "valid_token": valid_token.hex(),
        "rejected_token": rejected_token.hex(),
        "ca_cert_pem": ca_cert_pem,
        "other_ca_cert_pem": other_root_cert().decode("ascii"),
        "invalid": invalid,
    }
    target.write_text(json.dumps(vectors, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main(Path(sys.argv[1]))
