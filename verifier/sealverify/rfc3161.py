# SPDX-License-Identifier: Apache-2.0
"""Check an RFC 3161 time-stamp token offline, against trusted root certificates."""

import datetime
import hashlib
import hmac
from collections.abc import Sequence

import rfc3161_client
from cryptography.x509 import Certificate

from sealverify.errors import InvalidProofError

_SHA256_OID = "2.16.840.1.101.3.4.2.1"


def check_token(token: bytes, root_hash: bytes, roots: Sequence[Certificate]) -> datetime.datetime:
    """Return the time the authority vouches for `root_hash`, which it signs as
    SHA-256(root_hash). The chain only has to be valid at that time, not today."""
    try:
        response = rfc3161_client.decode_timestamp_response(token)
        verifier = rfc3161_client.VerifierBuilder(roots=list(roots)).build()
        verifier.verify_message(response, root_hash)
        imprint = response.tst_info.message_imprint
        algorithm, message = imprint.hash_algorithm.dotted_string, imprint.message
        time = response.tst_info.gen_time
    except Exception:
        # Any exception: the token is untrusted, and parsing its certificates raises types
        # that share no base class.
        raise InvalidProofError("the rfc3161 token is not valid") from None
    # The library also accepts SHA-384 and SHA-512, which the proof format does not.
    digest = hashlib.sha256(root_hash).digest()
    if algorithm != _SHA256_OID or not hmac.compare_digest(message, digest):
        raise InvalidProofError("the rfc3161 token does not use sha256")
    return time
