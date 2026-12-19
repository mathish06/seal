# SPDX-License-Identifier: AGPL-3.0-or-later
"""Ed25519 keys for tests: microseconds to sign, where SLH-DSA takes a third of a second.

Tests that are about what is signed, not how, use them. Seal itself never accepts
Ed25519: a test allows it with the ed25519 fixture of conftest, a subprocess with
allow_ed25519(). SLH-DSA has tests of its own (test_slh_dsa.py, test_cli*.py).
"""

from dataclasses import dataclass
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from seal.core.proof import SIGNATURE_ALGORITHMS
from seal.core.signature import PublicKey

ED25519 = "ed25519"
ED25519_SIZES = (32, 64)  # public key, signature


@dataclass(frozen=True, slots=True)
class Ed25519Signer:
    """A Signer for tests. The seed is fixed, so that signatures are reproducible."""

    seed: bytes

    @property
    def public_key(self) -> PublicKey:
        private = Ed25519PrivateKey.from_private_bytes(self.seed)
        return PublicKey(alg=ED25519, key=private.public_key().public_bytes_raw())

    def sign(self, message: bytes) -> bytes:
        return Ed25519PrivateKey.from_private_bytes(self.seed).sign(message)


def verify_ed25519(key: PublicKey, message: bytes, signature: bytes) -> bool:
    try:
        Ed25519PublicKey.from_public_bytes(key.key).verify(signature, message)
    except InvalidSignature:
        return False
    return True


@dataclass(frozen=True, slots=True)
class MemoryKeys:
    """LogKeys for tests: one Ed25519 key, held in memory, for every log that uses it."""

    seed: bytes = bytes(32)

    def verify(self, key: PublicKey, message: bytes, signature: bytes) -> bool:
        return key.alg == ED25519 and verify_ed25519(key, message, signature)

    def create_signer(self) -> Ed25519Signer:
        return Ed25519Signer(self.seed)

    def load_signer(self) -> Ed25519Signer:
        return Ed25519Signer(self.seed)


KEYS = MemoryKeys()
OTHER_KEYS = MemoryKeys(bytes([1]) * 32)


def allow_ed25519() -> None:
    """In a subprocess, what the ed25519 fixture does in a test."""
    SIGNATURE_ALGORITHMS[ED25519] = ED25519_SIZES


# Prepended to the scripts that tests run in a subprocess, so that they can use KEYS.
SUBPROCESS_PRELUDE = (
    f"import sys; sys.path.insert(0, {str(Path(__file__).parent)!r})\n"
    "from fake_keys import KEYS, allow_ed25519; allow_ed25519()\n"
)
