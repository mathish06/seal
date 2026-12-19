# SPDX-License-Identifier: AGPL-3.0-or-later
"""Shared fixtures: a private log per test, one valid proof as a Proof and as JSON, and
a fast Ed25519 signer for the tests that do not need SLH-DSA itself."""

import sqlite3
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from seal.core.digests import hash_chunks
from seal.core.merkle import leaf_hash
from seal.core.proof import SIGNATURE_ALGORITHMS, LogEntry, Proof, Subject, TreeHead
from seal.core.signature import PublicKey, TrustedKey
from seal.log.store import _SCHEMA

SALT = bytes(range(32))
CONTENT = b"hello world"


@pytest.fixture(autouse=True)
def private_log(tmp_path_factory: pytest.TempPathFactory, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Every test gets its own log: none ever touches the log of the person running them.

    It lives outside tmp_path, which some tests expect to hold only what they wrote.
    """
    home = tmp_path_factory.mktemp("seal-home")
    path = home / "log" / "log.db"
    monkeypatch.setenv("SEAL_LOG", str(path))
    monkeypatch.setenv("XDG_DATA_HOME", str(home / "xdg"))
    return path


@pytest.fixture
def proof() -> Proof:
    digests = hash_chunks(SALT, [CONTENT])
    leaf = leaf_hash(digests.leaf_data())
    head = TreeHead(
        tree_size=1, root_hash=leaf, timestamp=datetime(2026, 12, 12, 9, 30, tzinfo=UTC)
    )
    return Proof(
        subject=Subject(filename="piece-12.pdf", salt=SALT, digests=digests),
        log=LogEntry(leaf_index=0, leaf_hash=leaf, inclusion_path=(), tree_head=head),
    )


@pytest.fixture
def document(proof: Proof) -> dict[str, Any]:
    """The same proof written by hand, independently of encode_proof."""
    return {
        "format": "seal-proof",
        "version": 1,
        "subject": {
            "filename": "piece-12.pdf",
            "size": 11,
            "salt": SALT.hex(),
            "digests": {
                "sha256": proof.subject.digests.sha256.hex(),
                "blake3": proof.subject.digests.blake3.hex(),
            },
        },
        "log": {
            "leaf_index": 0,
            "leaf_hash": proof.log.leaf_hash.hex(),
            "inclusion_path": [],
            "tree_head": {
                "tree_size": 1,
                "root_hash": proof.log.tree_head.root_hash.hex(),
                "timestamp": "2026-12-12T09:30:00Z",
            },
        },
    }


_GUARDS = (
    "leaves_without_gaps",
    "heads_follow_leaves",
    "heads_never_go_back_in_time",
    "leaves_are_final_update",
    "leaves_are_final_delete",
    "heads_are_final_update",
    "heads_are_final_delete",
)


type Tamper = Callable[..., None]


def _tamper(path: Path, *statements: tuple[str, tuple[object, ...]]) -> None:
    """Rewrite a log the way its owner could: drop the triggers, edit, put them back.

    Putting them back matters: a careful forger leaves a log that looks untouched.
    """
    with sqlite3.connect(path, isolation_level=None) as db:
        for name in _GUARDS:
            db.execute(f"DROP TRIGGER {name}")
        for sql, parameters in statements:
            db.execute(sql, parameters)
        db.executescript(_SCHEMA)
    db.close()


@pytest.fixture
def tamper() -> Tamper:
    """tamper(path, (sql, parameters), ...): edit a log as its owner could, then hide it."""
    return _tamper


# Ed25519 signs in microseconds, SLH-DSA in a third of a second: tests that are about
# what is signed, not how, use it. Seal itself never accepts it (see the ed25519 fixture).
ED25519 = "ed25519"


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


@pytest.fixture
def ed25519(monkeypatch: pytest.MonkeyPatch) -> None:
    """Let the core accept Ed25519 during one test, with its 32-byte keys and 64-byte
    signatures. Outside such a test it is an unknown algorithm."""
    monkeypatch.setitem(SIGNATURE_ALGORITHMS, ED25519, (32, 64))


@pytest.fixture
def signer(ed25519: None) -> Ed25519Signer:
    return Ed25519Signer(bytes(32))


@pytest.fixture
def other_signer(ed25519: None) -> Ed25519Signer:
    return Ed25519Signer(bytes([1]) * 32)


@pytest.fixture
def trust() -> Callable[[Ed25519Signer], TrustedKey]:
    """trust(signer): the key of that signer, as a verifier who trusts it holds it."""
    return lambda signer: TrustedKey(key=signer.public_key, verify=verify_ed25519)
