# SPDX-License-Identifier: AGPL-3.0-or-later
"""Shared fixtures: a private log per test, and one valid proof as a Proof and as JSON."""

from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from seal.core.digests import hash_chunks
from seal.core.merkle import leaf_hash
from seal.core.proof import LogEntry, Proof, Subject, TreeHead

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
