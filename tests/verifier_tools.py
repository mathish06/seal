# SPDX-License-Identifier: AGPL-3.0-or-later
"""Run the standalone verifier in process, and build the files it reads.

The tests may import seal to build proofs; the verifier under test never does.
"""

import json
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from seal.core.codec import encode_proof, encode_public_key
from seal.core.digests import hash_chunks
from seal.core.merkle import inclusion_path, leaf_hash, merkle_root
from seal.core.proof import LogEntry, Proof, Subject, TreeHead
from seal.core.signature import PublicKey, sign_head
from seal.signers.slh_dsa import ALG, SlhDsaSigner
from sealverify.cli import main

VECTORS = Path(__file__).parent / "vectors"
SALT = bytes(range(32))


def load(name: str) -> dict[str, Any]:
    document: dict[str, Any] = json.loads((VECTORS / name).read_text(encoding="utf-8"))
    return document


@dataclass(frozen=True)
class Verdict:
    code: int
    out: str
    err: str


@dataclass
class Verifier:
    directory: Path
    capsys: pytest.CaptureFixture[str]

    def run(self, *arguments: str) -> Verdict:
        self.capsys.readouterr()
        code = main(list(arguments))
        captured = self.capsys.readouterr()
        return Verdict(code, captured.out, captured.err)

    def check(self, content: bytes, proof: bytes, key: bytes | None = None, *extra: str) -> Verdict:
        """Write the file, its proof and the key, then verify them."""
        (self.directory / "document").write_bytes(content)
        (self.directory / "document.seal.json").write_bytes(proof)
        options = list(extra)
        if key is not None:
            (self.directory / "log.pub").write_bytes(key)
            options += ["--key", str(self.directory / "log.pub")]
        return self.run(str(self.directory / "document"), *options)


def key_file(public_key_hex: str) -> bytes:
    return encode_public_key(PublicKey(alg=ALG, key=bytes.fromhex(public_key_hex)))


def signed_proof(content: bytes, signer: SlhDsaSigner, index: int, size: int) -> Proof:
    """The proof of `content` at `index` of a log of `size` entries, its head signed."""
    digests = hash_chunks(SALT, [content])
    leaves = [leaf_hash(number.to_bytes(8, "big")) for number in range(size)]
    leaves[index] = leaf_hash(digests.leaf_data())
    moment = datetime(2026, 12, 12, 9, 30, tzinfo=UTC)
    head = sign_head(signer, TreeHead(size, merkle_root(leaves), moment))
    path = inclusion_path(leaves, index)
    entry = LogEntry(index, leaves[index], path, head, signer.public_key.log_id)
    return Proof(subject=Subject("piece.pdf", SALT, digests), log=entry)


def as_document(proof: Proof) -> dict[str, Any]:
    document: dict[str, Any] = json.loads(encode_proof(proof))
    return document
