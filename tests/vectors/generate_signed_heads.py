# SPDX-License-Identifier: AGPL-3.0-or-later
"""Generate signed_heads.json without the seal package: liboqs, hashlib and blake3 only.

The message, the log_id, the Merkle tree and the proofs are rebuilt here from the format
described in docs/ARCHITECTURE.md: if seal and this script agree, a mistake would have
to be made twice. SLH-DSA signatures are randomized, so running the script again gives
other signatures, all valid: the frozen file is the reference, not the script. The
private keys are discarded. Run it from the repository root, with liboqs installed:

    uv run python tests/vectors/generate_signed_heads.py tests/vectors/signed_heads.json
"""

import hashlib
import json
import sys
from pathlib import Path
from typing import Any

import blake3
import oqs

ALG = "slh-dsa-sha2-128s"
OQS_NAME = "SLH_DSA_PURE_SHA2_128S"
CONTEXT = b"seal-tree-head-v1"
SALT = bytes(range(32))
TIMESTAMP = "2026-12-12T09:30:00Z"


def canonical(value: object) -> str:
    """RFC 8785 for what these vectors hold: ASCII strings and small integers."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def log_id(public_key: bytes) -> bytes:
    return hashlib.sha256(ALG.encode() + b"\0" + public_key).digest()


def message(public_key: bytes, head: dict[str, Any]) -> bytes:
    signed = {"format": "seal-tree-head", "version": 1, "alg": ALG}
    signed["log_id"] = log_id(public_key).hex()
    return canonical({**signed, **head}).encode()


def sign(secret_key: bytes, data: bytes, context: bytes = CONTEXT) -> bytes:
    with oqs.Signature(OQS_NAME, secret_key) as signer:
        if context:
            return bytes(signer.sign_with_ctx_str(data, context))
        return bytes(signer.sign(data))


def new_key() -> tuple[bytes, bytes]:
    with oqs.Signature(OQS_NAME) as signer:
        public_key = bytes(signer.generate_keypair())
        return public_key, bytes(signer.export_secret_key())


def leaf(data: bytes) -> bytes:
    return hashlib.sha256(b"\x00" + data).digest()


def node(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left + right).digest()


def file_leaf(content: bytes) -> tuple[dict[str, Any], bytes]:
    """Digests of salt || content, and the leaf hash of sha256 || blake3."""
    sha256 = hashlib.sha256(SALT + content).digest()
    blake = blake3.blake3(SALT + content).digest()
    digests = {"sha256": sha256.hex(), "blake3": blake.hex()}
    return digests, leaf(sha256 + blake)


def head_cases(public_key: bytes, secret_key: bytes) -> list[dict[str, Any]]:
    heads = [
        {"tree_size": 1, "root_hash": "00" * 32, "timestamp": TIMESTAMP},
        {"tree_size": 1000, "root_hash": bytes(range(32)).hex(), "timestamp": TIMESTAMP},
        {"tree_size": 2**53 - 1, "root_hash": "ff" * 32, "timestamp": "9999-12-31T23:59:59Z"},
    ]
    return [
        {
            "tree_head": head,
            "message": message(public_key, head).decode(),
            "signature": sign(secret_key, message(public_key, head)).hex(),
        }
        for head in heads
    ]


def invalid_cases(valid: dict[str, Any], keys: dict[str, bytes]) -> list[dict[str, Any]]:
    head, signature = valid["tree_head"], valid["signature"]
    public_key, secret_key, other_secret = keys["public"], keys["secret"], keys["other"]
    flipped_first = f"{int(signature[0], 16) ^ 1:x}" + signature[1:]
    flipped_last = signature[:-1] + f"{int(signature[-1], 16) ^ 1:x}"
    cases = [
        ("tree_size changed", {**head, "tree_size": head["tree_size"] + 1}, signature),
        ("root_hash changed", {**head, "root_hash": "01" + head["root_hash"][2:]}, signature),
        ("timestamp changed", {**head, "timestamp": "2026-12-12T09:30:01Z"}, signature),
        ("a bit of the first byte of the signature flipped", head, flipped_first),
        ("a bit of the last byte of the signature flipped", head, flipped_last),
        (
            "signed without the context",
            head,
            sign(secret_key, message(public_key, head), b"").hex(),
        ),
        (
            "signed with another context",
            head,
            sign(secret_key, message(public_key, head), b"seal-other-use").hex(),
        ),
        ("signed by another key", head, sign(other_secret, message(public_key, head)).hex()),
        (
            "signed message names another log",
            head,
            sign(secret_key, message(keys["other_public"], head)).hex(),
        ),
    ]
    return [
        {"reason": reason, "tree_head": head, "signature": signature}
        for reason, head, signature in cases
    ]


def proof(public_key: bytes, secret_key: bytes, head_changes: dict[str, Any]) -> str:
    """A signed proof of "hello world", entry 1 of a log of three files."""
    contents = [b"one", b"hello world", b"three"]
    digests, leaves = zip(*(file_leaf(content) for content in contents), strict=True)
    root = node(node(leaves[0], leaves[1]), leaves[2])
    head = {"tree_size": 3, "root_hash": root.hex(), "timestamp": TIMESTAMP}
    signature = sign(secret_key, message(public_key, head)).hex()
    signed_head = {**head, **head_changes, "signature": {"alg": ALG, "value": signature}}
    return canonical(
        {
            "format": "seal-proof",
            "version": 1,
            "subject": {
                "filename": "piece-12.pdf",
                "size": len(contents[1]),
                "salt": SALT.hex(),
                "digests": digests[1],
            },
            "log": {
                "log_id": log_id(public_key).hex(),
                "leaf_index": 1,
                "leaf_hash": leaves[1].hex(),
                "inclusion_path": [leaves[0].hex(), leaves[2].hex()],
                "tree_head": signed_head,
            },
        }
    )


def main(target: Path) -> None:
    public_key, secret_key = new_key()
    other_public, other_secret = new_key()
    keys = {"public": public_key, "secret": secret_key, "other": other_secret}
    keys["other_public"] = other_public
    valid = head_cases(public_key, secret_key)
    vectors = {
        "description": (
            "Tree heads signed with SLH-DSA-SHA2-128s (FIPS 205, pure, context string "
            "'seal-tree-head-v1'). message is the RFC 8785 text that is signed: format, "
            "version, alg, log_id, tree_size, root_hash, timestamp. log_id is "
            "SHA-256(alg || 0x00 || public_key). Signatures are randomized: an "
            "implementation can only verify them, not reproduce them. Every invalid case "
            "must be rejected with public_key. Proofs: entry 1 of a log of three files, "
            "content is the file; valid ones verify with public_key alone. Generated by "
            "generate_signed_heads.py with liboqs; no private key was kept."
        ),
        "alg": ALG,
        "context": CONTEXT.decode(),
        "public_key": public_key.hex(),
        "log_id": log_id(public_key).hex(),
        "other_public_key": other_public.hex(),
        "valid": valid,
        "invalid": invalid_cases(valid[1], keys),
        "proofs": [
            {
                "name": "signed proof",
                "content": b"hello world".hex(),
                "error": None,
                "proof": proof(public_key, secret_key, {}),
            },
            {
                "name": "backdated timestamp",
                "content": b"hello world".hex(),
                "error": "invalid_proof",
                "proof": proof(public_key, secret_key, {"timestamp": "2020-01-01T00:00:00Z"}),
            },
            {
                "name": "altered file",
                "content": b"hello worle".hex(),
                "error": "file_mismatch",
                "proof": proof(public_key, secret_key, {}),
            },
        ],
    }
    target.write_text(json.dumps(vectors, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main(Path(sys.argv[1]))
