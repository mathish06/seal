# seal

Seal a file: prove that this exact file existed at a given date and has not changed since, without publishing the file.

> **Status: early development, not audited.** Milestone 1 of 6 is done. Today a proof only shows that a file matches the proof, byte for byte. It does **not** prove who made the file or when: nothing is signed or anchored yet, so anyone can produce a valid proof for any file at any time. Do not rely on seal for anything that matters. The name is provisional and the package is not on PyPI.

## What works today

| Capability | Status |
| --- | --- |
| Salted double digest of a file (SHA-256 and BLAKE3), streamed | Done |
| RFC 9162 Merkle tree, inclusion paths and their verification | Done |
| Versioned proof format, canonical JSON (RFC 8785), strict parser | Done |
| `seal file` and `seal verify` command line | Done |
| Append-only log with consistency proofs | Milestone 2 |
| Post-quantum signed tree heads (SLH-DSA, FIPS 205) | Milestone 3 |
| Anchoring in Bitcoin (OpenTimestamps) and RFC 3161 time-stamping | Milestone 4 |
| HTTP API and a standalone verifier | Milestone 5 |
| Browser demo with client-side hashing | Milestone 6 |

Until milestones 2 to 4 land, a proof states integrity against itself and nothing more. The rest of this document describes the current code; the target design is in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) (in French).

## How a proof is built

```
salt      = 32 random bytes (secrets.token_bytes), one per file
sha256    = SHA-256(salt || file)
blake3    = BLAKE3(salt || file)                       # 32-byte output
leaf_hash = SHA-256(0x00 || sha256 || blake3)          # RFC 9162 leaf
root_hash = Merkle tree hash over the leaves           # nodes: SHA-256(0x01 || left || right)
```

- **Two hash families.** Verification requires both digests to match. Forging a file means finding a simultaneous collision in SHA-256 and BLAKE3.
- **Salt.** The digests can be shown without revealing the file. Without a salt, a short or predictable file (a name, an amount, "yes") could be recovered by hashing guesses. The salt has a fixed length, so bytes cannot move between salt and content without changing the digests.
- **Domain separation.** Leaves and internal nodes are hashed with different prefixes (`0x00` and `0x01`), as RFC 9162 requires. Without them, the two children of a node could be passed off as the data of a leaf.
- **Tree shape.** The tree follows RFC 9162 section 2.1: a tree of *n* leaves splits at the largest power of two strictly smaller than *n*. The implementation reproduces the Certificate Transparency reference roots and inclusion paths.

In milestone 1 each file is sealed in its own tree of one leaf, so `tree_size` is 1, `leaf_index` is 0, `inclusion_path` is empty and `root_hash` equals `leaf_hash`. Larger trees are exercised by the tests and test vectors and will be used once the log exists.

## Install

Requires Python 3.12 and [uv](https://docs.astral.sh/uv/).

```bash
git clone https://github.com/mathish06/seal.git
cd seal
uv sync --locked
uv run seal --help
```

## Usage

```console
$ uv run seal file contract.pdf
Sealed. Keep this proof with the file: contract.pdf.seal.json

$ uv run seal verify contract.pdf
VALID: the file matches this proof, byte for byte.
This proof guarantees neither the origin nor the date of the file: it is not signed or anchored yet, so anyone could have created it at any time.
Not authenticated: filename contract.pdf, timestamp 2026-12-14T09:01:30+00:00

$ echo "x" >> contract.pdf
$ uv run seal verify contract.pdf
ALTERED: the file does not match the proof
```

`seal verify FILE [PROOF]` reads `FILE.seal.json` when no proof path is given. `seal file FILE -o PROOF` writes the proof elsewhere.

| Exit code | Meaning |
| --- | --- |
| 0 | Sealed, or the file matches the proof |
| 1 | The file does not match the proof |
| 2 | No verdict: unreadable file, invalid or unsupported proof, refused overwrite, closed output, internal error |

**Keep the proof file private and do not lose it.** It holds the salt. Without the salt the file can never be verified again, and with it anyone can test guesses against the digests. `seal file` creates the proof readable by its owner only and never overwrites an existing proof. On a Windows mount under WSL (`/mnt/c/...`) Linux permissions are not applied; there the proof is only protected by the Windows permissions of its folder.

## Proof format (version 1)

```json
{
  "format": "seal-proof",
  "version": 1,
  "subject": {
    "filename": "contract.pdf",
    "size": 24,
    "salt": "<64 hex digits>",
    "digests": {
      "sha256": "5c1a0359490539a3f4a655f1ae2f7e7c75d406261d4fd0c6fa976b6f74824fb6",
      "blake3": "aebab59ed555cc37d89770b12844335ca16259354d1b73d839ea78bcc94636cf"
    }
  },
  "log": {
    "leaf_index": 0,
    "leaf_hash": "a2189d4a24c30e238f36c5a4bd4c04fca3fef1965afa5d803a1bb9c02ee983e1",
    "inclusion_path": [],
    "tree_head": {
      "tree_size": 1,
      "root_hash": "a2189d4a24c30e238f36c5a4bd4c04fca3fef1965afa5d803a1bb9c02ee983e1",
      "timestamp": "2026-12-14T09:01:30Z"
    }
  }
}
```

A proof is treated as untrusted input. Seal writes it as canonical JSON (RFC 8785) and reads any valid JSON layout and key order, but rejects:

- unknown or duplicate keys, and the fields of later milestones (`signature`, `log_id`, `anchors`): a field that cannot be checked yet is refused rather than ignored;
- byte strings that are not exactly 64 lowercase hex digits;
- timestamps not in the form `YYYY-MM-DDTHH:MM:SSZ` (UTC, whole seconds);
- integers outside 0 to 2^53 − 1, with a fraction or exponent, or written `-0`;
- inclusion paths longer than 64 elements, and proof files larger than 256 KiB;
- file names that are empty, longer than 255 characters, `.`, `..`, or contain `/`, `\` or NUL;
- a `version` other than 1, checked before anything else.

## Security model

**What verification checks:** the file's SHA-256 digest, BLAKE3 digest and size against the proof; the leaf hash against those digests; the inclusion path from the leaf to the root. Digests and hashes are compared with `hmac.compare_digest`. Verification fails by raising an exception, never by returning a value that could be ignored.

**Fields that are not authenticated:**

| Field | Why |
| --- | --- |
| `filename` | Not part of any hash. A hint for humans, and it will stay one. |
| `timestamp` | Not part of any hash. It becomes meaningful when tree heads are signed (milestone 3) and anchored (milestone 4). |
| `tree_size` | RFC 9162 inclusion paths do not bind the tree size: several sizes can share a path. Milestone 1 therefore accepts only `tree_size == 1` and `leaf_index == 0`. A signed tree head will vouch for it. |

The test suite flips every bit of a proof file and checks that verification fails, except in `filename` and `timestamp`.

**Assumptions:** SHA-256 and BLAKE3 are not broken at the same time; the machine that hashes the file is not compromised. **Out of scope:** whether the content is true or original, who wrote it, and anything that happened to the file before it was sealed.

**Post-quantum note:** hash functions are only weakened, not broken, by known quantum algorithms. The signature planned for milestone 3, SLH-DSA, relies only on hash functions, unlike RSA and elliptic-curve signatures.

## Implementation notes

- `seal.core` performs no I/O and imports no other part of the package; a test enforces it. All file access is in `cli.py`.
- Files are hashed in 1 MiB chunks, so memory use does not depend on file size.
- Proof files are written atomically: written to a temporary file in the same directory, flushed and `fsync`ed, then published with `os.link`, which fails if the target exists. A crash leaves either a complete proof or none. `os.replace` is not used for this because it would silently overwrite a proof created in the meantime.
- Text taken from a proof is escaped before it is printed, so a crafted file name cannot send control sequences to the terminal.
- Rich tracebacks are disabled because they can print local variables, the salt among them.

## Development

```bash
uv sync --locked
uv run pytest                   # unit, property-based (hypothesis) and test-vector tests
uv run ruff check . && uv run ruff format --check .
uv run mypy --strict src
uv run bandit -r src
```

CI runs the same checks, plus `semgrep --config p/python`. Actions are pinned by commit hash and dependencies by `uv.lock`.

The vectors in `tests/vectors/` (`digests.json`, `merkle.json`, `proofs_valid.json`, `proofs_invalid.json`) were generated without the `seal` package, so they act as an independent reference. The Merkle vectors use the Certificate Transparency reference data.

## License

The `seal` package is licensed under [AGPL-3.0-or-later](LICENSE). The standalone verifier in `verifier/` (not written yet) will be licensed under Apache-2.0, so that anyone can embed proof verification. External contributions will require a contributor license agreement.

## References

- [RFC 9162](https://www.rfc-editor.org/rfc/rfc9162): Certificate Transparency version 2.0 (Merkle tree, inclusion and consistency proofs)
- [RFC 8785](https://www.rfc-editor.org/rfc/rfc8785): JSON Canonicalization Scheme
- [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final): Stateless Hash-Based Digital Signature Standard (SLH-DSA)
- [BLAKE3](https://github.com/BLAKE3-team/BLAKE3-specs)
- [OpenTimestamps](https://opentimestamps.org/) and [RFC 3161](https://www.rfc-editor.org/rfc/rfc3161) (Time-Stamp Protocol)
