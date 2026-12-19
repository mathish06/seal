# seal

Seal a file: prove that this exact file existed at a given date and has not changed since, without publishing the file.

> **Status: early development, not audited.** Milestones 1 and 2 of 6 are done. A proof shows that a file matches it, byte for byte, and your local log can show that the file was recorded and that the log was never rewritten since a tree head you kept. To anyone who does not trust your log, it proves **nothing** about who made the file or when: nothing is signed or anchored yet. Do not rely on seal for anything that matters. The name is provisional and the package is not on PyPI.

## What works today

| Capability | Status |
| --- | --- |
| Salted double digest of a file (SHA-256 and BLAKE3), streamed | Done |
| RFC 9162 Merkle tree, inclusion paths and their verification | Done |
| Versioned proof format, canonical JSON (RFC 8785), strict parser | Done |
| `seal file` and `seal verify` command line | Done |
| Local append-only log (SQLite), one tree head per append | Done |
| Consistency proofs (RFC 9162 section 2.1.4), `seal log head` and `seal log check` | Done |
| Post-quantum signed tree heads (SLH-DSA, FIPS 205) | Milestone 3 |
| Anchoring in Bitcoin (OpenTimestamps) and RFC 3161 time-stamping | Milestone 4 |
| HTTP API and a standalone verifier | Milestone 5 |
| Browser demo with client-side hashing | Milestone 6 |

Until milestones 3 and 4 land, a proof is worth what the log behind it is worth to you: it is trusted by whoever trusts that log, and by nobody else. The rest of this document describes the current code; the target design is in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) (in French).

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

Each `seal file` appends the leaf to a local log and publishes a new tree head (size, root, time). The proof records the position of the leaf, its inclusion path and that tree head. The very first entry of a log is a tree of one leaf: its path is empty and its root equals its leaf hash.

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
$ uv run seal file report.txt
Sealed as entry 0 of the log. Keep this proof with the file:
report.txt.seal.json

$ uv run seal file contract.pdf
Sealed as entry 1 of the log. Keep this proof with the file:
contract.pdf.seal.json

$ uv run seal verify contract.pdf --log ~/.local/share/seal/log.db
VALID: the file matches this proof, byte for byte.
Entry 1 of the 2 entries recorded in your log on 2026-12-16T08:33:37Z.
Your log is trusted by you alone: to anyone else, this still proves neither the origin nor the date of the file, until tree heads are signed and anchored.
The log agrees with itself, but a log rewritten as a whole would too: compare it with a tree head you kept elsewhere, using seal log check.
Not authenticated: filename contract.pdf

$ echo "x" >> contract.pdf
$ uv run seal verify contract.pdf --log ~/.local/share/seal/log.db
ALTERED: the file does not match the proof
```

`seal verify FILE [PROOF]` reads `FILE.seal.json` when no proof path is given. `seal file FILE -o PROOF` writes the proof elsewhere. Without `--log`, `seal verify` only accepts a proof from a tree of one leaf, and states that nothing authenticates its timestamp; a proof from a larger log is refused with a hint, because nothing in the proof vouches for its tree size.

| Exit code | Meaning |
| --- | --- |
| 0 | Sealed, the file matches the proof, or the log only grew |
| 1 | The file does not match the proof, or the log was rewritten |
| 2 | No verdict: unreadable file or log, invalid or unsupported proof, refused overwrite, closed output, internal error |

**Keep the proof file private and do not lose it.** It holds the salt. Without the salt the file can never be verified again, and with it anyone can test guesses against the digests. `seal file` creates the proof readable by its owner only and never overwrites an existing proof. On a Windows mount under WSL (`/mnt/c/...`) Linux permissions are not applied; there the proof is only protected by the Windows permissions of its folder.

## The log

The log is a SQLite file: `--log PATH`, else `$SEAL_LOG`, else `$XDG_DATA_HOME/seal/log.db` (`~/.local/share/seal/log.db` by default). It holds leaf hashes and tree heads, never a salt or a file.

```console
$ uv run seal log head
tree_size: 2
root_hash: 94131c720c8ec2e486d0f1b65424c51f4e2e80b31c6b9301bab9c0706886c4d6
timestamp: 2026-12-16T08:33:37Z
Keep this tree head somewhere the log cannot reach: with it, `seal log check` proves later that the log was not rewritten.

$ uv run seal log check 2 94131c720c8ec2e486d0f1b65424c51f4e2e80b31c6b9301bab9c0706886c4d6
CONSISTENT: the log of 5 entries only grew since the tree head of 2 entries you kept (latest head 2026-12-16T08:34:09Z).
Log: /home/you/.local/share/seal/log.db
```

`seal log head` audits the whole log before showing its latest head, so that you never keep a head the log does not back. `seal log check SIZE ROOT` builds a consistency proof from the kept tree head to the latest one and verifies it (RFC 9162 section 2.1.4). If any of the first SIZE entries was changed, removed or reordered, or if the log was replaced, the old root cannot be rebuilt and the command exits with 1. It also recomputes every stored tree head from the leaves in one pass, checks that their times never go backwards, and that no leaf is missing or extra.

`seal verify --log` does not trust a stored tree head as such: it first audits the whole log the same way (every head recomputed, sizes 1 to n all present, times in order, no leaf missing or extra) and exits with 1 if the log contradicts itself. A log rewritten as a whole, heads included, agrees with itself: only `seal log check` against a head kept elsewhere catches it, and `verify` says so.

What protects the log, and what does not:

- SQLite triggers refuse `UPDATE`, `DELETE`, gaps in the leaf indices and tree heads older than the previous one. Every open compares the tables and triggers of the file with the expected schema (statistics tables that SQLite adds by itself are ignored): a log whose safeguards were dropped or weakened is reported as tampered with (exit 1), and a file that is not a seal log is refused without being changed. Commands that only read never change the log: their connection is query-only, and they read one consistent state even while another process appends. The one write they allow is SQLite rolling back the journal of an append interrupted by a crash, which restores the log as it was. A log switched to WAL mode is refused. `seal file` audits the whole log the same way before appending, so it never extends a log that contradicts itself (exit 1, nothing sealed), and reads back the tree head it wrote.
- The triggers stop mistakes, not the owner of the file, who can rewrite leaves and heads and put the triggers back. Such a rewrite is only detected against a tree head kept outside the log. Signed tree heads (milestone 3) and anchoring (milestone 4) will make such heads verifiable by others.
- Times are not part of the tree. A time moved without breaking the order of the heads cannot be detected until heads are signed.
- Whoever can write to the folder of the log can also leave a rollback journal there, which the next command will apply. The default folder is private (0700), and a kept tree head still catches the result.
- If writing the proof fails after the file was added to the log (disk full, a proof created at the same moment), the log keeps an entry whose salt is lost. It is harmless for the integrity of the log, but that entry can never be verified.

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

**What verification checks:** the file's SHA-256 digest, BLAKE3 digest and size against the proof; the leaf hash against those digests; the inclusion path from the leaf to the root; with `--log`, that the tree head of the proof is the one stored in the log. Digests and hashes are compared with `hmac.compare_digest`. Verification fails by raising an exception, never by returning a value that could be ignored.

**Fields that are not authenticated:**

| Field | Why |
| --- | --- |
| `filename` | Not part of any hash. A hint for humans, and it will stay one. |
| `timestamp` | Not part of any hash. With `--log`, it must equal the one your log stored for that tree head: trusted by you, not by others. It becomes meaningful to others when tree heads are signed (milestone 3) and anchored (milestone 4). |
| `tree_size` | RFC 9162 inclusion paths do not bind the tree size: several sizes can share a path. Without `--log`, only `tree_size == 1` and `leaf_index == 0` are accepted. With `--log`, the tree head of the proof must be exactly the one stored in the log for that size. A signed tree head will vouch for it to anyone. |

The test suite flips every bit of a proof file and checks that verification fails, except in `filename` and `timestamp`.

**Assumptions:** SHA-256 and BLAKE3 are not broken at the same time; the machine that hashes the file is not compromised; with `--log`, you trust the log file you point to. **Out of scope:** whether the content is true or original, who wrote it, and anything that happened to the file before it was sealed.

**Post-quantum note:** hash functions are only weakened, not broken, by known quantum algorithms. The signature planned for milestone 3, SLH-DSA, relies only on hash functions, unlike RSA and elliptic-curve signatures.

## Implementation notes

- `seal.core` performs no I/O and imports no other part of the package; a test enforces it. All file access is in `cli.py`.
- Files are hashed in 1 MiB chunks, so memory use does not depend on file size.
- Proof files are written atomically: written to a temporary file in the same directory, flushed and `fsync`ed, then published with `os.link`, which fails if the target exists. A crash leaves either a complete proof or none. `os.replace` is not used for this because it would silently overwrite a proof created in the meantime.
- Text taken from a proof is escaped before it is printed, so a crafted file name cannot send control sequences to the terminal.
- Rich tracebacks are disabled because they can print local variables, the salt among them.
- Each append to the log stores the leaf and the new tree head in one `BEGIN IMMEDIATE` transaction: after a crash both exist or neither does, and two concurrent writers cannot take the same index. The time is read once the lock is held, so heads never go back in time. The tests kill a process in the middle of an append and run concurrent writers.
- Every command that uses the log (`seal file`, `seal verify --log`, `seal log head`, `seal log check`) audits the whole log first. This is linear in its size: about one second per 100,000 entries. `seal file` holds the write lock during its audit, so with millions of entries a second writer may give up after its 30-second wait (exit 2). Simple to audit and fine for a local log; a server will cache subtrees.

## Development

```bash
uv sync --locked
uv run pytest                   # unit, property-based (hypothesis) and test-vector tests
uv run ruff check . && uv run ruff format --check .
uv run mypy --strict src
uv run bandit -r src
```

CI runs the same checks, plus `semgrep --config p/python`. Actions are pinned by commit hash and dependencies by `uv.lock`.

The vectors in `tests/vectors/` (`digests.json`, `merkle.json`, `proofs_valid.json`, `proofs_invalid.json`) were generated without the `seal` package, so they act as an independent reference. The Merkle vectors use the Certificate Transparency reference data, and the consistency proofs include its published reference proofs. `tests/vectors/generate_consistency.py`, a second implementation that does not import seal, regenerates the consistency vectors.

## License

The `seal` package is licensed under [AGPL-3.0-or-later](LICENSE). The standalone verifier in `verifier/` (not written yet) will be licensed under Apache-2.0, so that anyone can embed proof verification. External contributions will require a contributor license agreement.

## References

- [RFC 9162](https://www.rfc-editor.org/rfc/rfc9162): Certificate Transparency version 2.0 (Merkle tree, inclusion and consistency proofs)
- [RFC 8785](https://www.rfc-editor.org/rfc/rfc8785): JSON Canonicalization Scheme
- [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final): Stateless Hash-Based Digital Signature Standard (SLH-DSA)
- [BLAKE3](https://github.com/BLAKE3-team/BLAKE3-specs)
- [OpenTimestamps](https://opentimestamps.org/) and [RFC 3161](https://www.rfc-editor.org/rfc/rfc3161) (Time-Stamp Protocol)
