# seal

Seal a file: prove that this exact file existed at a given date and has not changed since, without publishing the file.

> **Status: early development, not audited.** Milestones 1 to 3 of 6 are done. A proof shows that a file matches it, byte for byte, and its tree head is signed by the key of the log (SLH-DSA, post-quantum): anyone who has the public key of the log can check the proof offline, its date included. But that date is only what the holder of the private key says: nothing is anchored yet, so the holder of the key could have signed any date. Do not rely on seal for anything that matters. The name is provisional and the package is not on PyPI.

## What works today

| Capability | Status |
| --- | --- |
| Salted double digest of a file (SHA-256 and BLAKE3), streamed | Done |
| RFC 9162 Merkle tree, inclusion paths and their verification | Done |
| Versioned proof format, canonical JSON (RFC 8785), strict parser | Done |
| `seal file` and `seal verify` command line | Done |
| Local append-only log (SQLite), one tree head per append | Done |
| Consistency proofs (RFC 9162 section 2.1.4), `seal log head` and `seal log check` | Done |
| Post-quantum signed tree heads (SLH-DSA, FIPS 205), `seal verify --key`, `seal log key` | Done |
| Anchoring in Bitcoin (OpenTimestamps) and RFC 3161 time-stamping | Milestone 4 |
| HTTP API and a standalone verifier | Milestone 5 |
| Browser demo with client-side hashing | Milestone 6 |

Until milestone 4 lands, a proof is worth what the key of its log is worth to you: it is trusted by whoever trusts the holder of that key, and by nobody else. The rest of this document describes the current code; the target design is in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) (in French).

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

Each `seal file` appends the leaf to a local log and publishes a new tree head (size, root, time), signed by the key of the log:

```
log_id    = SHA-256("slh-dsa-sha2-128s" || 0x00 || public_key)
message   = RFC 8785 JSON of {"format": "seal-tree-head", "version": 1, "alg", "log_id",
                              "tree_size", "root_hash", "timestamp"}
signature = SLH-DSA-SHA2-128s(private_key, message, context "seal-tree-head-v1")   # FIPS 205
```

The proof records the position of the leaf, its inclusion path, that tree head with its signature, and the `log_id`. The very first entry of a log is a tree of one leaf: its path is empty and its root equals its leaf hash.

- **What the signature covers.** Size, root and time of the tree head: a signed head vouches for the size of the log, which an inclusion path alone does not bind, and dates the entry. The format name and the FIPS 205 context string keep a signature from being valid for anything else, and the `log_id` from being valid for another log.
- **Why SLH-DSA.** It relies on hash functions only, which quantum computers are not known to break, unlike RSA and elliptic curves. The price is size: a 7856-byte signature per proof, and about a third of a second to sign. Signing is randomized, and each signature is checked before it is used.

## Install

Requires Python 3.12 and [uv](https://docs.astral.sh/uv/).

```bash
git clone https://github.com/mathish06/seal.git
cd seal
uv sync --locked
scripts/install-liboqs.sh   # builds liboqs into ~/_oqs: needs git and a C compiler
uv run seal --help
```

SLH-DSA comes from [liboqs](https://openquantumsafe.org/), a C library that `scripts/install-liboqs.sh` builds at a pinned commit (version 0.17.0, SLH-DSA only), into `$OQS_INSTALL_PATH` or `~/_oqs`. Seal looks for it before loading `liboqs-python`, which would otherwise download and build it by itself, and refuses another version.

## Usage

```console
$ uv run seal file report.txt
Sealed as entry 0 of the log. Keep this proof with the file:
report.txt.seal.json

$ uv run seal file contract.pdf
Sealed as entry 1 of the log. Keep this proof with the file:
contract.pdf.seal.json

$ uv run seal verify contract.pdf
VALID: the file matches this proof, byte for byte.
Entry 1 of the 2 entries signed by the log 004c8fd6dc172f997e422d66d7c1bf7ee1ce6254ab49b917b9868e975878c4b7 on 2026-12-19T17:30:29Z.
The date is authenticated by the key of the log, as far as you trust that key: whoever holds it could sign any date, until tree heads are anchored.
Not authenticated: filename contract.pdf

$ echo "x" >> contract.pdf
$ uv run seal verify contract.pdf
ALTERED: the file does not match the proof
```

`seal verify FILE [PROOF]` reads `FILE.seal.json` when no proof path is given. `seal file FILE -o PROOF` writes the proof elsewhere.

To let someone else verify, give them the file, its proof and the public key of your log, which `seal log key` prints. They need neither your log nor a network connection:

```console
$ uv run seal log key > log.pub
$ uv run seal verify contract.pdf --key log.pub
VALID: the file matches this proof, byte for byte.
Entry 1 of the 2 entries signed by the log 004c8fd6dc172f997e422d66d7c1bf7ee1ce6254ab49b917b9868e975878c4b7 on 2026-12-19T17:30:29Z.
...
```

Without `--key`, `seal verify` uses the key of your own log. A signed proof is never accepted without a key, and `--key` never accepts an unsigned proof: removing the signature is no way around the key. The key must reach the verifier by another way than the proof, for instance published by its owner: a key that came with a forged proof would vouch for it. With `--log`, `seal verify` also checks that your log holds this very tree head, and `--key` must then be the key of that log.

An unsigned proof is refused unless you add `--allow-unsigned`. Seal signs every proof it writes, but anyone can write an unsigned proof for any file, with any date: without that rule, exit code 0 would mean "signature checked" for one proof and "nothing checked" for another, and a script could not tell them apart. With `--allow-unsigned`, `seal verify` checks the file against the proof and says that neither its date nor its origin is proven.

| Exit code | Meaning |
| --- | --- |
| 0 | Sealed, the file matches the proof, or the log only grew |
| 1 | The file does not match the proof, or the log was rewritten |
| 2 | No verdict: unreadable file, log or key, invalid or unsupported proof (a bad signature included), refused overwrite, closed output, internal error |

**Keep the proof file private and do not lose it.** It holds the salt. Without the salt the file can never be verified again, and with it anyone can test guesses against the digests. `seal file` creates the proof readable by its owner only and never overwrites an existing proof. On a Windows mount under WSL (`/mnt/c/...`) Linux permissions are not applied; there the proof is only protected by the Windows permissions of its folder.

## The log

The log is a SQLite file: `--log PATH`, else `$SEAL_LOG`, else `$XDG_DATA_HOME/seal/log.db` (`~/.local/share/seal/log.db` by default). It holds leaf hashes, signed tree heads and its public key, never a salt or a file. Its private key is next to it, in `log.db.key`.

```console
$ uv run seal log head
log_id: 004c8fd6dc172f997e422d66d7c1bf7ee1ce6254ab49b917b9868e975878c4b7
tree_size: 2
root_hash: 94131c720c8ec2e486d0f1b65424c51f4e2e80b31c6b9301bab9c0706886c4d6
timestamp: 2026-12-16T08:33:37Z
Keep this tree head somewhere the log cannot reach: with it, `seal log check` proves later that the log was not rewritten.

$ uv run seal log check 2 94131c720c8ec2e486d0f1b65424c51f4e2e80b31c6b9301bab9c0706886c4d6
CONSISTENT: the log of 5 entries only grew since the tree head of 2 entries you kept (latest head 2026-12-16T08:34:09Z).
Log: /home/you/.local/share/seal/log.db
```

`seal log head` audits the whole log before showing its latest head, so that you never keep a head the log does not back. `seal log check SIZE ROOT` builds a consistency proof from the kept tree head to the latest one and verifies it (RFC 9162 section 2.1.4). If any of the first SIZE entries was changed, removed or reordered, or if the log was replaced, the old root cannot be rebuilt and the command exits with 1. It also recomputes every stored tree head from the leaves in one pass, checks that their times never go backwards, and that no leaf is missing or extra.

`seal verify --log` does not trust a stored tree head as such: it first audits the whole log the same way (every head recomputed, sizes 1 to n all present, times in order, no leaf missing or extra, the latest head and the one of the proof signed by the key of the log) and exits with 1 if the log contradicts itself. `seal log check` checks the signature of every head.

**One key, one log**, as in Certificate Transparency. The log records its public key when it is created, triggers refuse to change it, and seal never writes to a log with another key. Changing keys means starting a new log; a key file left without its log is not reused (`seal file` exits with 2), since a new log under an old key would share its identity. A log created by an earlier version of seal, without signatures, is refused: signing its heads now would date them to now.

**The private key** is a JSON file, `log.db.key`, readable by its owner only (0600). It is written through a temporary file and a hard link, so it is never half written nor replaced; it is read without following links, and refused if it belongs to another user or if other users can access it (POSIX, as ssh does). Seal never prints it. It is not encrypted: whoever can read it can sign tree heads for the log. A crash at the wrong moment while the log is created can leave a private copy of it, `.log.db.key.<random>.tmp`, next to the log: delete it. Keep the key out of backups that others can read, and do not lose it: without it, the log can still be read and verified, but not extended.

What protects the log, and what does not:

- SQLite triggers refuse `UPDATE`, `DELETE`, gaps in the leaf indices and tree heads older than the previous one. Every open compares the tables and triggers of the file with the expected schema (statistics tables that SQLite adds by itself are ignored): a log whose safeguards were dropped or weakened is reported as tampered with (exit 1), and a file that is not a seal log is refused without being changed. Commands that only read never change the log: their connection is query-only, and they read one consistent state even while another process appends. The one write they allow is SQLite rolling back the journal of an append interrupted by a crash, which restores the log as it was. A log switched to WAL mode is refused. `seal file` audits the whole log the same way before appending, so it never extends a log that contradicts itself (exit 1, nothing sealed), and reads back the tree head it wrote.
- The triggers stop mistakes, not the owner of the file, who can rewrite leaves and heads and put the triggers back. Without the private key, such a rewrite breaks the signatures, and every command that audits the log reports it (exit 1). With the private key, the heads can be signed again: only a tree head kept outside the log, or anchoring (milestone 4), catches that.
- Times are not part of the tree, but each one is signed with its tree head: moving one breaks the signature. The holder of the key can still sign any time.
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
    "log_id": "004c8fd6dc172f997e422d66d7c1bf7ee1ce6254ab49b917b9868e975878c4b7",
    "leaf_index": 0,
    "leaf_hash": "a2189d4a24c30e238f36c5a4bd4c04fca3fef1965afa5d803a1bb9c02ee983e1",
    "inclusion_path": [],
    "tree_head": {
      "tree_size": 1,
      "root_hash": "a2189d4a24c30e238f36c5a4bd4c04fca3fef1965afa5d803a1bb9c02ee983e1",
      "timestamp": "2026-12-14T09:01:30Z",
      "signature": { "alg": "slh-dsa-sha2-128s", "value": "<15712 hex digits>" }
    }
  }
}
```

A proof is treated as untrusted input. Seal writes it as canonical JSON (RFC 8785) and reads any valid JSON layout and key order, but rejects:

- unknown or duplicate keys, and the field of a later milestone (`anchors`): a field that cannot be checked yet is refused rather than ignored;
- byte strings that are not lowercase hex of the exact size of their field (32 bytes, 7856 for an SLH-DSA signature);
- an unknown signature algorithm, and a `log_id` without a signature or the reverse;
- timestamps not in the form `YYYY-MM-DDTHH:MM:SSZ` (UTC, whole seconds);
- integers outside 0 to 2^53 − 1, with a fraction or exponent, or written `-0`;
- inclusion paths longer than 64 elements, and proof files larger than 256 KiB;
- file names that are empty, longer than 255 characters, `.`, `..`, or contain `/`, `\` or NUL;
- a `version` other than 1, checked before anything else.

## Security model

**What verification checks:** the file's SHA-256 digest, BLAKE3 digest and size against the proof; the leaf hash against those digests; the inclusion path from the leaf to the root; that the proof names the log of the trusted key, and that this key signed its tree head (size, root, time) with the algorithm of the key; with `--log`, that the tree head of the proof is the one stored in the log. Digests and hashes are compared with `hmac.compare_digest`. Verification fails by raising an exception, never by returning a value that could be ignored.

**Fields that are not authenticated:**

| Field | Why |
| --- | --- |
| `filename` | Not part of any hash or signature. A hint for humans, and it will stay one. |
| `timestamp` | Signed with the tree head: authenticated by the key of the log, but only as the date its holder claims. Anchoring (milestone 4) will make it checkable by others. In an unsigned proof, nothing covers it. |
| `tree_size` | RFC 9162 inclusion paths do not bind the tree size: several sizes can share a path. The signature of the tree head vouches for it. For an unsigned proof (`--allow-unsigned`), only `tree_size == 1` and `leaf_index == 0` are accepted, unless `--log` holds that exact tree head. |

The test suite flips every bit of a signed proof file and checks that verification with the key of the log fails, except in `filename`; for an unsigned proof, except in `filename` and `timestamp`.

**Assumptions:** SHA-256 and BLAKE3 are not broken at the same time; SLH-DSA-SHA2-128s and liboqs are sound; the machine that hashes the file is not compromised; the public key you verify with really is the key of the log, and its private key was not stolen; with `--log`, you trust the log file you point to. **Out of scope:** whether the content is true or original, who wrote it, and anything that happened to the file before it was sealed.

**Post-quantum note:** hash functions are only weakened, not broken, by known quantum algorithms. SLH-DSA relies only on hash functions, unlike RSA and elliptic-curve signatures. Each element of a proof names its algorithm, so that another one, ML-DSA for instance, can be added without breaking old proofs.

## Implementation notes

- `seal.core` performs no I/O and imports no other part of the package; a test enforces it. Signing and checking reach it through interfaces (`Signer`, `SignatureVerifier`); `seal.signers` holds SLH-DSA and the key file, and depends on the core only.
- Files are hashed in 1 MiB chunks, so memory use does not depend on file size.
- Proof files are written atomically: written to a temporary file in the same directory, flushed and `fsync`ed, then published with `os.link`, which fails if the target exists. A crash leaves either a complete proof or none. `os.replace` is not used for this because it would silently overwrite a proof created in the meantime.
- Text taken from a proof is escaped before it is printed, so a crafted file name cannot send control sequences to the terminal.
- Rich tracebacks are disabled because they can print local variables, the salt among them.
- Each append to the log stores the leaf and the new signed tree head in one `BEGIN IMMEDIATE` transaction: after a crash both exist or neither does, and two concurrent writers cannot take the same index. The time is read and the head signed once the lock is held, so heads never go back in time. The key of a new log is made under that lock too. The tests kill a process in the middle of an append and run concurrent writers.
- Every command that uses the log (`seal file`, `seal verify --log`, `seal log head`, `seal log key`, `seal log check`) audits the whole log first. This is linear in its size: about one second per 100,000 entries, plus under a millisecond per signature checked (two per command, all of them for `seal log check`). Each entry takes about 8 KB, its signature included. `seal file` holds the write lock during its audit, so with millions of entries a second writer may give up after its 30-second wait (exit 2). Simple to audit and fine for a local log; a server will cache subtrees.

## Development

```bash
uv sync --locked
scripts/install-liboqs.sh       # once
uv run pytest                   # unit, property-based (hypothesis) and test-vector tests
uv run ruff check . && uv run ruff format --check .
uv run mypy --strict src
uv run bandit -r src
```

CI runs the same checks, plus `semgrep --config p/python`. Actions are pinned by commit hash and dependencies by `uv.lock`.

The vectors in `tests/vectors/` (`digests.json`, `merkle.json`, `proofs_valid.json`, `proofs_invalid.json`, `signed_heads.json`) were generated without the `seal` package, so they act as an independent reference. The Merkle vectors use the Certificate Transparency reference data, and the consistency proofs include its published reference proofs. `tests/vectors/generate_consistency.py`, a second implementation that does not import seal, regenerates the consistency vectors. `signed_heads.json` holds SLH-DSA tree heads with the exact signed message, altered heads that must be rejected, and signed proofs; `generate_signed_heads.py` made it with liboqs directly and kept no private key. SLH-DSA signatures are randomized, so the frozen file, not the script, is the reference.

Most tests sign with Ed25519 (`cryptography`, a development dependency only), thousands of times faster than SLH-DSA: they test what is signed, not how. SLH-DSA itself is tested on its own, in the command-line tests and against the vectors. Seal never accepts Ed25519.

## License

The `seal` package is licensed under [AGPL-3.0-or-later](LICENSE). The standalone verifier in `verifier/` (not written yet) will be licensed under Apache-2.0, so that anyone can embed proof verification. External contributions will require a contributor license agreement.

## References

- [RFC 9162](https://www.rfc-editor.org/rfc/rfc9162): Certificate Transparency version 2.0 (Merkle tree, inclusion and consistency proofs)
- [RFC 8785](https://www.rfc-editor.org/rfc/rfc8785): JSON Canonicalization Scheme
- [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final): Stateless Hash-Based Digital Signature Standard (SLH-DSA)
- [BLAKE3](https://github.com/BLAKE3-team/BLAKE3-specs)
- [OpenTimestamps](https://opentimestamps.org/) and [RFC 3161](https://www.rfc-editor.org/rfc/rfc3161) (Time-Stamp Protocol)
