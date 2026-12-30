<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/logo-dark.png">
  <img src="docs/assets/logo-light.png" alt="Seal, file sealing system: a seal in front of a shield and a padlock" width="280">
</picture>

**Post-quantum file sealing with verifiable, append-only logs.**

Show that a file already existed by a given date, and is still the same to the byte, without publishing it.

[![CI](https://github.com/mathish06/seal/actions/workflows/ci.yml/badge.svg)](https://github.com/mathish06/seal/actions/workflows/ci.yml) ![Signatures: SLH-DSA (FIPS 205)](https://img.shields.io/badge/signatures-SLH--DSA%20%C2%B7%20FIPS%20205-0A1E33) ![Merkle log: RFC 9162](https://img.shields.io/badge/Merkle%20log-RFC%209162-1F4A73) ![Python 3.12](https://img.shields.io/badge/python-3.12-3C6E9E) ![License: AGPL-3.0-or-later](https://img.shields.io/badge/license-AGPL--3.0--or--later-F4C55B)

[Try it in your browser](https://mathish06.github.io/seal/) · [How it works](#how-it-works) · [Post-quantum security](#post-quantum-security) · [Atomicity and crash safety](#atomicity-and-crash-safety) · [Defense in depth](#defense-in-depth) · [Threat model](#threat-model) · [Roadmap](#roadmap)

<a href="https://mathish06.github.io/seal/"><img src="docs/assets/demo.gif" alt="The demo site: a sealed contract is valid, and altered as soon as one of its bytes changes" width="760"></a>

</div>

---

> [!WARNING]
> **Pre-release, not yet independently audited.** All six milestones are complete. The log server has no authentication and is not meant to be put online as it is. The only time-stamping authority is FreeTSA, a free service meant for development. Do not rely on Seal for legal or regulatory evidence yet.

## Why Seal

Seal issues a self-contained proof (`.seal.json`) for any file. Anyone holding the file, its proof and the public key of the log can verify the proof offline, with no account, no network access and no trust in a running service.

- **Confidential.** Only salted digests leave your machine, never the file. As long as the proof, which holds the salt, stays private, the digests do not reveal the content, even of short or guessable files.
- **Tamper-evident.** Every seal made with the command line goes into an append-only Merkle log, as in [Certificate Transparency](https://certificate.transparency.dev/). Checked against a tree head and a public key kept elsewhere, any rewriting, reordering or removal of past entries is detectable.
- **Post-quantum.** The tree heads of a log are signed with SLH-DSA (NIST FIPS 205), a signature scheme whose security rests only on hash functions. Proofs issued today are built to remain unforgeable once quantum computers can break RSA and elliptic curves.
- **Checked by a second implementation.** The [standalone verifier](verifier/README.md) (Apache-2.0) shares no code with the `seal` package. It has the same author and uses the same cryptographic libraries, so it does not replace an audit.
- **Independently dated, on request.** A tree head can be time-stamped by an RFC 3161 authority and committed to Bitcoin through [OpenTimestamps](https://opentimestamps.org/), so that the date no longer rests on the word of the log's owner. Both anchors are checked offline.
- **Crash-safe.** Each step is atomic: a proof file, a log entry with its signed tree head, and a key file are each written completely or not at all. See [Atomicity and crash safety](#atomicity-and-crash-safety) for the exact guarantees and their limits.
- **Standards-based.** RFC 9162 (Merkle trees and proofs), FIPS 205 (signatures), RFC 8785 (canonical JSON). No custom cryptographic primitive.

Target uses, once the project has been audited and uses a qualified authority: sealing legal exhibits and contracts, establishing prior art for designs or source code, and keeping audit trails of reports and datasets.

## Quick start

Requires Linux (tested in CI), Python 3.12, [uv](https://docs.astral.sh/uv/), git, a C compiler and make (to build liboqs).

```bash
git clone https://github.com/mathish06/seal.git && cd seal
uv sync --locked
scripts/install-liboqs.sh        # builds liboqs 0.17.0 at a pinned commit
```

Seal files, then verify one:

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
Key of the log: taken from your log.
The date above is the one the key of the log signed: whoever holds that key could sign any date, and no anchor dates this tree head.
Not authenticated: filename "contract.pdf"
```

To let someone else verify, publish the public key of your log through a channel they trust. Recipients need nothing else: no access to your log, and no network.

```console
$ uv run seal log key > log.pub
$ uv run seal verify contract.pdf --key log.pub
VALID: the file matches this proof, byte for byte.
...
```

Any change to the file, even a single byte, is caught:

```console
$ echo "x" >> contract.pdf && uv run seal verify contract.pdf --key log.pub
ALTERED: the file does not match the proof
```

To have third parties date a proof, ask for anchors. This uses the network:

```console
$ uv run seal file design.pdf --anchor
Sealed as entry 2 of the log. Keep this proof with the file:
design.pdf.seal.json
Pending: the OpenTimestamps anchor dates nothing yet. Run seal upgrade in a few hours.
Time-stamped by freetsa.org: this tree head existed by 2026-12-29T15:15:56Z.

$ uv run seal upgrade design.pdf.seal.json      # a few hours later
Anchored in Bitcoin: this tree head existed by 2026-12-29T16:12:31Z, give or take two hours, in block 0000000000000000000157635c7e2093ed82c054c45ef5ddd875c5361ca9183e. Compare this block hash with a source of your own.
Time-stamped by freetsa.org: this tree head existed by 2026-12-29T15:15:56Z.
```

`seal verify` then checks both anchors offline and prints the same lines.

The [demo site](https://mathish06.github.io/seal/) can also seal a file, without installing anything and without sending it. Its proof enters no log and is not signed: it never says who made it, and has no date until you run `seal upgrade` on it. Check it with `seal verify FILE PROOF --allow-unsigned`.

Recipients can also check a proof with the [standalone verifier](verifier/README.md), a separate implementation. Run it from this repository, not from the folder you received:

```bash
uv run --no-config --locked --script verifier/verify.py /path/to/contract.pdf --key log.pub
```

### Seal in the log of a server

A server keeps one log for several people. It only receives a salted hash: never the file, its name, its digests or the salt.

```console
$ uv sync --locked --extra server
$ uv run seal serve --log server.db
Log: server.db
Give its public key to your clients: seal log key --log server.db
```

Clients need that public key, obtained from someone they trust, before they seal:

```console
$ uv run seal file contract.pdf --server http://127.0.0.1:8000 --key server.pub
The server dated this seal 2026-12-30T14:40:19Z.
Sealed as entry 0 of the log. Keep this proof with the file:
contract.pdf.seal.json
```

The answer of the server is verified in full, signature included, before the proof is written. The date is the server's word: add `--anchor`, or run `seal upgrade` later, to have third parties date it. The server listens on `127.0.0.1` unless told otherwise, and has neither authentication nor TLS.

> [!IMPORTANT]
> **Keep the proof file, and keep it private.** It holds the salt. Without the salt, the file can never be verified again. With it, anyone can test guesses against the digests. The command line creates proofs readable by their owner only (`0600`) and does not overwrite an existing one. A proof downloaded from the demo site gets the permissions your browser gives it: restrict them yourself. On a Windows drive mounted in WSL (`/mnt/c/...`), Linux permissions do not apply: there, only the Windows permissions of the folder protect the proof.

## How it works

```mermaid
flowchart LR
    F["File"] --> D
    S["Salt<br/>32 random bytes"] --> D
    D["SHA-256 + BLAKE3<br/>of salt ‖ file"] --> L["Leaf<br/>SHA-256(0x00 ‖ digests)"]
    L --> M["Append-only Merkle log<br/>RFC 9162"]
    M --> H["Tree head<br/>size · root · time"]
    H --> SIG["SLH-DSA signature<br/>FIPS 205"]
    SIG --> P[".seal.json proof<br/>salt · digests · inclusion path · signed head"]
```

```
salt      = 32 bytes from the OS CSPRNG (secrets.token_bytes; crypto.getRandomValues in the browser), one per file
sha256    = SHA-256(salt ‖ file)                        # streamed in 1 MiB chunks
blake3    = BLAKE3(salt ‖ file)                         # 32-byte output
leaf_hash = SHA-256(0x00 ‖ sha256 ‖ blake3)             # RFC 9162 leaf
node      = SHA-256(0x01 ‖ left ‖ right)                # RFC 9162 interior node
log_id    = SHA-256("slh-dsa-sha2-128s" ‖ 0x00 ‖ public_key)
message   = RFC 8785 JSON {format: "seal-tree-head", version: 1, alg, log_id,
                           tree_size, root_hash, timestamp}
signature = SLH-DSA-SHA2-128s.sign(private_key, message, context="seal-tree-head-v1")
```

To verify, Seal recomputes both digests with the salt from the proof, rebuilds the leaf, follows the inclusion path up to the root, and checks the SLH-DSA signature of the tree head against the trusted public key. Each step must succeed. A failure raises an error; it is never a return value that a caller could ignore.

## Post-quantum security

### The threat: forging a proof after the fact

A timestamp proof is only useful if it stays valid for years: contracts, patents and audit records are kept for decades. Classical signatures (RSA, ECDSA, Ed25519) rely on factoring or discrete logarithms, both of which Shor's algorithm solves on a large enough quantum computer. Once such a machine exists, anyone could forge the signature of a log built on them, backdate any document, and every proof issued with that key would lose its value at once. For signatures, the risk is retroactive forgery, and it starts the day the key can be broken, not the day the proof is checked.

### The answer: hash-based signatures

Seal signs every tree head of a log with **SLH-DSA-SHA2-128s**, standardized by NIST in [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final) (August 2024, formerly SPHINCS+).

| Property | Why it matters |
| --- | --- |
| **Security rests only on hash functions** | No number-theoretic or lattice assumption. Its security reduces to standard properties of SHA-256, the hash this parameter set uses, against which quantum computers are only known to offer generic speed-ups. |
| **Stateless** | Unlike stateful hash-based schemes (XMSS, LMS), there is no one-time key to track. Restoring a backup or running two signers cannot reuse a one-time key and leak the private key. |
| **NIST security category 1** | Roughly as hard to break as recovering an AES-128 key, against classical and quantum attackers. |
| **"s" (small) parameter set** | 7,856-byte signatures instead of 17,088 for the fast set, at the cost of slower signing (about 0.35 s on our development machine). Signing happens once per seal, while verification stays fast (under 1 ms). |

How Seal uses it:

- **Pure mode with a context string** (`seal-tree-head-v1`), as FIPS 205 provides for domain separation. The signed message also names its format and the `log_id`. A signature is therefore valid for one tree head of one log, and for nothing else.
- **Hedged (randomized) signing.** Fresh randomness is mixed into each signature (the hedged variant of FIPS 205), so signing the same tree head twice gives different signatures. This helps against some side-channel attacks; it does not stop fault attacks, which the next point handles.
- **Sign-then-verify.** Every signature is verified before it is used. A hardware or software fault during signing can produce a bad signature, and some faults leak key material through it. Such a signature is never released.
- **Pinned implementation.** The signature code is [liboqs](https://openquantumsafe.org/). `scripts/install-liboqs.sh` builds version 0.17.0 (SLH-DSA only) and refuses it unless its tag points to the expected git commit. Before first use, Seal checks that the loaded library reports 0.17.0, enables SLH-DSA-SHA2-128s with context strings and uses the FIPS 205 key and signature sizes. It does not check that this is the build the script made: a system-wide liboqs 0.17.0 would be loaded first. Seal refuses to import `liboqs-python` until the library is found, so `liboqs-python` never downloads and builds it by itself. An empty or relative `OQS_INSTALL_PATH` is refused: `liboqs-python` would read it from the current folder, where a library could be planted next to a file to verify.

### The whole chain is hash-based

| Component | Primitive | Basis of security | Known quantum attack |
| --- | --- | --- | --- |
| File digests | SHA-256 and BLAKE3, both required | Hash functions, two independent designs | Grover: generic quadratic speed-up, about 128-bit preimage security remains. The best quantum collision search (BHT) needs about 2^85 operations and impractically large quantum memory; it is not considered better than the classical 2^128 in practice. |
| Merkle log | SHA-256 with domain separation | Hash function | Same as above |
| Tree-head signature | SLH-DSA-SHA2-128s | Hash function (SHA-256) | No known attack beyond generic speed-ups |
| Canonical encoding | RFC 8785 JSON | Not cryptographic | Not applicable |

The proof itself (digests, log and signature) does not depend on factoring, discrete logarithms or elliptic curves. Its anchors differ:

- The **OpenTimestamps** anchor is checked with hashes only: a path of hash operations to a Bitcoin block header, and the proof of work of that header.
- The **RFC 3161** anchor is signed by its authority with classical cryptography (RSA or elliptic curves). A large quantum computer could forge it. It gives an immediate date today; the Bitcoin anchor is the one meant to last.

**Crypto-agility.** Digests and signatures name their algorithm (`sha256`, `blake3`, `slh-dsa-sha2-128s`); the Merkle hash (SHA-256) is fixed by the format version. New algorithms, such as ML-DSA (FIPS 204), can be added without invalidating existing proofs. A verifier rejects an algorithm it does not know rather than guessing.

## Atomicity and crash safety

Each write is all-or-nothing, and a crash at any point leaves the log consistent:

| Operation | Guarantee | Mechanism |
| --- | --- | --- |
| **Append to the log** | The leaf and its new signed tree head are both stored, or neither is. | One SQLite `BEGIN IMMEDIATE` transaction. After a crash, SQLite rolls back the unfinished transaction from its rollback journal. |
| **Concurrent sealing** | Two writers never take the same index, and tree heads never go back in time. | The write lock is taken first. The time is then read and the head signed while the lock is held, so head times never decrease. |
| **Proof file** | A crash leaves a complete proof or no proof. An existing proof is not overwritten. | Written to a private temporary file in the same directory, flushed to disk with `fsync`, then published with `os.link`; its directory is then synced too, so that the name survives a power cut as well as the content. Unlike `os.replace`, `os.link` fails rather than replace a proof created in the meantime, whose salt would be lost. On file systems without hard links, such as exFAT, Seal checks that the name is free and falls back to `os.replace`, which leaves a small race. |
| **Anchored proof** | After `seal upgrade` or `seal file --anchor`, the proof is the old one or the new one, never a mix, and the salt is in both. | Same temporary file, then `os.replace` over the proof, after checking that the file did not change while the servers were being asked. `seal file --anchor` writes the proof first, so a network failure never costs the salt. |
| **Private key file** | Never half-written, and an existing key is not replaced. | Temporary file created with `O_EXCL \| O_NOFOLLOW` in mode `0600`, flushed to disk with `fsync` and linked into place; its directory is then synced too. On file systems without hard links, the same `os.replace` fallback as for proofs applies, with the same small race. |
| **Log creation** | Two processes cannot record two keys for one log. | The key is generated and recorded under the write lock, and database triggers refuse to change it afterwards. A crash between writing the key file and recording the key leaves a key file without its log: Seal refuses to reuse it, and you move it away to start over. |
| **Reads** | An audit sees one consistent state, even while another process appends. | Read-only commands use a `query_only` connection, and each audit runs in one read transaction. The only change a reader can make is SQLite rolling back an append interrupted by a crash. |

Process crashes are tested: the suite kills a process in the middle of an append and while it writes a proof, runs concurrent writers, and simulates failing `fsync`, missing hard links and a full disk. Durability across a power cut relies on `fsync` and SQLite's `synchronous=FULL`, and is not tested.

**Known limits.**

- Sealing takes two steps, the log entry first and the proof second. If the proof cannot be written after the entry was added (an interruption, a full disk), the log keeps an entry whose proof and salt are lost. The log stays consistent, but that entry can never be verified.
- Some file systems, network ones in particular, refuse to sync a directory. The proof is then written and `seal file` succeeds, but it warns that a power cut in the next moments could lose the proof.
- A hard crash can leave a private temporary file behind: `.tmp-*.seal.json`, which holds a salt, or `.log.db.key.*.tmp`, which is a copy of the private key. Delete them by hand.

## Defense in depth

### Cryptographic construction

- **Double digest.** Each file is hashed with SHA-256 and BLAKE3, and verification requires both to match. A forgery needs a simultaneous collision in two independent hash designs.
- **Per-file salt.** 32 bytes from the operating system's CSPRNG (`secrets`, never `random`), one per file. Without a salt, a short or predictable file (a name, an amount, "yes") could be recovered by hashing guesses. The salt has a fixed length, so bytes cannot move between salt and content.
- **Domain separation.** Leaves (`0x00`) and interior nodes (`0x01`) are hashed with different prefixes, as RFC 9162 requires, so a pair of children can never pass for a leaf. The tree shape follows RFC 9162 §2.1 exactly and reproduces the Certificate Transparency reference roots and proofs.
- **Constant-time comparisons.** Digests, hashes and identifiers are compared with `hmac.compare_digest`.

### Log integrity

- **Append-only, enforced in the database.** SQLite triggers refuse `UPDATE` and `DELETE`, gaps in leaf indices, and tree heads older than the previous one.
- **Schema verification.** Every time the log is opened, its tables and triggers are compared with the expected schema. A log whose safeguards were dropped or weakened is reported as tampered with.
- **Full audit before use.** `seal file`, `seal verify --log` and every `seal log` command first recompute every tree head from the leaves. They also check that the sizes run from 1 to n with no gap, that times never go backwards, and that no leaf is missing or extra. The latest head, and any head a proof refers to, are checked against the log's signature. `seal file` never extends a log that contradicts itself. `seal verify` without `--log` only reads the log's public key.
- **Consistency proofs.** `seal log check SIZE ROOT` proves, with an RFC 9162 §2.1.4 consistency proof, that the log has only grown since a tree head you kept elsewhere. It also verifies the signature of every stored head. Timestamps are not part of the Merkle tree, so a kept tree head alone does not catch heads re-signed with another key and other dates: `--key log.pub`, with the public key you kept, does.
- **One key, one log**, as in Certificate Transparency. The public key is recorded when the log is created. Seal never changes it, and database triggers refuse to; like every safeguard inside the file, this stops mistakes, not someone who can edit the file. A key without its log is never reused, and a log from an earlier format is refused rather than re-signed, which would date its old entries to the day of re-signing.

### Hostile input

Proofs, public keys, key files and even log files are treated as untrusted input:

- **Strict proof parser.** Unknown or duplicate keys are rejected, and so is `null` used in place of a field. Hashes, keys and signatures must be lowercase hex of the exact size of their field. Integers must be whole numbers from 0 to 2^53 − 1, without fraction, exponent or `-0`. File names must be non-empty, at most 255 characters, and free of path separators and NUL. Timestamps must be UTC with whole seconds. An inclusion path may hold at most 64 elements, and a proof file may be at most 256 KiB. Anchors must be in a fixed order, one of each type at most, and their contents must be canonical base64 of 1 byte to 16 KiB. `seal verify` checks every anchor present, and refuses the whole proof if one does not hold. The format name and version are checked before any other field, and an unknown version is refused.
- **Untrusted anchor servers.** Requests go over https only, follow no redirect, and read bounded answers. A calendar address read from a proof is contacted only if it is in a fixed list, and the address of the time-stamping authority never comes from a proof. An answer is checked before it is kept: a token must verify against the pinned root; a block header must carry a proof of work of difficulty 5×10¹³ at least, be dated 2023 or later, have 6 confirmations and be given identically by two explorers. One calendar cannot spoil an anchor for the others. The duration of a request is not strictly bounded: a hostile server can hold the command with slow headers, and you then interrupt it.
- **Untrusted log server.** `seal file --server` checks the answer against the public key you give, as `seal verify` would: another key, another file, a changed date or a broken path gives no proof. It uses https only, except towards this computer, where plain http is accepted and then bypasses any proxy; it follows no redirect and reads 64 KiB at most.
- **Untrusted clients.** The server accepts a body of 1 KiB at most, as JSON, holding one leaf hash and nothing else, and parses it as strictly as a proof. Error answers are generic and repeat nothing of the request, and an unexpected error is logged by its type only. While it listens on a loopback address, it refuses requests whose `Host` does not name this computer, so that a web site cannot use it by pointing its own name there (DNS rebinding). FastAPI's documentation pages and telemetry are disabled.
- **Hostile log files.** Before SQLite opens a log, Seal checks the files next to it: journals, WAL files, links. A journal that names another file to delete is refused, and so is a log switched to WAL mode. Schema size, value size and the work SQLite may perform are bounded, to stop a crafted database from exhausting memory or running forever. Known limits: a file swapped in between the check and the opening is not caught; a journal that is a hard link to another file is not detected; a file of yours named `<log>-journal` whose first 28 bytes are zero would still be deleted by SQLite; Windows is not tested in CI.
- **Safe output.** Text taken from a proof is escaped before printing, so a crafted file name cannot drive the terminal. Rich tracebacks are disabled, because they can print local variables such as the salt. Error messages never quote a key or a proof, and the parsing errors that hold their content are discarded, not chained.

### Key protection

The private key is stored next to the log, in `log.db.key`. It is protected as follows:

- **Permissions.** Mode `0600`. On POSIX systems, the key is refused if it belongs to another user or if other users can access it, as ssh does.
- **Safe reading.** The file is opened without following links, and without blocking on a named pipe. It must be a regular file of bounded size. The checks run on the opened descriptor itself, so the file cannot be swapped between the check and the read.
- **Never printed.** The key never appears in output, logs or error messages. The signer's `repr` shows only the `log_id`.
- **Not encrypted.** Anyone who can read the key file can sign for the log, so keep it out of shared backups. This holds for the key of a server too: encrypting it is an open question, to settle before one is put online.

### Verification policy

- **No key, no signed proof.** A signed proof is never accepted without the public key of its log.
- **No downgrade.** A public key never accepts an unsigned proof. `seal verify` refuses unsigned proofs unless `--allow-unsigned` is given: without that flag, exit code 0 always means that a signature was checked.
- **One log at a time.** `--key` and `--log` must name the same log.
- **Anchors never ignored.** An anchor that does not verify gives no verdict (exit `2`). A pending one is accepted and reported as dating nothing. Anchors are not covered by the log's signature: one can be removed unnoticed. The report only shows what is left, and says for a signed proof when no anchor dates its tree head.
- **Distinct exit codes.** `0` valid, `1` altered or rewritten, `2` no verdict. A crash can never pass for a verdict.

### Supply chain and engineering

- **Pinned dependencies.** liboqs is built from a pinned tag, and its git commit ID is checked after cloning. Python dependencies are locked in `uv.lock`. GitHub Actions are pinned by commit hash.
- **Static analysis in CI.** `mypy --strict`, `ruff`, `bandit` and `semgrep` run on every pull request and every push to `main`.
- **Pure core.** `seal.core` performs no I/O and imports no other part of the package, which a test enforces. Signers and verifiers are injected through interfaces.
- **Independent test vectors.** `merkle.json` uses Certificate Transparency reference data. Its consistency proofs and `signed_heads.json` (SLH-DSA tree heads signed by liboqs directly) come from generator scripts in `tests/vectors/` that do not import `seal`.
- **Tests.** Bit-flip tests change every bit of a signed proof (signed with the fast Ed25519 test signer) and require verification to fail, outside the unauthenticated `filename`. For anchors, the exceptions are fixed by tests: some bytes of an RFC 3161 token, the block height in an `.ots` file, the content of a pending anchor, and the removal of a whole anchor. No test reaches the network. Property-based tests (hypothesis) check inclusion proofs across tree sizes from 1 to 1000, and consistency proofs between any two sizes up to 200. Crash and concurrency tests cover the log.

## Threat model

**What a valid proof establishes:**

- The file is identical, byte for byte, to the one sealed: same size, same SHA-256 and BLAKE3 digests under the salt.
- The file is entry *i* of a log of *n* entries, and the holder of the log's key signed that tree head with that timestamp.
- With an anchor: that tree head, hence the file, existed by the date of the anchor, whatever the holder of the log's key says.
- With `--log`: your log holds this exact tree head and is internally consistent.

| Adversary | Attempt | Defense |
| --- | --- | --- |
| Depositor | Swap the file after sealing | Double digest under a per-file salt |
| Depositor who holds the log key (the local log, or the operator of a server) | Backdate a seal | An anchor shows the date by which the tree head existed. Without one, the key holder signs whatever time their clock shows. |
| Proof forger | Edit a proof, strip its signature, backdate it, relabel its algorithm | SLH-DSA signature over size, root, time and log identity; strict parser; no-downgrade policy |
| Log tamperer without the key | Rewrite, reorder or remove entries | Proofs checked with `seal verify --key` against a public key kept elsewhere cannot be forged. The log itself is checked by `seal log check SIZE ROOT --key log.pub`, against a tree head and a public key kept elsewhere. Without `--key`, the read-only audits (`seal log`, `seal verify --log`) trust the key stored in the log file: whoever can write that file can replace it and its key with a re-signed log. Rolling the log back to an earlier copy is detected only if that copy is shorter than the tree head you kept, so keep the latest one. |
| Log server, or whoever answers in its place | Return a false entry, or learn about the files | The client verifies the answer against a public key obtained beforehand, and sends only a salted hash. The server can still choose the date it signs, refuse to answer, or sign two versions of its log (see the limits below). |
| Whoever controls the demo site, or the account that publishes it | Make the page say that an altered file is valid, or hand over a useless proof or one whose salt they know | None on the page itself. When the answer matters, or the file is sensitive, use the command line on your own computer: `seal file` to seal, `seal verify` or the standalone verifier to check. |
| Observer | Guess a file from its digest | 32-byte random salt; the file never leaves the machine |
| Quantum adversary | Forge signatures or find hash collisions | Hash-based signatures and digests in the proof and in the Bitcoin anchor. The RFC 3161 anchor is not: its authority signs with classical cryptography. |
| Supplier of a crafted log | Make SQLite delete files, hang, or exhaust memory | Neighbouring files checked before opening; bounded SQLite work and value sizes (see the known limits above) |

**Assumptions.** SHA-256 and BLAKE3 are not broken at the same time. SLH-DSA and its liboqs implementation are sound. The machine that hashes the file is not compromised. The public key used to verify reached you through a trusted channel, not alongside the proof, and its private key was not stolen. For anchored dates: FreeTSA is honest for its tokens, and nobody mined a block of the minimum difficulty (about 1 GWh, and the reward of a real block given up) to forge a Bitcoin date. The block hash shown can be compared with any other source.

**Current limits** (none is scheduled yet):

| Item | Status |
| --- | --- |
| `timestamp` | Signed, so it cannot be changed without the key. It remains the date the key holder claims: only anchors are independent of it. |
| Rewrite by the key holder | The holder of the private key can re-sign a rewritten log. A tree head kept outside the log detects changed, removed or reordered entries, but not heads re-signed with other dates: timestamps are not part of the Merkle tree. An anchored proof keeps its date whatever happens to the log afterwards. |
| Log server | No authentication, TLS or rate limit: whoever reaches it can add entries. Every request audits the whole log, and under many simultaneous deposits some are refused with a 503 and must be sent again. If an answer is lost or refused, its entry stays in the log without a proof. |
| Two versions of a log | A server could show different logs to different people. `GET /tree-head` and `GET /consistency` let clients compare what they were shown, but no command does it for them yet. |
| Anchors | Not signed by the log: removing one goes unnoticed. The time of a Bitcoin block is its miner's clock, good to about two hours. |
| `filename` | Not covered by any hash or signature. It is a hint for humans, by design. |

**Out of scope.** Whether the content is true or original, who wrote it, and anything that happened to the file before it was sealed.

## Reference

### Commands

| Command | Purpose |
| --- | --- |
| `seal file FILE [-o PROOF] [--log PATH] [--anchor]` | Seal a file: append it to the log and write its proof. With `--anchor`, also ask for both anchors (network). |
| `seal file FILE --server URL --key PUB [-o PROOF] [--anchor]` | The same, in the log of a server (network). |
| `seal serve --log PATH [--host ADDRESS] [--port PORT]` | Run a log server. Needs the `server` extra. |
| `seal upgrade PROOF` | Request the missing anchors and complete the pending one (network). |
| `seal verify FILE [PROOF] [--key PUB] [--log PATH] [--allow-unsigned]` | Verify a file against its proof, offline. |
| `seal log head` | Audit the log and print its latest signed tree head. |
| `seal log check SIZE ROOT [--key PUB]` | Prove that the log only grew since a tree head you kept and, with `--key`, that it still has the key you kept. |
| `seal log key` | Print the public key of the log, for verifiers. |

The log is located at `--log PATH`, else `$SEAL_LOG`, else `$XDG_DATA_HOME/seal/log.db` (by default `~/.local/share/seal/log.db`; Seal creates its folder with mode `0700`). It holds leaf hashes, signed tree heads and its public key, never a file or a salt.

| Exit code | Meaning |
| --- | --- |
| `0` | Sealed; the file matches the proof; the log only grew. |
| `1` | The file does not match the proof, or the log was rewritten or tampered with. |
| `2` | No verdict: unreadable input, invalid or unsupported proof, bad signature or anchor, refused overwrite, anchor not obtained (the proof is kept), internal error. |

Only `seal file` with `--anchor` or `--server`, `seal upgrade` and `seal serve` use the network. A log server receives the leaf hash. The calendars receive a hash of `SHA-256(root_hash)` and a random nonce, FreeTSA receives `SHA-256(root_hash)`, and the block explorers are asked for blocks by height. None of them receives the file, its name, its salt or its digests; each of them sees your IP address and the time of the request.

### HTTP API

| Request | Answer |
| --- | --- |
| `POST /seal` with `{"leaf_hash": "<64 hex digits>"}` | `201`, `{"id", "log"}`: `log` is the `log` object of a proof, with its signed tree head |
| `GET /proof/{id}` | The same answer again |
| `GET /tree-head` | `{"log_id", "tree_head"}`, the latest head |
| `GET /consistency?old_size=M&new_size=N` | `{"old_size", "new_size", "consistency_path"}` (RFC 9162 §2.1.4) |

An error is a status code and, except for a refused `Host`, `{"error": "<generic message>"}`: `400` refused `Host`, `404` no such entry or size, `413` body too large, `415` not JSON, `422` invalid request, `500` the log contradicts itself or an internal error, `503` log unavailable, try again.

### Proof format (version 1)

```json
{
  "format": "seal-proof",
  "version": 1,
  "subject": {
    "filename": "report.txt",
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

An anchored proof also has an `anchors` array, after `log`: `{"type": "opentimestamps", "status": "pending" or "confirmed", "ots": "<base64>", "block_header": "<160 hex digits, once confirmed>"}` then `{"type": "rfc3161", "tsa": "freetsa.org", "token": "<base64>"}`. The `ots` field is a standard `.ots` file about `SHA-256(root_hash)`.

Shown indented and reordered for reading. Proofs are written as canonical JSON (RFC 8785) and read from any valid JSON layout. Any incompatible change to the format will bump `version` and ship with new test vectors.

### Performance

| Operation | Cost |
| --- | --- |
| Hashing | Streamed in 1 MiB chunks; memory use does not depend on file size. |
| Signing a tree head | About 0.35 s (SLH-DSA-SHA2-128s). |
| Verifying a signature | Under 1 ms. |
| Storage | About 8 KB per log entry, signature included. |
| Full log audit | About 1 s per 100,000 entries. |

Indicative figures, measured on one development machine; they vary with hardware. `seal file` audits the whole log while it holds the write lock, so with millions of entries a second writer can give up after its 30-second wait (exit 2). This is fine for a local log or a small server; caching subtrees is left for later.

## Roadmap

| Milestone | Scope | Status |
| --- | --- | --- |
| 1. Core | Salted double digest, RFC 9162 Merkle tree, inclusion proofs, proof format | ✅ Done |
| 2. Log | Append-only SQLite log, consistency proofs, audits, hostile-file hardening | ✅ Done |
| 3. Signatures | SLH-DSA signed tree heads, offline verification with a public key | ✅ Done |
| 4. Anchoring | OpenTimestamps (Bitcoin) and RFC 3161 time-stamping, `seal upgrade` | ✅ Done |
| 5. Service | HTTP log server, `seal file --server`, and a standalone verifier (Apache-2.0) | ✅ Done |
| 6. Web | [Browser demo](web/README.md) that seals and verifies on the client side, [online](https://mathish06.github.io/seal/) | ✅ Done |

The target design is documented in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) (in French).

## Development

```bash
uv sync --locked
scripts/install-liboqs.sh            # once per machine
uv run pytest                        # unit, property-based and test-vector tests
uv run ruff check . && uv run ruff format --check .
uv run mypy --strict src verifier
uv run bandit -r src verifier
scripts/check-verifier.sh            # the standalone verifier, without the seal package
(cd web && npm ci && npm test && npm run test:browser)   # the demo site, needs Node.js and Chrome
git config core.hooksPath .githooks  # pre-push hook: ruff, mypy, pytest, web tests
```

CI runs the same checks, plus `semgrep`. Most tests sign with Ed25519 (`cryptography`, a development-only dependency), which is thousands of times faster than SLH-DSA, because they test what is signed rather than how. SLH-DSA itself is tested on its own, end to end through the command line, and against frozen vectors. Seal never accepts Ed25519 outside the tests.

## Security

Report a vulnerability in private, as described in [SECURITY.md](SECURITY.md). The [threat model](#threat-model) says what Seal protects against, and what it does not.

## License

The `seal` package is licensed under [AGPL-3.0-or-later](LICENSE). The standalone verifier in `verifier/` is licensed under [Apache-2.0](verifier/LICENSE), so that anyone can embed proof verification. Code from outside is not accepted for now: see [CONTRIBUTING.md](CONTRIBUTING.md).

## References

- [RFC 9162](https://www.rfc-editor.org/rfc/rfc9162): Certificate Transparency Version 2.0 (Merkle trees, inclusion and consistency proofs)
- [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final): Stateless Hash-Based Digital Signature Standard (SLH-DSA)
- [RFC 8785](https://www.rfc-editor.org/rfc/rfc8785): JSON Canonicalization Scheme
- [BLAKE3](https://github.com/BLAKE3-team/BLAKE3-specs) specification
- [Open Quantum Safe / liboqs](https://openquantumsafe.org/)
- [OpenTimestamps](https://opentimestamps.org/) and [RFC 3161](https://www.rfc-editor.org/rfc/rfc3161) (Time-Stamp Protocol)
