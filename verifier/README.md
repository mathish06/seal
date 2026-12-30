# Standalone verifier

Check a file against its Seal proof without the software that made it.

This verifier is written from [docs/ARCHITECTURE.md](../docs/ARCHITECTURE.md) and shares
no code with the `seal` package. It reads no log database, writes nothing, and needs no
network once its dependencies are installed. It is licensed under Apache-2.0, so that you
can embed it in your own tools.

## Run

You need [uv](https://docs.astral.sh/uv/) and the liboqs 0.17.0 C library, which checks
the signatures. `scripts/install-liboqs.sh` builds it into `~/_oqs`; another location can
be given with `OQS_INSTALL_PATH`, as an absolute path.

```bash
uv run --no-config --locked --script verifier/verify.py FILE [PROOF] --key log.pub
```

**Run it from the Seal repository, or another folder you control, never from the folder you
were sent or any folder inside it**, and give the paths of the files you received:

```bash
uv run --no-config --locked --script verifier/verify.py ~/Downloads/case/piece.pdf --key log.pub
```

`uv` takes its Python interpreter from the current folder when it finds one there, for
instance in a `.venv`: a folder prepared by someone else could run their program, which
would print `VALID` itself. No check inside the verifier can prevent that. `--no-config`
keeps `uv` from reading settings files there; adding
`--python /absolute/path/to/python3.12` also fixes which interpreter runs.

`PROOF` defaults to `FILE.seal.json`. `log.pub` is the public key of the log, printed by
`seal log key`. **Get it through another channel than the proof**: a key that comes with a
proof vouches for nothing.

| Exit code | Meaning |
| --- | --- |
| 0 | `VALID`: the file is the one the proof describes, byte for byte |
| 1 | `ALTERED`: the proof holds, the file is another one |
| 2 | No verdict: invalid proof or key, unreadable file, missing library, or `--help` |

`uv` itself can also exit 1, for instance when it cannot download a dependency. In a
script, take a file for altered only if the exit code is 1 **and** the error starts with
`ALTERED:`; take it for verified only on exit code 0.

## What it checks

The format of the proof, both digests of the salted file, the path from its leaf to the
root of the tree head, and the signature of that head.

An unsigned proof is refused unless you add `--allow-unsigned`: it proves neither a date
nor an origin.

## Limits

- **Anchored proofs are refused for now**: the RFC 3161 and OpenTimestamps checks are not
  written yet. A field that cannot be checked is never ignored.
- The file name in a proof is not authenticated.
- Linux and macOS only, and macOS is not tried on a Mac: signed proofs are refused on Windows.
- Not independently audited. It was written by the same hands as `seal`: it catches
  mistakes in the code, less so a mistake in reading the specification.
