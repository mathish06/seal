# SPDX-License-Identifier: AGPL-3.0-or-later
"""Command line interface. The core is pure, so all file access happens here.

Exit codes: 0 for success, 1 for a negative verdict (the file was altered, the log was
rewritten), 2 for anything that prevents a verdict (unreadable file, invalid proof,
wrong usage, crash, closed output).
"""

import contextlib
import hmac
import os
import sqlite3
import sys
import tempfile
from collections.abc import Iterator
from pathlib import Path
from typing import Annotated

import typer

from seal.console import EXIT_ERROR, EXIT_FAILED, fail, format_time, printable, say
from seal.core.codec import (
    MAX_PROOF_SIZE,
    MAX_PUBLIC_KEY_SIZE,
    decode_proof,
    decode_public_key,
    encode_proof,
)
from seal.core.digests import hash_chunks, new_salt
from seal.core.errors import FileMismatchError, InvalidProofError, SealError
from seal.core.merkle import leaf_hash
from seal.core.proof import LogEntry, Proof, TreeHead
from seal.core.sealing import build_proof, verify_proof
from seal.core.signature import PublicKey, TrustedKey
from seal.log.errors import InconsistentLogError, LogError
from seal.log.guard import SIDE_FILE_SUFFIXES
from seal.log_commands import LogPath, default_log_path, log_app, open_log
from seal.signers.errors import SignerError
from seal.signers.key_file import KEY_SUFFIX
from seal.signers.slh_dsa import trusted

CHUNK_SIZE = 1024 * 1024
PROOF_SUFFIX = ".seal.json"
LIMITS = (
    "This proof is not signed: it guarantees neither the origin nor the date of the file, "
    "anyone could have created it at any time."
)
SIGNED = (
    "The date is authenticated by the key of the log, as far as you trust that key: "
    "whoever holds it could sign any date, until tree heads are anchored."
)
LOCAL_TRUST = (
    "This proof is not signed: your log vouches for it to you alone. To anyone else it "
    "proves neither the origin nor the date of the file."
)
UNSIGNED = (
    "this proof is not signed, so nothing vouches for its date or its origin: anyone can "
    "write one for any file. Add --allow-unsigned to check the file against it anyway"
)

# Rich tracebacks can print local variables, and the salt is one of them.
app = typer.Typer(add_completion=False, no_args_is_help=True, pretty_exceptions_enable=False)
app.add_typer(log_app, name="log")

InputFile = Annotated[Path, typer.Argument(exists=True, dir_okay=False, show_default=False)]
ProofArgument = Annotated[
    Path | None, typer.Argument(metavar="PROOF", help="Default: PATH.seal.json")
]
TrustedLog = Annotated[
    Path | None,
    typer.Option("--log", show_default=False, help="Check the tree head against this log."),
]
KeyOption = Annotated[
    Path | None,
    typer.Option(
        "--key",
        show_default=False,
        help="Public key of the log that signed the proof (seal log key prints it). "
        "Default: the key of your log.",
    ),
]
AllowUnsigned = Annotated[
    bool,
    typer.Option(
        "--allow-unsigned",
        help="Accept a proof without signature, which proves neither date nor origin.",
    ),
]


@app.command("file")
def seal_file(
    path: InputFile,
    output: Annotated[
        Path | None, typer.Option("--output", "-o", help="Default: PATH.seal.json")
    ] = None,
    log_path: LogPath = None,
) -> None:
    """Seal a file: add it to the log and write a proof that it has not changed."""
    target = output or _default_proof_path(path)
    if _is_side_file(target, log_path or default_log_path()):
        fail(f"{printable(target.name)} is the name of a file seal keeps next to the log")
    try:
        if target.exists():  # spares a long hash, but only _write_new_file is free of races
            raise FileExistsError
        salt = new_salt()
        digests = hash_chunks(salt, read_chunks(path))
        entry = _append(log_path, leaf_hash(digests.leaf_data()))
        _write_new_file(target, encode_proof(build_proof(path.name, salt, digests, entry)))
    except FileExistsError:
        fail(f"{printable(target.name)} already exists, and replacing it would lose its salt")
    except OSError as error:
        fail(f"cannot seal the file: {error.strerror}")
    except SealError as error:
        fail(f"cannot seal the file: {error}")
    say(f"Sealed as entry {entry.leaf_index} of the log. Keep this proof with the file:")
    say(printable(str(target)))


@app.command("verify")
def verify_file(
    path: InputFile,
    proof_path: ProofArgument = None,
    log_path: TrustedLog = None,
    key_path: KeyOption = None,
    allow_unsigned: AllowUnsigned = False,
) -> None:
    """Check a file against its proof, offline."""
    try:
        proof = _read_proof(proof_path or _default_proof_path(path))
        if proof.log.tree_head.signature is None and not allow_unsigned:
            raise InvalidProofError(UNSIGNED)
        key = _trusted_key(proof, key_path, log_path)
        head = None if log_path is None else _trusted_head(log_path, proof)
        verify_proof(proof, hash_chunks(proof.subject.salt, read_chunks(path)), head, key)
    except OSError as error:
        fail(f"cannot read the file, its proof or the key: {error.strerror}")
    except FileMismatchError as error:
        fail(f"ALTERED: {error}", EXIT_FAILED)
    except SignerError as error:
        fail(f"cannot check the signature: {error}")
    except InvalidProofError as error:
        fail(f"INVALID PROOF: {error}{_hint(log_path, key_path, error)}")
    except SealError as error:
        fail(f"INVALID PROOF: {error}")
    say("VALID: the file matches this proof, byte for byte.")
    _report(proof, head, key, _key_source(key_path, log_path))


def _key_source(key_path: Path | None, log_path: Path | None) -> str:
    if key_path is not None:
        return "--key"
    return "your log" if log_path is None else "the log given with --log"


def _report(
    proof: Proof, trusted_head: TreeHead | None, key: TrustedKey | None, key_source: str
) -> None:
    """Say what the verdict rests on, and what it does not cover."""
    head = proof.log.tree_head
    filename = f"filename {printable(proof.subject.filename)}"
    if key is None and trusted_head is None:
        say(LIMITS)
        say(f"Not authenticated: {filename}, timestamp {format_time(head.timestamp)}")
        return
    where = "recorded in your log" if key is None else f"signed by the log {key.key.log_id.hex()}"
    say(
        f"Entry {proof.log.leaf_index} of the {head.tree_size} entries {where} "
        f"on {format_time(head.timestamp)}."
    )
    if key is not None:
        say(f"Key of the log: taken from {key_source}.")
        say(SIGNED)
        if trusted_head is not None:
            say("Your log holds this very tree head, signed by its key.")
    elif trusted_head is not None:
        # Unsigned: only the log vouches for the head, and a log rewritten as a whole
        # would agree with itself.
        say(LOCAL_TRUST)
        say(
            "The log agrees with itself, but a log rewritten as a whole would too: compare "
            "it with a tree head you kept elsewhere, using seal log check."
        )
    say(f"Not authenticated: {filename}")


def _trusted_key(proof: Proof, key_path: Path | None, log_path: Path | None) -> TrustedKey | None:
    """The key that must have signed the proof: --key, else the key of the local log.

    None for an unsigned proof. A key given for an unsigned proof is refused: the user
    expects a signature to be checked, and there is none.
    """
    signed = proof.log.tree_head.signature is not None
    if key_path is not None:
        if not signed:
            raise InvalidProofError("this proof is not signed, so --key cannot check it")
        given = _read_public_key(key_path)
        if log_path is not None:
            _check_same_log(given, log_path)
        return trusted(given)
    if not signed:
        return None
    # A log named with --log must exist; the default one may not, on another computer.
    key = _key_of_log(log_path or default_log_path(), required=log_path is not None)
    if key is None:
        raise InvalidProofError("this proof is signed: checking it needs the key of its log")
    return trusted(key)


def _check_same_log(key: PublicKey, log_path: Path) -> None:
    """--key and --log must name one log: otherwise the report would say that the log
    holds a head signed by its key, when another key signed it."""
    of_log = _key_of_log(log_path, required=True)
    if of_log is None or not hmac.compare_digest(of_log.log_id, key.log_id):
        raise InvalidProofError("--key is not the key of the log given with --log")


def _key_of_log(path: Path, *, required: bool) -> PublicKey | None:
    if not required and not path.exists():
        return None
    with open_log(path, create=False) as log:
        try:
            return log.public_key()
        except InconsistentLogError as error:
            fail(f"THE LOG WAS TAMPERED WITH: {error}.", EXIT_FAILED)
        except (LogError, sqlite3.Error, UnicodeError):
            fail("cannot read the log")


def _read_public_key(path: Path) -> PublicKey:
    with path.open("rb") as stream:
        raw = stream.read(MAX_PUBLIC_KEY_SIZE + 1)
    try:
        return decode_public_key(raw)
    except SealError as error:
        fail(f"cannot use the key: {error}")


def _append(log_path: Path | None, leaf: bytes) -> LogEntry:
    with open_log(log_path, create=True) as log:
        try:
            return log.append(leaf)
        except InconsistentLogError as error:
            fail(f"THE LOG WAS TAMPERED WITH: {error}. Nothing was sealed.", EXIT_FAILED)
        except (LogError, SignerError) as error:
            fail(f"cannot add the file to the log: {error}")
        except (sqlite3.Error, UnicodeError):
            fail("cannot add the file to the log")


def _trusted_head(log_path: Path, proof: Proof) -> TreeHead:
    """Read, from a log the user trusts, the tree head the proof claims to belong to.

    The whole log is audited first: every head is recomputed from the leaves.
    """
    with open_log(log_path, create=False) as log:
        try:
            head = log.trusted_head(proof.log.tree_head.tree_size)
        except InconsistentLogError as error:
            fail(
                f"THE LOG WAS REWRITTEN: {error}. Nothing can be verified against it.",
                EXIT_FAILED,
            )
        except SignerError as error:
            fail(f"cannot check the signatures of the log: {error}")
        except (LogError, sqlite3.Error, UnicodeError):
            fail("cannot read the log")
    if head is None:
        raise InvalidProofError("this proof does not come from this log")
    return head


def _hint(log_path: Path | None, key_path: Path | None, error: InvalidProofError) -> str:
    """Point to --log or --key when the proof is fine but needs something to trust."""
    text = str(error)
    if log_path is None and "trusted tree head" in text:
        default = printable(str(default_log_path()))
        return f". Verify it with --log, for instance --log {default}"
    if key_path is None and ("key of its log" in text or "another log" in text):
        return ". Verify it with --key and the public key of the log that signed it"
    return ""


def read_chunks(path: Path) -> Iterator[bytes]:
    """Yield the content of a file without ever holding all of it in memory."""
    with path.open("rb") as stream:
        while chunk := stream.read(CHUNK_SIZE):
            yield chunk


def _default_proof_path(path: Path) -> Path:
    return path.with_name(path.name + PROOF_SUFFIX)


def _is_side_file(target: Path, log_file: Path) -> bool:
    """Tell whether this is the private key of the log, or a file SQLite would take for
    the journal or the WAL of the log.

    SQLite would replay or delete it at the next opening, and the salt of the proof with it.
    Names are compared as Windows and macOS do: case ignored, trailing dots and spaces too.
    """
    target, log = Path(os.path.realpath(target)), Path(os.path.realpath(log_file))
    try:  # the same directory under another spelling, such as its case on macOS
        same_directory = os.path.samefile(target.parent, log.parent)
    except OSError:  # one of them does not exist yet
        same_directory = os.path.normcase(target.parent) == os.path.normcase(log.parent)
    if not same_directory:
        return False
    suffixes = (*SIDE_FILE_SUFFIXES, KEY_SUFFIX)
    side_files = {(log.name + suffix).casefold() for suffix in suffixes}
    return target.name.rstrip(". ").casefold() in side_files


def _read_proof(path: Path) -> Proof:
    # One byte over the limit is enough for decode_proof to refuse an oversized file.
    with path.open("rb") as stream:
        return decode_proof(stream.read(MAX_PROOF_SIZE + 1))


def _write_new_file(path: Path, content: bytes) -> None:
    """Create a private file atomically: after a crash, it is complete or absent.

    The temporary file sits in the same directory because a file system can only publish
    its own files in one step. It keeps the proof suffix, so that a leftover from a crash,
    which holds a salt, is ignored by git like any proof.
    """
    descriptor, name = tempfile.mkstemp(prefix=".tmp-", suffix=PROOF_SUFFIX, dir=path.parent)
    temporary = Path(name)
    try:
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        _publish(temporary, path)
    finally:
        try:
            temporary.unlink(missing_ok=True)
        except OSError:  # must not hide the outcome: the proof may well be published
            say(f"warning: delete {temporary.name} yourself, it holds a salt", err=True)


def _publish(temporary: Path, path: Path) -> None:
    """Give a complete file its final name, without replacing an existing proof.

    os.replace would silently destroy a proof created in the meantime, and its salt with
    it. os.link is atomic too, but refuses an existing target.
    """
    try:
        os.link(temporary, path)
    except FileExistsError:
        raise
    except OSError:  # no hard links here, on exFAT for instance: a tiny race remains
        if os.path.lexists(path):
            raise FileExistsError from None
        os.replace(temporary, path)


def main() -> None:
    """Entry point: turn a crash into code 2, because Python would exit with 1."""
    try:
        app()
    except Exception as error:
        # Only the type: the message of an unexpected error could contain anything.
        with contextlib.suppress(Exception):
            say(f"internal error: {type(error).__name__}", err=True)
        sys.exit(EXIT_ERROR)


if __name__ == "__main__":
    main()
