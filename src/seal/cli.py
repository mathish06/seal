# SPDX-License-Identifier: AGPL-3.0-or-later
"""Command line interface. The core is pure, so all file access happens here.

Exit codes: 0 for success, 1 when the file was altered, 2 for anything that prevents
a verdict (unreadable file, invalid proof, wrong usage, crash, closed output).
"""

import contextlib
import os
import sys
import tempfile
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, NoReturn

import typer

from seal.core.codec import MAX_PROOF_SIZE, decode_proof, encode_proof
from seal.core.digests import hash_chunks, new_salt
from seal.core.errors import FileMismatchError, SealError
from seal.core.proof import Proof
from seal.core.sealing import seal_digests, verify_proof

CHUNK_SIZE = 1024 * 1024
PROOF_SUFFIX = ".seal.json"
EXIT_ALTERED = 1
EXIT_ERROR = 2
LIMITS = (
    "This proof guarantees neither the origin nor the date of the file: it is not signed "
    "or anchored yet, so anyone could have created it at any time."
)

# Rich tracebacks can print local variables, and the salt is one of them.
app = typer.Typer(add_completion=False, no_args_is_help=True, pretty_exceptions_enable=False)

InputFile = Annotated[Path, typer.Argument(exists=True, dir_okay=False, show_default=False)]


@app.command("file")
def seal_file(
    path: InputFile,
    output: Annotated[
        Path | None, typer.Option("--output", "-o", help="Default: PATH.seal.json")
    ] = None,
) -> None:
    """Seal a file: write a proof that lets anyone check it has not changed."""
    target = output or _default_proof_path(path)
    try:
        if target.exists():  # spares a long hash, but only _write_new_file is free of races
            raise FileExistsError
        salt = new_salt()
        digests = hash_chunks(salt, read_chunks(path))
        proof = seal_digests(path.name, salt, digests, datetime.now(UTC).replace(microsecond=0))
        _write_new_file(target, encode_proof(proof))
    except FileExistsError:
        _fail(f"{_printable(target.name)} already exists, and replacing it would lose its salt")
    except OSError as error:
        _fail(f"cannot seal the file: {error.strerror}")
    except SealError as error:
        _fail(f"cannot seal the file: {error}")
    _say(f"Sealed. Keep this proof with the file: {_printable(str(target))}")


@app.command("verify")
def verify_file(
    path: InputFile,
    proof_path: Annotated[
        Path | None, typer.Argument(metavar="PROOF", help="Default: PATH.seal.json")
    ] = None,
) -> None:
    """Check a file against its proof, offline."""
    try:
        proof = _read_proof(proof_path or _default_proof_path(path))
        verify_proof(proof, hash_chunks(proof.subject.salt, read_chunks(path)))
    except OSError as error:
        _fail(f"cannot read the file or its proof: {error.strerror}")
    except FileMismatchError as error:
        _fail(f"ALTERED: {error}", EXIT_ALTERED)
    except SealError as error:
        _fail(f"INVALID PROOF: {error}")
    _say("VALID: the file matches this proof, byte for byte.")
    _say(LIMITS)
    _say(
        f"Not authenticated: filename {_printable(proof.subject.filename)}, "
        f"timestamp {proof.log.tree_head.timestamp.isoformat()}"
    )


def read_chunks(path: Path) -> Iterator[bytes]:
    """Yield the content of a file without ever holding all of it in memory."""
    with path.open("rb") as stream:
        while chunk := stream.read(CHUNK_SIZE):
            yield chunk


def _default_proof_path(path: Path) -> Path:
    return path.with_name(path.name + PROOF_SUFFIX)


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
            _say(f"warning: delete {temporary.name} yourself, it holds a salt", err=True)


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


def _printable(text: str) -> str:
    """Escape control characters: a proof is untrusted and could drive the terminal."""
    return "".join(
        char if char.isprintable() else char.encode("unicode_escape").decode("ascii")
        for char in text
    )


def _say(message: str, *, err: bool = False) -> None:
    """Print a message without letting the output stream change the exit code.

    Left alone, a character the terminal cannot encode or a closed pipe would end the
    program with code 1, and an intact file would be reported as altered.
    """
    stream = sys.stderr if err else sys.stdout
    delivered = False
    if stream is not None:  # None when the descriptor was closed before Python started
        encoding = stream.encoding or "utf-8"
        try:
            typer.echo(message.encode(encoding, "backslashreplace").decode(encoding), err=err)
            delivered = True
        except OSError:
            # Python flushes again on exit: give it somewhere to write.
            os.dup2(os.open(os.devnull, os.O_WRONLY), stream.fileno())
    if not delivered and not err:
        _fail("cannot write to the standard output")


def _fail(message: str, code: int = EXIT_ERROR) -> NoReturn:
    _say(message, err=True)
    raise typer.Exit(code)


def main() -> None:
    """Entry point: turn a crash into code 2, because Python would exit with 1."""
    try:
        app()
    except Exception as error:
        # Only the type: the message of an unexpected error could contain anything.
        with contextlib.suppress(Exception):
            _say(f"internal error: {type(error).__name__}", err=True)
        sys.exit(EXIT_ERROR)


if __name__ == "__main__":
    main()
