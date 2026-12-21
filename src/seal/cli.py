# SPDX-License-Identifier: AGPL-3.0-or-later
"""Command line interface: seal file here, seal verify in seal.verify_command and
seal log in seal.log_commands. The core is pure, so all file access happens in them.

Exit codes: 0 for success, 1 for a negative verdict (the file was altered, the log was
rewritten), 2 for anything that prevents a verdict (unreadable file, invalid proof,
wrong usage, crash, closed output).
"""

import contextlib
import os
import sqlite3
import sys
import tempfile
from pathlib import Path
from typing import Annotated

import typer

from seal.console import EXIT_ERROR, EXIT_FAILED, fail, printable, say
from seal.core.codec import encode_proof
from seal.core.digests import hash_chunks, new_salt
from seal.core.errors import SealError
from seal.core.merkle import leaf_hash
from seal.core.proof import LogEntry
from seal.core.sealing import build_proof
from seal.files import PROOF_SUFFIX, InputFile, default_proof_path, read_chunks
from seal.log.errors import InconsistentLogError, LogError
from seal.log.guard import SIDE_FILE_SUFFIXES
from seal.log_commands import LogPath, default_log_path, log_app, open_log
from seal.signers.errors import SignerError
from seal.signers.key_file import KEY_SUFFIX, sync_directory
from seal.verify_command import verify_file

# Rich tracebacks can print local variables, and the salt is one of them.
app = typer.Typer(add_completion=False, no_args_is_help=True, pretty_exceptions_enable=False)
app.add_typer(log_app, name="log")


@app.command("file")
def seal_file(
    path: InputFile,
    output: Annotated[
        Path | None, typer.Option("--output", "-o", help="Default: PATH.seal.json")
    ] = None,
    log_path: LogPath = None,
) -> None:
    """Seal a file: add it to the log and write a proof that it has not changed."""
    target = output or default_proof_path(path)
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


app.command("verify")(verify_file)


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


def _write_new_file(path: Path, content: bytes) -> None:
    """Create a private file atomically: after a crash, it is complete or absent. Once
    this returns without a warning, a power cut does not lose it either (POSIX only: Windows
    cannot sync a folder).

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
    try:
        sync_directory(path.parent)
    except OSError:  # some network file systems refuse it, and the proof is there already
        say(
            "warning: the proof is written, but its folder cannot be synced: a power cut "
            "in the next moments could lose it",
            err=True,
        )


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
