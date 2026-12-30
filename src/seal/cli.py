# SPDX-License-Identifier: AGPL-3.0-or-later
"""Command line interface: seal file here (seal.remote for a log server), seal verify in
seal.verify_command, seal upgrade in seal.anchor_commands, seal log in seal.log_commands and
seal serve in seal.serve_command.
The core is pure, so all file access happens in them.

Exit codes: 0 for success, 1 for a negative verdict (the file was altered, the log was
rewritten), 2 for anything that prevents a verdict (unreadable file, invalid proof,
wrong usage, crash, closed output).
"""

import contextlib
import os
import sqlite3
import sys
from pathlib import Path
from typing import Annotated

import typer

from seal.anchor_commands import anchor_proof, upgrade_proof
from seal.console import EXIT_ERROR, EXIT_FAILED, fail, format_time, printable, say
from seal.core.codec import encode_proof
from seal.core.digests import hash_chunks, new_salt
from seal.core.errors import SealError
from seal.core.merkle import leaf_hash
from seal.core.proof import LogEntry, Proof, check_filename
from seal.core.sealing import build_proof
from seal.files import InputFile, default_proof_path, read_chunks
from seal.log.errors import InconsistentLogError, LogError
from seal.log.guard import SIDE_FILE_SUFFIXES
from seal.log_commands import LogPath, default_log_path, log_app, open_log
from seal.proof_files import check_can_create, write_new_file
from seal.remote import RemoteLog, ServerAddress, ServerKey
from seal.serve_command import serve
from seal.signers.errors import SignerError
from seal.signers.key_file import KEY_SUFFIX
from seal.verify_command import verify_file

# Rich tracebacks can print local variables, and the salt is one of them.
app = typer.Typer(add_completion=False, no_args_is_help=True, pretty_exceptions_enable=False)
app.add_typer(log_app, name="log")


@app.command("file")
def seal_file(  # noqa: PLR0913, PLR0917 (one parameter per option)
    context: typer.Context,
    path: InputFile,
    output: Annotated[
        Path | None, typer.Option("--output", "-o", help="Default: PATH.seal.json")
    ] = None,
    log_path: LogPath = None,
    server: ServerAddress = None,
    key_path: ServerKey = None,
    anchor: Annotated[
        bool,
        typer.Option(
            "--anchor", help="Also have third parties date the proof. This uses the network."
        ),
    ] = False,
) -> None:
    """Seal a file: add it to the log and write a proof that it has not changed."""
    # $SEAL_LOG is not a choice made for this command: only --log contradicts --server.
    source = context.get_parameter_source("log_path")
    named = source is not None and source.name == "COMMANDLINE"
    remote = RemoteLog.from_options(server, key_path, log=named)
    target = output or default_proof_path(path)
    if _is_side_file(target, log_path or default_log_path()):
        fail(f"{printable(target.name)} is the name of a file seal keeps next to the log")
    try:
        check_filename(path.name)  # nothing is hashed, logged or sent in vain
        check_can_create(target)
        proof = _seal(path, log_path, remote)
        write_new_file(target, encode_proof(proof))
    except FileExistsError:
        fail(f"{printable(target.name)} already exists, and replacing it would lose its salt")
    except OSError as error:
        fail(f"cannot seal the file: {error.strerror}")
    except SealError as error:
        fail(f"cannot seal the file: {error}")
    if remote is not None:  # the server chose this date: only an anchor checks it
        say(f"The server dated this seal {format_time(proof.log.tree_head.timestamp)}.")
    say(f"Sealed as entry {proof.log.leaf_index} of the log. Keep this proof with the file:")
    say(printable(str(target)))
    if anchor:  # after the proof is safe on disk: a failure here never loses the salt
        anchor_proof(target)


app.command("verify")(verify_file)
app.command("upgrade")(upgrade_proof)
app.command("serve")(serve)


def _seal(path: Path, log_path: Path | None, remote: RemoteLog | None) -> Proof:
    """Add the file to a log, and return its proof. That of a server is checked first."""
    salt = new_salt()
    digests = hash_chunks(salt, read_chunks(path))
    leaf = leaf_hash(digests.leaf_data())
    if remote is None:
        return build_proof(path.name, salt, digests, _append(log_path, leaf))
    proof = build_proof(path.name, salt, digests, remote.append(leaf))
    remote.check(proof, digests)
    return proof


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
