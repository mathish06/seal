# SPDX-License-Identifier: AGPL-3.0-or-later
"""`seal log` commands, and where the local log lives."""

import os
import re
import sqlite3
from pathlib import Path
from typing import Annotated

import typer

from seal.console import EXIT_FAILED, fail, format_time, printable, say
from seal.core.codec import encode_public_key
from seal.core.proof import TreeHead
from seal.core.signature import PublicKey
from seal.files import read_public_key
from seal.log.errors import InconsistentLogError, LogError
from seal.log.log import Log
from seal.signers.errors import SignerError
from seal.signers.key_file import KeyFile

_HEX_32_BYTES = re.compile(r"[0-9a-f]{64}")
_KEPT = "the key you kept."
_STATED = (
    "as the log states it. Whoever can write the log can replace its key and sign it again "
    "with other dates: check it against the key you kept, with --key."
)

LogPath = Annotated[
    Path | None,
    typer.Option(
        "--log",
        envvar="SEAL_LOG",
        show_default=False,
        help="Log file. Default: $SEAL_LOG, else $XDG_DATA_HOME/seal/log.db",
    ),
]
KeptKey = Annotated[
    Path | None,
    typer.Option(
        "--key",
        show_default=False,
        help="Public key of the log you kept (seal log key prints it). Without it, the key "
        "is read from the log itself, where it can be replaced.",
    ),
]

log_app = typer.Typer(
    help="Inspect the local log.", no_args_is_help=True, pretty_exceptions_enable=False
)


def default_log_path() -> Path:
    """$SEAL_LOG, else the XDG convention: user data under ~/.local/share by default."""
    if chosen := os.environ.get("SEAL_LOG"):
        return Path(chosen)
    data_home = os.environ.get("XDG_DATA_HOME") or str(Path.home() / ".local" / "share")
    return Path(data_home) / "seal" / "log.db"


def open_log(path: Path | None, *, create: bool) -> Log:
    """Open the log, or end with a message: code 1 if it was tampered with, else code 2."""
    chosen = path or default_log_path()
    try:
        return Log.open(chosen, create=create, keys=KeyFile(chosen))
    except InconsistentLogError as error:
        fail(f"THE LOG WAS TAMPERED WITH: {error}.", EXIT_FAILED)
    except (LogError, SignerError) as error:
        fail(f"cannot use the log: {error}")
    except (OSError, sqlite3.Error, UnicodeError):
        fail("cannot use the log: the file cannot be opened as a seal log")


def _audited(path: Path | None, keep: str) -> tuple[TreeHead | None, PublicKey | None]:
    """The latest head and the key of the log, once the log is audited."""
    with open_log(path, create=False) as log:
        try:
            return log.audited_head(), log.public_key()
        except InconsistentLogError as error:
            fail(f"THE LOG WAS TAMPERED WITH: {error}. Do not keep this {keep}.", EXIT_FAILED)
        except SignerError as error:
            fail(f"cannot check the signatures of the log: {error}")
        except (LogError, sqlite3.Error, UnicodeError):
            fail("cannot read the log")


@log_app.command("head")
def log_head(log_path: LogPath = None) -> None:
    """Show the latest tree head. Keep it outside the log to check the log later."""
    head, key = _audited(log_path, "tree head")
    if head is None or key is None:
        say("The log is empty.")
        return
    say(f"log_id: {key.log_id.hex()}")
    say(f"tree_size: {head.tree_size}")
    say(f"root_hash: {head.root_hash.hex()}")
    say(f"timestamp: {format_time(head.timestamp)}")
    say(
        "Keep this tree head and the output of `seal log key` somewhere the log cannot "
        "reach: with them, `seal log check --key` proves later that the log still extends "
        "this tree head and still has this key. Keep the latest one: entries added after it "
        "are not covered."
    )


@log_app.command("check")
def log_check(
    tree_size: Annotated[int, typer.Argument(min=0, help="tree_size of the kept tree head")],
    root_hash: Annotated[str, typer.Argument(help="root_hash of the kept tree head")],
    log_path: LogPath = None,
    key_path: KeptKey = None,
) -> None:
    """Prove that the log only grew since a tree head you kept."""
    if not _HEX_32_BYTES.fullmatch(root_hash):
        fail("root_hash must be 64 lowercase hexadecimal digits")
    kept_key = None if key_path is None else _kept_key(key_path)
    with open_log(log_path, create=False) as log:
        try:
            # Even read from the log, the key goes through the check: the log_id shown
            # below is the one that was audited.
            key = log.public_key() if kept_key is None else kept_key
            current = log.check(tree_size, bytes.fromhex(root_hash), key)
        except InconsistentLogError as error:
            fail(f"INCONSISTENT: {error}. The log was rewritten or replaced.", EXIT_FAILED)
        except (LogError, SignerError) as error:
            fail(f"cannot read the log: {error}")
        except (sqlite3.Error, UnicodeError):
            fail("cannot read the log")
    if current is None:
        say("CONSISTENT: the log is empty, and so was the tree head you kept.")
    else:
        say(
            f"CONSISTENT: the log of {current.tree_size} entries only grew since the tree "
            f"head of {tree_size} entries you kept (latest head "
            f"{format_time(current.timestamp)})."
        )
    say(f"Log: {printable(str(log_path or default_log_path()))}")
    if key is not None:
        say(f"log_id: {key.log_id.hex()}, {_KEPT if kept_key is not None else _STATED}")


def _kept_key(path: Path) -> PublicKey:
    try:
        return read_public_key(path)
    except OSError as error:
        fail(f"cannot read the key: {error.strerror}")


@log_app.command("key")
def log_key(log_path: LogPath = None) -> None:
    """Print the public key of the log. Whoever has it can check its proofs offline.

    Only the key is printed, so that `seal log key > log.pub` gives the file to share.
    """
    _, key = _audited(log_path, "key")
    if key is None:
        fail("the log has no key yet: it gets one with the first sealed file")
    say(encode_public_key(key).decode("ascii"))
