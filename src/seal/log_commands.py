# SPDX-License-Identifier: AGPL-3.0-or-later
"""`seal log` commands, and where the local log lives."""

import os
import re
import sqlite3
from pathlib import Path
from typing import Annotated

import typer

from seal.console import EXIT_FAILED, fail, format_time, printable, say
from seal.log.errors import InconsistentLogError, LogError
from seal.log.log import Log

_HEX_32_BYTES = re.compile(r"[0-9a-f]{64}")

LogPath = Annotated[
    Path | None,
    typer.Option(
        "--log",
        envvar="SEAL_LOG",
        show_default=False,
        help="Log file. Default: $SEAL_LOG, else $XDG_DATA_HOME/seal/log.db",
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
    try:
        return Log.open(path or default_log_path(), create=create)
    except InconsistentLogError as error:
        fail(f"THE LOG WAS TAMPERED WITH: {error}.", EXIT_FAILED)
    except LogError as error:
        fail(f"cannot use the log: {error}")
    except (OSError, sqlite3.Error, UnicodeError):
        fail("cannot use the log: the file cannot be opened as a seal log")


@log_app.command("head")
def log_head(log_path: LogPath = None) -> None:
    """Show the latest tree head. Keep it outside the log to check the log later."""
    with open_log(log_path, create=False) as log:
        try:
            head = log.audited_head()
        except InconsistentLogError as error:
            fail(f"THE LOG WAS TAMPERED WITH: {error}. Do not keep this tree head.", EXIT_FAILED)
        except (LogError, sqlite3.Error, UnicodeError):
            fail("cannot read the log")
    if head is None:
        say("The log is empty.")
        return
    say(f"tree_size: {head.tree_size}")
    say(f"root_hash: {head.root_hash.hex()}")
    say(f"timestamp: {format_time(head.timestamp)}")
    say(
        "Keep this tree head somewhere the log cannot reach: with it, "
        "`seal log check` proves later that the log was not rewritten."
    )


@log_app.command("check")
def log_check(
    tree_size: Annotated[int, typer.Argument(min=0, help="tree_size of the kept tree head")],
    root_hash: Annotated[str, typer.Argument(help="root_hash of the kept tree head")],
    log_path: LogPath = None,
) -> None:
    """Prove that the log only grew since a tree head you kept."""
    if not _HEX_32_BYTES.fullmatch(root_hash):
        fail("root_hash must be 64 lowercase hexadecimal digits")
    with open_log(log_path, create=False) as log:
        try:
            current = log.check(tree_size, bytes.fromhex(root_hash))
        except InconsistentLogError as error:
            fail(f"INCONSISTENT: {error}. The log was rewritten or replaced.", EXIT_FAILED)
        except LogError as error:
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
