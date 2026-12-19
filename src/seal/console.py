# SPDX-License-Identifier: AGPL-3.0-or-later
"""Terminal output shared by the commands: never let printing change the verdict."""

import os
import sys
from datetime import UTC, datetime
from typing import NoReturn

import typer

# Exit codes: 0 success, 1 a negative verdict (file altered, log rewritten), 2 no verdict.
EXIT_FAILED = 1
EXIT_ERROR = 2


def printable(text: str) -> str:
    """Escape control characters: a proof is untrusted and could drive the terminal."""
    return "".join(
        char if char.isprintable() else char.encode("unicode_escape").decode("ascii")
        for char in text
    )


def format_time(moment: datetime) -> str:
    """Write a time the way proofs store it: UTC, whole seconds, with a final Z."""
    return moment.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def say(message: str, *, err: bool = False) -> None:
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
        fail("cannot write to the standard output")


def fail(message: str, code: int = EXIT_ERROR) -> NoReturn:
    say(message, err=True)
    raise typer.Exit(code)
