# SPDX-License-Identifier: AGPL-3.0-or-later
"""Files as the commands see them: the file to seal or verify, read in chunks, and where
its proof goes by default."""

from collections.abc import Iterator
from pathlib import Path
from typing import Annotated

import typer

CHUNK_SIZE = 1024 * 1024
PROOF_SUFFIX = ".seal.json"

InputFile = Annotated[Path, typer.Argument(exists=True, dir_okay=False, show_default=False)]


def read_chunks(path: Path) -> Iterator[bytes]:
    """Yield the content of a file without ever holding all of it in memory."""
    with path.open("rb") as stream:
        while chunk := stream.read(CHUNK_SIZE):
            yield chunk


def default_proof_path(path: Path) -> Path:
    return path.with_name(path.name + PROOF_SUFFIX)
