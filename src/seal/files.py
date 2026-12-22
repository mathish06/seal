# SPDX-License-Identifier: AGPL-3.0-or-later
"""Files as the commands see them: the file to seal or verify, read in chunks, where its
proof goes by default, and the public key of a log."""

from collections.abc import Iterator
from pathlib import Path
from typing import Annotated

import typer

from seal.console import fail
from seal.core.codec import MAX_PUBLIC_KEY_SIZE, decode_public_key
from seal.core.errors import SealError
from seal.core.signature import PublicKey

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


def read_public_key(path: Path) -> PublicKey:
    """Read what seal log key printed, or end with a message. Raises OSError as open does."""
    with path.open("rb") as stream:
        raw = stream.read(MAX_PUBLIC_KEY_SIZE + 1)
    try:
        return decode_public_key(raw)
    except SealError as error:
        fail(f"cannot use the key: {error}")
