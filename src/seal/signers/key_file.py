# SPDX-License-Identifier: AGPL-3.0-or-later
"""The private key of a log, in a file next to it that only its owner can read.

The file is not encrypted: whoever can read it can sign heads for the log, exactly as
whoever can write the log can rewrite it. A server will need better (milestone 5).
Errors never quote the file: it holds the private key.
"""

import json
import os
import re
import secrets
import stat
from pathlib import Path
from typing import Final

import rfc8785

from seal.signers.errors import SignerError
from seal.signers.slh_dsa import ALG, PUBLIC_KEY_SIZE, SECRET_KEY_SIZE, SlhDsaSigner

KEY_FORMAT: Final = "seal-private-key"
KEY_VERSION: Final = 1
KEY_SUFFIX: Final = ".key"
MAX_KEY_FILE_SIZE: Final = 1024

_FIELDS: Final = frozenset({"format", "version", "alg", "public_key", "secret_key"})
_HEX: Final = re.compile(r"[0-9a-f]*")
_DAMAGED: Final = "the private key file of the log is damaged"
_NOFOLLOW: Final = getattr(os, "O_NOFOLLOW", 0)  # a link is refused, not followed
_NONBLOCK: Final = getattr(os, "O_NONBLOCK", 0)  # a named pipe does not block the open


def key_path(log_path: Path) -> Path:
    """Where the private key of the log at `log_path` lives."""
    return log_path.with_name(log_path.name + KEY_SUFFIX)


def write_key_file(path: Path, signer: SlhDsaSigner) -> None:
    """Write a new key file, readable by its owner only. Never replaces an existing one.

    Raises FileExistsError if there is already a file at `path`. The key is written to a
    temporary file first and then linked in place, so that a crash never leaves half a
    key under the real name.
    """
    temporary = path.with_name(f".{path.name}.{secrets.token_hex(8)}.tmp")
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _NOFOLLOW, 0o600)
    try:
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(_encode(signer))
            stream.flush()
            os.fsync(stream.fileno())
        os.link(temporary, path)  # atomic, and fails rather than overwrite a key
    finally:
        temporary.unlink(missing_ok=True)
    _sync_directory(path.parent)


def load_key_file(path: Path) -> SlhDsaSigner:
    """Read the key file of a log, or raise SignerError."""
    try:
        descriptor = os.open(path, os.O_RDONLY | _NOFOLLOW | _NONBLOCK)
    except FileNotFoundError:
        raise SignerError("the private key file of the log is missing") from None
    except OSError as error:
        raise SignerError(f"the private key file cannot be opened: {error.strerror}") from None
    try:
        # On the descriptor itself: what was opened is what is checked, then read.
        _check_status(os.fstat(descriptor))
    except BaseException:
        os.close(descriptor)
        raise
    with os.fdopen(descriptor, "rb") as stream:
        raw = stream.read(MAX_KEY_FILE_SIZE + 1)
    if len(raw) > MAX_KEY_FILE_SIZE:
        raise SignerError(_DAMAGED)
    return _decode(raw)


def _check_status(status: os.stat_result) -> None:
    if not stat.S_ISREG(status.st_mode):
        raise SignerError("the private key file of the log is not a regular file")
    if status.st_size > MAX_KEY_FILE_SIZE:
        raise SignerError(_DAMAGED)
    # POSIX only, as ssh does: Windows has no such mode bits, its access lists are left
    # to the user. A key that others can read may already be in other hands.
    if os.name == "posix" and status.st_mode & 0o077:
        raise SignerError(
            "other users can access the private key file of the log: make it private (chmod 600)"
        )


def _encode(signer: SlhDsaSigner) -> bytes:
    return rfc8785.dumps(
        {
            "format": KEY_FORMAT,
            "version": KEY_VERSION,
            "alg": ALG,
            "public_key": signer.public_key.key.hex(),
            "secret_key": signer.secret_key.hex(),
        }
    )


def _decode(raw: bytes) -> SlhDsaSigner:
    try:
        document = json.loads(raw.decode("utf-8"), object_pairs_hook=_without_duplicates)
    except (ValueError, RecursionError):
        raise SignerError(_DAMAGED) from None
    if not isinstance(document, dict) or document.keys() != _FIELDS:
        raise SignerError(_DAMAGED)
    if document["format"] != KEY_FORMAT:
        raise SignerError(_DAMAGED)
    version = document["version"]
    if not isinstance(version, int) or isinstance(version, bool) or version != KEY_VERSION:
        raise SignerError("the private key file was written by an unknown version of seal")
    if document["alg"] != ALG:
        raise SignerError("the private key file uses an algorithm seal does not know")
    public_key = _hex(document["public_key"], PUBLIC_KEY_SIZE)
    return SlhDsaSigner(public_key, _hex(document["secret_key"], SECRET_KEY_SIZE))


def _without_duplicates(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate key")  # turned into _DAMAGED by _decode
    return result


def _hex(value: object, size: int) -> bytes:
    if not isinstance(value, str) or len(value) != 2 * size or not _HEX.fullmatch(value):
        raise SignerError(_DAMAGED)
    return bytes.fromhex(value)


def _sync_directory(directory: Path) -> None:
    """Make the new name survive a power cut. Windows cannot open a directory: skipped."""
    if os.name != "posix":
        return
    descriptor = os.open(directory, os.O_RDONLY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
