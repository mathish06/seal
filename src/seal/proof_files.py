# SPDX-License-Identifier: AGPL-3.0-or-later
"""Proof files on disk: read with a bound, created or replaced atomically.

A proof holds the only copy of the salt, so a crash must never leave half of one, and
writing a new one must never destroy another.
"""

import contextlib
import errno
import os
import sys
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from seal.console import say
from seal.core.codec import MAX_PROOF_SIZE
from seal.core.errors import SealError
from seal.files import PROOF_SUFFIX
from seal.signers.key_file import sync_directory

if sys.platform != "win32":
    import fcntl


class ProofChangedError(SealError):
    """The proof on disk is no longer the one that was read."""


def read_proof_bytes(path: Path) -> bytes:
    """Read a proof file. One byte over the limit is enough for decode_proof to refuse it."""
    with path.open("rb") as stream:
        return stream.read(MAX_PROOF_SIZE + 1)


def check_can_create(path: Path) -> None:
    """Raise the error write_new_file is bound to meet, before a log gets an entry whose
    proof could not be kept. Things can still change in between."""
    if os.path.lexists(path):  # a dangling link too: os.link would not replace it
        raise FileExistsError
    if not path.parent.is_dir():
        raise FileNotFoundError(errno.ENOENT, os.strerror(errno.ENOENT))
    if not os.access(path.parent, os.W_OK | os.X_OK):
        raise PermissionError(errno.EACCES, os.strerror(errno.EACCES))


def write_new_file(path: Path, content: bytes) -> None:
    """Create a private file atomically: after a crash, it is complete or absent. Once
    this returns without a warning, a power cut does not lose it either (POSIX only: Windows
    cannot sync a folder).
    """
    with _temporary(path.parent, content) as temporary:
        _publish(temporary, path)
    _sync_folder(path.parent)


def replace_file(path: Path, content: bytes, expected: bytes) -> None:
    """Replace a proof atomically: after a crash, the old one or the new one, never a mix.

    Refuse if the file no longer holds `expected`, so that what another seal wrote in the
    meantime is not lost. A link is followed: the proof it points to is replaced.
    """
    target = Path(os.path.realpath(path))
    with _temporary(target.parent, content) as temporary, _locked(target.parent):
        if read_proof_bytes(target) != expected:
            raise ProofChangedError("the proof changed in the meantime: run the command again")
        os.replace(temporary, target)
    _sync_folder(target.parent)


@contextmanager
def _locked(directory: Path) -> Iterator[None]:
    """Keep other seals from replacing a proof here between the check and the rename.

    The directory is locked, not the proof: not every system lets a file that is held open
    be replaced, and the directory stays the same across renames. Advisory and POSIX only.
    Where a lock is refused, go on without: a tiny race remains.
    """
    if sys.platform == "win32":
        yield
        return
    descriptor = None
    with contextlib.suppress(OSError):
        descriptor = os.open(directory, os.O_RDONLY)
        fcntl.flock(descriptor, fcntl.LOCK_EX)
    try:
        yield
    finally:
        if descriptor is not None:
            os.close(descriptor)


@contextmanager
def _temporary(directory: Path, content: bytes) -> Iterator[Path]:
    """A private file holding `content`, removed if it was not given its final name.

    It sits in the directory of its target because a file system can only publish its own
    files in one step. It keeps the proof suffix, so that a leftover from a crash, which
    holds a salt, is ignored by git like any proof.
    """
    descriptor, name = tempfile.mkstemp(prefix=".tmp-", suffix=PROOF_SUFFIX, dir=directory)
    temporary = Path(name)
    try:
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        yield temporary
    finally:
        try:
            temporary.unlink(missing_ok=True)
        except OSError:  # must not hide the outcome: the proof may well be published
            say(f"warning: delete {temporary.name} yourself, it holds a salt", err=True)


def _sync_folder(directory: Path) -> None:
    try:
        sync_directory(directory)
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
