# SPDX-License-Identifier: AGPL-3.0-or-later
"""Exceptions raised by the core. Messages never contain a salt or file content."""


class SealError(Exception):
    """Base class of every error raised on purpose by seal."""


class InvalidProofError(SealError):
    """The proof is malformed or contradicts itself."""


class UnsupportedVersionError(SealError):
    """The proof uses a format version this verifier does not know."""


class FileMismatchError(SealError):
    """The proof is coherent, but the file is not the one it describes."""
