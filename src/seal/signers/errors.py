# SPDX-License-Identifier: AGPL-3.0-or-later
"""Exceptions raised by the signers."""

from seal.core.errors import SealError


class SignerError(SealError):
    """A signing key cannot be created, read or used, or liboqs is missing.

    Messages never hold any part of a private key.
    """
