# SPDX-License-Identifier: AGPL-3.0-or-later
"""Exceptions raised by the anchors."""

from seal.core.errors import SealError


class AnchorError(SealError):
    """A token could not be requested from a TSA, or a token does not vouch for a root hash."""
