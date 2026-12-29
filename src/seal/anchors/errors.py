# SPDX-License-Identifier: AGPL-3.0-or-later
"""Exceptions raised by the anchors."""

from seal.core.errors import SealError


class AnchorError(SealError):
    """An anchor could not be requested or completed, or does not vouch for a root hash."""


class NotFoundError(AnchorError):
    """A server answered 404. For a calendar: the commitment is not in a block yet."""
