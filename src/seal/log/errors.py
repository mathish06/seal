# SPDX-License-Identifier: AGPL-3.0-or-later
"""Exceptions raised by the log."""

from seal.core.errors import SealError


class LogError(SealError):
    """The log cannot be opened or used: missing file, unknown schema, unreadable data."""


class InconsistentLogError(SealError):
    """The log contradicts a tree head it published: its past was rewritten."""
