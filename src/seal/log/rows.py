# SPDX-License-Identifier: AGPL-3.0-or-later
"""Tree heads as the log stores them, read back without trusting the file.

Seal never writes a malformed row: one can only come from tampering.
"""

from datetime import UTC, datetime
from typing import Final

from seal.core.errors import InvalidProofError
from seal.core.proof import Signature, TreeHead
from seal.log.errors import InconsistentLogError

TIMESTAMP_FORMAT: Final = "%Y-%m-%dT%H:%M:%SZ"
TIMESTAMP_LENGTH: Final = len("2026-01-01T00:00:00Z")

# Without signatures: nearly 8 KB each, which an audit of sizes, roots and times never
# needs. SQLite then leaves the overflow pages that hold them unread.
HEADS: Final = "SELECT tree_size, root_hash, timestamp, NULL FROM tree_heads ORDER BY tree_size"
SIGNED_HEADS: Final = (
    "SELECT tree_size, root_hash, timestamp, signature FROM tree_heads ORDER BY tree_size"
)

_FORGED: Final = "the log holds a tree head that seal never wrote"


def format_timestamp(moment: datetime) -> str:
    return moment.astimezone(UTC).strftime(TIMESTAMP_FORMAT)


def head_from_row(row: tuple[object, ...], alg: str | None) -> TreeHead:
    """Read a stored head: signed with `alg`, or without its signature if `alg` is None."""
    tree_size, root_hash, timestamp, value = row
    if not isinstance(tree_size, int) or not isinstance(root_hash, bytes):
        raise InconsistentLogError(_FORGED)
    if not isinstance(timestamp, str):
        raise InconsistentLogError(_FORGED)
    try:
        moment = datetime.strptime(timestamp, TIMESTAMP_FORMAT).replace(tzinfo=UTC)
    except ValueError:
        raise InconsistentLogError("the log holds a timestamp that seal never wrote") from None
    try:
        return TreeHead(tree_size, root_hash, moment, _signature(alg, value))
    except InvalidProofError:
        raise InconsistentLogError(_FORGED) from None


def _signature(alg: str | None, value: object) -> Signature | None:
    if alg is None:
        return None
    if not isinstance(value, bytes):
        raise InconsistentLogError(_FORGED)
    return Signature(alg=alg, value=value)
