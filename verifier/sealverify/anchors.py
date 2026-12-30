# SPDX-License-Identifier: Apache-2.0
"""What a checked anchor says."""

import datetime
from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class AnchorDate:
    """The time by which the root hash existed, and who says so. No time means a pending
    anchor, which dates nothing."""

    time: datetime.datetime | None
    authority: str | None = None
    block_hash: bytes | None = None
