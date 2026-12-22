# SPDX-License-Identifier: AGPL-3.0-or-later
"""Typed readers for the fields of an untrusted JSON document.

Each accepts a single spelling of a value, and names the field in its error, never the
content.
"""

import base64
import re
from datetime import datetime

from seal.core.errors import InvalidProofError

# Lowercase only: if both cases were accepted, a file could be altered without changing
# the proof it holds. The length is checked apart, against the size the field must have.
_HEX = re.compile(r"[0-9a-f]*")
_TIMESTAMP = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")

type JsonObject = dict[str, object]


def check_fields(
    value: JsonObject,
    name: str,
    expected: set[str],
    optional: frozenset[str] | set[str] = frozenset(),
) -> None:
    unexpected = value.keys() - expected - optional
    if unexpected:
        raise InvalidProofError(f"unknown field in {name}")
    if missing := sorted(expected - value.keys()):
        raise InvalidProofError(f"missing field in {name}: {', '.join(missing)}")


def read_object(value: object, name: str) -> JsonObject:
    if not isinstance(value, dict):
        raise InvalidProofError(f"{name} must be an object")
    return value


def read_string(value: object, name: str) -> str:
    if not isinstance(value, str):
        raise InvalidProofError(f"{name} must be a string")
    return value


def read_integer(value: object, name: str) -> int:
    # bool is a subclass of int in Python, but true is not a number in JSON.
    if not isinstance(value, int) or isinstance(value, bool):
        raise InvalidProofError(f"{name} must be an integer")
    return value


def read_hex(value: object, name: str, size: int = 32) -> bytes:
    text = read_string(value, name)
    if len(text) != 2 * size or not _HEX.fullmatch(text):
        raise InvalidProofError(f"{name} must be {2 * size} lowercase hexadecimal digits")
    return bytes.fromhex(text)


def read_base64(value: object, name: str, limit: int) -> bytes:
    """Read standard base64 of at most `limit` bytes.

    Several texts decode to the same bytes (stray bits, a missing padding): only the one
    that encoding gives back is accepted, as for hexadecimal.
    """
    text = read_string(value, name)
    # Checked before decoding: a huge value must not cost a decode.
    if len(text) > 4 * ((limit + 2) // 3):
        raise InvalidProofError(f"{name} is too large")
    # Refused here, not by b64decode: its error would keep the text (see codec._loads).
    if not text.isascii():
        raise InvalidProofError(f"{name} is not valid base64")
    try:
        decoded = base64.b64decode(text, validate=True)
    except ValueError:
        raise InvalidProofError(f"{name} is not valid base64") from None
    if base64.b64encode(decoded).decode("ascii") != text:
        raise InvalidProofError(f"{name} is not canonical base64")
    return decoded


def read_timestamp(value: object) -> datetime:
    text = read_string(value, "timestamp")
    if not _TIMESTAMP.fullmatch(text):
        raise InvalidProofError("timestamp must look like 2026-12-12T09:30:00Z")
    moment = _parse_date(text)
    if moment is None:
        raise InvalidProofError("timestamp is not a real date")
    return moment


def _parse_date(text: str) -> datetime | None:
    """None rather than an error, which can quote the text (see codec._loads)."""
    try:
        return datetime.fromisoformat(text)
    except ValueError:
        return None
