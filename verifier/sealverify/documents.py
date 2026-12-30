# SPDX-License-Identifier: Apache-2.0
"""Strict readers for untrusted JSON.

A proof comes from whoever wants it to be believed. Anything two parsers could read
differently is refused: duplicate keys, unknown fields, and values with two spellings.
"""

import datetime
import json
import re

from sealverify.errors import InvalidProofError

# The largest integer that every JSON implementation reads exactly.
MAX_INTEGER = 2**53 - 1

# [0-9] and not \d, which also matches the digits of other scripts.
_HEX = re.compile(r"[0-9a-f]*")
_TIMESTAMP = re.compile(r"([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})Z")
_NOT_JSON = object()


def parse_json(raw: bytes, limit: int) -> object:
    # The size is checked first: parsing a huge document is already a cost.
    if len(raw) > limit:
        raise InvalidProofError("the file is too large")
    document = _loads(raw)
    if document is _NOT_JSON:
        raise InvalidProofError("the file is not valid JSON")
    return document


def _loads(raw: bytes) -> object:
    # The decoding error holds the whole document, salt included: it is dropped here, so
    # that the refusal raised by the caller does not carry it along as its context.
    try:
        document: object = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_without_duplicates,
            parse_int=_integer_literal,
            parse_constant=_refuse_constant,
        )
    except (ValueError, RecursionError):
        return _NOT_JSON
    return document


def _without_duplicates(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise InvalidProofError("the file contains a duplicate key")
    return result


def _integer_literal(literal: str) -> int:
    if literal == "-0":
        raise InvalidProofError("the file contains a negative zero")
    return int(literal)


def _refuse_constant(_: str) -> object:
    raise InvalidProofError("NaN and Infinity are not valid JSON")


def obj(
    value: object, name: str, required: set[str], optional: frozenset[str] = frozenset()
) -> dict[str, object]:
    """An object with all the required fields, and no field that is not known."""
    if not isinstance(value, dict):
        raise InvalidProofError(f"{name} must be an object")
    if value.keys() - required - optional:
        raise InvalidProofError(f"unknown field in {name}")
    if missing := sorted(required - value.keys()):
        raise InvalidProofError(f"missing field in {name}: {', '.join(missing)}")
    return value


def string(value: object, name: str) -> str:
    if not isinstance(value, str):
        raise InvalidProofError(f"{name} must be a string")
    return value


def any_integer(value: object, name: str) -> int:
    # true is an int for Python, but not a number for JSON.
    if not isinstance(value, int) or isinstance(value, bool):
        raise InvalidProofError(f"{name} must be an integer")
    return value


def integer(value: object, name: str) -> int:
    number = any_integer(value, name)
    if not 0 <= number <= MAX_INTEGER:
        raise InvalidProofError(f"{name} is out of range")
    return number


def hex_bytes(value: object, name: str, size: int = 32) -> bytes:
    """Lowercase only: with both cases, a proof could change without changing its bytes."""
    text = string(value, name)
    if len(text) != 2 * size or not _HEX.fullmatch(text):
        raise InvalidProofError(f"{name} must be {2 * size} lowercase hexadecimal digits")
    return bytes.fromhex(text)


def timestamp(value: object) -> str:
    """A real date and time, in the only spelling allowed. It is returned as written: those
    are the characters the log signed."""
    text = string(value, "timestamp")
    match = _TIMESTAMP.fullmatch(text)
    if match is None:
        raise InvalidProofError("timestamp must look like 2026-12-12T09:30:00Z")
    if not _is_real_date([int(part) for part in match.groups()]):
        raise InvalidProofError("timestamp is not a real date")
    return text


def _is_real_date(parts: list[int]) -> bool:
    year, month, day, hour, minute, second = parts
    try:
        datetime.datetime(year, month, day, hour, minute, second, tzinfo=datetime.UTC)
    except ValueError:
        return False
    return True
