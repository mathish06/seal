# SPDX-License-Identifier: AGPL-3.0-or-later
"""Generate anchor_format.json without the seal package: how a proof file spells anchors.

The values are placeholders, not real time-stamps: these vectors say which files are well
formed, not which anchors are true. Run it from the repository root:

    uv run python tests/vectors/generate_anchor_format.py > tests/vectors/anchor_format.json
"""

import base64
import json
import sys
from pathlib import Path
from typing import Any

# A valid proof without anchors, frozen in milestone 1.
BASE = json.loads(Path("tests/vectors/proofs_valid.json").read_text(encoding="utf-8"))["cases"][0]
OTS = base64.b64encode(b"placeholder ots file").decode()  # ends with "="
TOKEN = base64.b64encode(b"placeholder token").decode()
PENDING = {"type": "opentimestamps", "status": "pending", "ots": OTS}
CONFIRMED = {**PENDING, "status": "confirmed", "block_header": bytes(range(80)).hex()}
STAMPED = {"type": "rfc3161", "tsa": "freetsa.org", "token": TOKEN}
LARGEST = base64.b64encode(bytes(16 * 1024)).decode()
TOO_LARGE = base64.b64encode(bytes(16 * 1024 + 1)).decode()

VALID: dict[str, Any] = {
    "pending": [PENDING],
    "confirmed": [CONFIRMED],
    "stamped": [STAMPED],
    "pending and stamped": [PENDING, STAMPED],
    "confirmed and stamped": [CONFIRMED, STAMPED],
    "token of 16384 bytes": [{**STAMPED, "token": LARGEST}],
}
INVALID: dict[str, Any] = {
    "null instead of no anchors": None,
    "empty array instead of no anchors": [],
    "wrong order": [STAMPED, PENDING],
    "two anchors of one type": [STAMPED, STAMPED],
    "pending and confirmed": [PENDING, CONFIRMED],
    "unknown type": [{**STAMPED, "type": "other"}],
    "unknown status": [{**PENDING, "status": "done"}],
    "unknown field": [{**STAMPED, "note": "x"}],
    "missing token": [{"type": "rfc3161", "tsa": "freetsa.org"}],
    "pending with a block header": [{**CONFIRMED, "status": "pending"}],
    "confirmed without a block header": [{**PENDING, "status": "confirmed"}],
    "block header of 79 bytes": [{**CONFIRMED, "block_header": bytes(79).hex()}],
    "uppercase block header": [{**CONFIRMED, "block_header": "AB" * 80}],
    "empty ots": [{**PENDING, "ots": ""}],
    "base64 without padding": [{**PENDING, "ots": OTS.rstrip("=")}],
    "base64 with stray bits": [{**PENDING, "ots": "AB=="}],
    "base64 with a line break": [{**PENDING, "ots": OTS + "\n"}],
    "URL-safe base64": [{**STAMPED, "token": "A-_="}],
    "token of 16385 bytes": [{**STAMPED, "token": TOO_LARGE}],
    "uppercase tsa": [{**STAMPED, "tsa": "FreeTSA.org"}],
    "tsa with a scheme": [{**STAMPED, "tsa": "https://freetsa.org"}],
}


def canonical(anchors: object) -> str:
    # For ASCII keys and integers, RFC 8785 is: sorted keys and no whitespace.
    document = {**json.loads(BASE["proof"]), "anchors": anchors}
    return json.dumps(document, sort_keys=True, separators=(",", ":"))


def cases(source: dict[str, Any]) -> list[dict[str, str]]:
    return [{"name": name, "proof": canonical(anchors)} for name, anchors in source.items()]


description = (
    "proof is the text of a .seal.json file with anchors. valid: must be read, and written "
    "back as the same text. invalid: must be rejected when it is read. The anchors are "
    "placeholders: a valid case is well formed, but dates nothing."
)
result = {"description": description, "valid": cases(VALID), "invalid": cases(INVALID)}
sys.stdout.write(json.dumps(result, indent=1) + "\n")
