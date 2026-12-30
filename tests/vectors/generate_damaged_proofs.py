# SPDX-License-Identifier: AGPL-3.0-or-later
"""Write damaged_proofs.json: small edits of two signed proofs, one with anchors and one with
an inclusion path, and whether the standalone Python verifier still accepts the result,
anchors not checked.

Run from the repository: uv run python tests/vectors/generate_damaged_proofs.py
"""

import dataclasses
import json
import random
import re
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).parent
sys.path.insert(0, str(HERE.parent.parent / "verifier"))

from sealverify.check import check_file, check_proof  # noqa: E402
from sealverify.errors import FileMismatchError, VerifierError  # noqa: E402
from sealverify.files import hash_file  # noqa: E402
from sealverify.proof import parse_proof  # noqa: E402

REPLACEMENTS = [
    *("null", "true", "0", "1", "-1", "-0", "1.0", "1e0", "01", "9007199254740992", "1" * 30),
    *('""', '"a"', '"\\ud800"', '"\\ud83d\\ude00"', '"é"', '"a\\/b"', '"a\\u0000"', '".."'),
    *("{}", "[]", '{"a":1}', "[1]", '"2024-02-30T00:00:00Z"', '"0000-01-01T00:00:00Z"'),
]
INSERTIONS = [" ", "\n", "\t", "\u00a0", "\ufeff", ",", '"', "\\", "0", "a", "A", "}", "]", "é"]
TOKEN = re.compile(r'"(?:[^"\\]|\\.)*"|-?[0-9]+')


def edits(proof: str, rng: random.Random) -> list[tuple[int, int, str]]:
    tokens = [match.span() for match in TOKEN.finditer(proof)]
    chosen = [(start, end - start, new) for start, end in tokens for new in REPLACEMENTS]
    chosen = rng.sample(chosen, 600)
    for start, end in tokens:
        # Long strings are hex or base64: their first and last characters matter, and a few.
        places = {start, start + 1, end - 2, end - 1, end, rng.randrange(start, end)}
        chosen += [(place, rng.choice([0, 1]), rng.choice(INSERTIONS)) for place in sorted(places)]
        chosen.append((start, end - start, ""))
        # The same string written with an escape: another text, the same proof.
        if proof[start] == '"' and end - start > 2 and proof[start + 1].isalnum():
            chosen.append((start + 1, 1, f"\\u{ord(proof[start + 1]):04x}"))
    return chosen


def accepted(text: str, key: bytes, content: Path) -> bool:
    """The verdict of the standalone verifier, but for the anchors."""
    try:
        proof = dataclasses.replace(parse_proof(text.encode("utf-8")), anchors=())
        check_proof(proof, key, allow_unsigned=False)
        check_file(proof, hash_file(content, proof.subject.salt))
    except (VerifierError, FileMismatchError):
        return False
    return True


def bases() -> list[dict[str, str]]:
    anchored = json.loads((HERE / "anchored_proof.json").read_text(encoding="utf-8"))
    signed = json.loads((HERE / "signed_heads.json").read_text(encoding="utf-8"))
    names = ("public_key", "content", "proof")
    return [
        {name: anchored[name] for name in names},
        {"public_key": signed["public_key"]} | {n: signed["proofs"][0][n] for n in names[1:]},
    ]


def main() -> None:
    rng, groups = random.Random(6), []  # noqa: S311
    for base in bases():
        with tempfile.TemporaryDirectory() as folder:
            content = Path(folder) / "content"
            content.write_bytes(bytes.fromhex(base["content"]))
            proof, key = base["proof"], bytes.fromhex(base["public_key"])
            lines = [
                json.dumps({"at": at, "remove": remove, "insert": new, "accepted": verdict})
                for at, remove, new in edits(proof, rng)
                if (edited := proof[:at] + new + proof[at + remove :]) != proof
                for verdict in [accepted(edited, key, content)]
            ]
        fields = ", ".join(f"{json.dumps(k)}: {json.dumps(v)}" for k, v in base.items())
        groups.append(f'{{{fields},\n"cases": [\n' + ",\n".join(lines) + "\n]}")
    description = json.dumps(
        "Edits of signed proofs, by character: at `at`, `remove` characters are replaced with "
        "`insert`. accepted: whether the signature, the path and the file still hold for the "
        "standalone Python verifier. Anchors are read but not checked."
    )
    text = f'{{"description": {description},\n"groups": [\n' + ",\n".join(groups) + "\n]}\n"
    (HERE / "damaged_proofs.json").write_text(text, encoding="utf-8")


if __name__ == "__main__":
    main()
