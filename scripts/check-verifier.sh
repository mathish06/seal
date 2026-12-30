#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# The criterion of milestone 5: the standalone verifier accepts a signed proof, and a real
# anchored one, in an environment built from its own dependencies only, where the seal
# package is absent, and refuses an altered file. It needs liboqs (scripts/install-liboqs.sh).
set -euo pipefail

cd "$(dirname "$0")/.."
work="$(mktemp -d)"
trap 'rm -f -- "$work"/{document,altered,document.seal.json,log.pub,errors,anchored,anchored.seal.json,anchored.pub}; rmdir -- "$work"' EXIT

python3 - "$work" <<'PY'
import hashlib
import json
import sys
from pathlib import Path

work = Path(sys.argv[1])
vectors = json.loads(Path("tests/vectors/signed_heads.json").read_text(encoding="utf-8"))
case = vectors["proofs"][0]
content = bytes.fromhex(case["content"])
(work / "document").write_bytes(content)
(work / "altered").write_bytes(content + b"!")
(work / "document.seal.json").write_text(case["proof"], encoding="utf-8")
key = {name: vectors[name] for name in ("alg", "public_key", "log_id")}
key |= {"format": "seal-public-key", "version": 1}
(work / "log.pub").write_text(json.dumps(key), encoding="utf-8")

real = json.loads(Path("tests/vectors/anchored_proof.json").read_text(encoding="utf-8"))
(work / "anchored").write_bytes(bytes.fromhex(real["content"]))
(work / "anchored.seal.json").write_text(real["proof"], encoding="utf-8")
real_key = {"format": "seal-public-key", "version": 1, "alg": "slh-dsa-sha2-128s"}
public_key = bytes.fromhex(real["public_key"])
log_id = hashlib.sha256(b"slh-dsa-sha2-128s\0" + public_key).hexdigest()
real_key |= {"public_key": real["public_key"], "log_id": log_id}
(work / "anchored.pub").write_text(json.dumps(real_key), encoding="utf-8")
PY

# --no-config: nothing found in a folder may change which interpreter or index is used.
verify() {
    uv run --no-config --locked --script verifier/verify.py "$@"
}

verify "$work/document" --key "$work/log.pub"
verify "$work/anchored" --key "$work/anchored.pub"
status=0
verify "$work/altered" "$work/document.seal.json" --key "$work/log.pub" \
    2>"$work/errors" || status=$?
cat "$work/errors" >&2
if [ "$status" -ne 1 ] || ! grep -q '^ALTERED:' "$work/errors"; then
    echo "an altered file must be reported ALTERED with exit code 1, not $status" >&2
    exit 1
fi
