#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# /// script
# requires-python = ">=3.12,<3.13"
# dependencies = [
#     "blake3==1.0.12",
#     "cryptography==51.0.1",
#     "liboqs-python==0.17.0",
#     "opentimestamps==0.5.0",
#     "rfc3161-client==1.0.9",
#     "rfc8785==0.1.4",
# ]
# ///
"""Check a file against its Seal proof, without the software that made it.

uv run --no-config --locked --script verifier/verify.py FILE [PROOF] --key log.pub

Run it from a folder you control, never from the one you were sent: uv may run a Python
interpreter found in the current folder, which would then answer in place of this script.
"""

import sys

try:
    from sealverify.cli import main
except Exception:
    # Python would exit 1, which means "altered", for a missing dependency too.
    sys.stderr.write("cannot load the verifier or its dependencies: no verdict\n")
    sys.exit(2)

sys.exit(main())
