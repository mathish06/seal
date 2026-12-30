# SPDX-License-Identifier: Apache-2.0
"""The command line: verify.py FILE [PROOF] [--key log.pub] [--allow-unsigned].

Exit codes are those of seal verify: 0 valid, 1 the file was altered, 2 no verdict.
"""

import argparse
import os
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import TextIO

from sealverify import report
from sealverify.check import check_file, check_proof
from sealverify.errors import FileMismatchError, VerifierError
from sealverify.files import hash_file, read_bounded
from sealverify.proof import MAX_PROOF_SIZE, MAX_PUBLIC_KEY_SIZE, parse_proof, parse_public_key

VALID, ALTERED, NO_VERDICT = 0, 1, 2
_PROOF_SUFFIX = ".seal.json"


def main(argv: Sequence[str] | None = None) -> int:
    arguments = _parser().parse_args(argv)
    try:
        said = _verify(arguments)
    except FileMismatchError as error:
        return _fail(f"ALTERED: {error}", ALTERED)
    except VerifierError as error:
        return _fail(f"INVALID PROOF: {error}", NO_VERDICT)
    except OSError as error:
        return _fail(f"cannot read the file, its proof or the key: {error.strerror}", NO_VERDICT)
    except Exception:
        # Left to Python, any failure would exit 1, which means "altered". Nothing of the
        # error is printed: it may quote the proof, and the salt with it.
        return _fail("internal error: no verdict", NO_VERDICT)
    return VALID if _write(sys.stdout, said) else NO_VERDICT


class _Help(argparse.Action):
    """argparse exits 0 after the help. A script that checks every file of a folder would
    take a file named "--help" or "-h..." for a verified one: help exits 2 here."""

    def __call__(self, parser: argparse.ArgumentParser, *_: object) -> None:
        parser.print_help(sys.stderr)
        parser.exit(NO_VERDICT)


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="verify.py",
        description="Check a file against its Seal proof, offline.",
        allow_abbrev=False,
        add_help=False,
    )
    parser.add_argument("--help", action=_Help, nargs=0, help="show this help")
    parser.add_argument("file", type=Path)
    parser.add_argument("proof", type=Path, nargs="?", help=f"default: FILE{_PROOF_SUFFIX}")
    parser.add_argument("--key", type=Path, help="public key of the log that signed the proof")
    parser.add_argument(
        "--allow-unsigned",
        action="store_true",
        help="accept a proof without signature, which proves neither date nor origin",
    )
    return parser


def _verify(arguments: argparse.Namespace) -> list[str]:
    """The lines of a VALID report. Anything else raises."""
    path: Path = arguments.file
    proof_path = arguments.proof or path.with_name(path.name + _PROOF_SUFFIX)
    proof = parse_proof(read_bounded(proof_path, MAX_PROOF_SIZE))
    key = None
    if arguments.key is not None:
        key = parse_public_key(read_bounded(arguments.key, MAX_PUBLIC_KEY_SIZE))
    dates = check_proof(proof, key, allow_unsigned=arguments.allow_unsigned)
    check_file(proof, hash_file(path, proof.subject.salt))
    return report.lines(proof, dates)


def _fail(message: str, code: int) -> int:
    _write(sys.stderr, [message])
    return code


def _write(stream: TextIO | None, said: list[str]) -> bool:
    """Write without letting the output change the verdict: an unencodable character or a
    closed pipe would otherwise end the program with code 1."""
    if stream is None:  # the descriptor was closed before Python started
        return False
    encoding = stream.encoding or "utf-8"
    try:
        for line in said:
            stream.write(line.encode(encoding, "backslashreplace").decode(encoding) + "\n")
        stream.flush()
    except OSError:
        # Python flushes again on exit: give it somewhere to write.
        os.dup2(os.open(os.devnull, os.O_WRONLY), stream.fileno())
        return False
    return True
