# SPDX-License-Identifier: AGPL-3.0-or-later
"""seal verify: check a file against its proof, offline, and say what the verdict rests on.

Exit codes are those of seal.cli: 0 valid, 1 altered or the log rewritten, 2 no verdict.
"""

import hmac
import sqlite3
from pathlib import Path
from typing import Annotated

import typer

from seal.console import EXIT_FAILED, fail, format_time, printable, say
from seal.core.codec import MAX_PROOF_SIZE, MAX_PUBLIC_KEY_SIZE, decode_proof, decode_public_key
from seal.core.digests import hash_chunks
from seal.core.errors import FileMismatchError, InvalidProofError, SealError
from seal.core.proof import Proof, TreeHead
from seal.core.sealing import verify_proof
from seal.core.signature import PublicKey, TrustedKey
from seal.files import InputFile, default_proof_path, read_chunks
from seal.log.errors import InconsistentLogError, LogError
from seal.log_commands import default_log_path, open_log
from seal.signers.errors import SignerError
from seal.signers.slh_dsa import trusted

LIMITS = (
    "This proof is not signed: it guarantees neither the origin nor the date of the file, "
    "anyone could have created it at any time."
)
SIGNED = (
    "The date is authenticated by the key of the log, as far as you trust that key: "
    "whoever holds it could sign any date, until tree heads are anchored."
)
LOCAL_TRUST = (
    "This proof is not signed: your log vouches for it to you alone. To anyone else it "
    "proves neither the origin nor the date of the file."
)
UNSIGNED = (
    "this proof is not signed, so nothing vouches for its date or its origin: anyone can "
    "write one for any file. Add --allow-unsigned to check the file against it anyway"
)

ProofArgument = Annotated[
    Path | None, typer.Argument(metavar="PROOF", help="Default: PATH.seal.json")
]
TrustedLog = Annotated[
    Path | None,
    typer.Option("--log", show_default=False, help="Check the tree head against this log."),
]
KeyOption = Annotated[
    Path | None,
    typer.Option(
        "--key",
        show_default=False,
        help="Public key of the log that signed the proof (seal log key prints it). "
        "Default: the key of your log.",
    ),
]
AllowUnsigned = Annotated[
    bool,
    typer.Option(
        "--allow-unsigned",
        help="Accept a proof without signature, which proves neither date nor origin.",
    ),
]


def verify_file(
    path: InputFile,
    proof_path: ProofArgument = None,
    log_path: TrustedLog = None,
    key_path: KeyOption = None,
    allow_unsigned: AllowUnsigned = False,
) -> None:
    """Check a file against its proof, offline."""
    try:
        proof = _read_proof(proof_path or default_proof_path(path))
        if proof.log.tree_head.signature is None and not allow_unsigned:
            raise InvalidProofError(UNSIGNED)
        key = _trusted_key(proof, key_path, log_path)
        head = None if log_path is None else _trusted_head(log_path, proof)
        verify_proof(proof, hash_chunks(proof.subject.salt, read_chunks(path)), head, key)
    except OSError as error:
        fail(f"cannot read the file, its proof or the key: {error.strerror}")
    except FileMismatchError as error:
        fail(f"ALTERED: {error}", EXIT_FAILED)
    except SignerError as error:
        fail(f"cannot check the signature: {error}")
    except InvalidProofError as error:
        fail(f"INVALID PROOF: {error}{_hint(log_path, key_path, error)}")
    except SealError as error:
        fail(f"INVALID PROOF: {error}")
    say("VALID: the file matches this proof, byte for byte.")
    _report(proof, head, key, _key_source(key_path, log_path))


def _key_source(key_path: Path | None, log_path: Path | None) -> str:
    if key_path is not None:
        return "--key"
    return "your log" if log_path is None else "the log given with --log"


def _report(
    proof: Proof, trusted_head: TreeHead | None, key: TrustedKey | None, key_source: str
) -> None:
    """Say what the verdict rests on, and what it does not cover."""
    head = proof.log.tree_head
    filename = f"filename {printable(proof.subject.filename)}"
    if key is None and trusted_head is None:
        say(LIMITS)
        say(f"Not authenticated: {filename}, timestamp {format_time(head.timestamp)}")
        return
    where = "recorded in your log" if key is None else f"signed by the log {key.key.log_id.hex()}"
    say(
        f"Entry {proof.log.leaf_index} of the {head.tree_size} entries {where} "
        f"on {format_time(head.timestamp)}."
    )
    if key is not None:
        say(f"Key of the log: taken from {key_source}.")
        say(SIGNED)
        if trusted_head is not None:
            say("Your log holds this very tree head, signed by its key.")
    elif trusted_head is not None:
        # Unsigned: only the log vouches for the head, and a log rewritten as a whole
        # would agree with itself.
        say(LOCAL_TRUST)
        say(
            "The log agrees with itself, but a log rewritten as a whole would too: compare "
            "it with a tree head you kept elsewhere, using seal log check."
        )
    say(f"Not authenticated: {filename}")


def _trusted_key(proof: Proof, key_path: Path | None, log_path: Path | None) -> TrustedKey | None:
    """The key that must have signed the proof: --key, else the key of the local log.

    None for an unsigned proof. A key given for an unsigned proof is refused: the user
    expects a signature to be checked, and there is none.
    """
    signed = proof.log.tree_head.signature is not None
    if key_path is not None:
        if not signed:
            raise InvalidProofError("this proof is not signed, so --key cannot check it")
        given = _read_public_key(key_path)
        if log_path is not None:
            _check_same_log(given, log_path)
        return trusted(given)
    if not signed:
        return None
    # A log named with --log must exist; the default one may not, on another computer.
    key = _key_of_log(log_path or default_log_path(), required=log_path is not None)
    if key is None:
        raise InvalidProofError("this proof is signed: checking it needs the key of its log")
    return trusted(key)


def _check_same_log(key: PublicKey, log_path: Path) -> None:
    """--key and --log must name one log: otherwise the report would say that the log
    holds a head signed by its key, when another key signed it."""
    of_log = _key_of_log(log_path, required=True)
    if of_log is None or not hmac.compare_digest(of_log.log_id, key.log_id):
        raise InvalidProofError("--key is not the key of the log given with --log")


def _key_of_log(path: Path, *, required: bool) -> PublicKey | None:
    if not required and not path.exists():
        return None
    with open_log(path, create=False) as log:
        try:
            return log.public_key()
        except InconsistentLogError as error:
            fail(f"THE LOG WAS TAMPERED WITH: {error}.", EXIT_FAILED)
        except (LogError, sqlite3.Error, UnicodeError):
            fail("cannot read the log")


def _read_public_key(path: Path) -> PublicKey:
    with path.open("rb") as stream:
        raw = stream.read(MAX_PUBLIC_KEY_SIZE + 1)
    try:
        return decode_public_key(raw)
    except SealError as error:
        fail(f"cannot use the key: {error}")


def _trusted_head(log_path: Path, proof: Proof) -> TreeHead:
    """Read, from a log the user trusts, the tree head the proof claims to belong to.

    The whole log is audited first: every head is recomputed from the leaves.
    """
    with open_log(log_path, create=False) as log:
        try:
            head = log.trusted_head(proof.log.tree_head.tree_size)
        except InconsistentLogError as error:
            fail(
                f"THE LOG WAS REWRITTEN: {error}. Nothing can be verified against it.",
                EXIT_FAILED,
            )
        except SignerError as error:
            fail(f"cannot check the signatures of the log: {error}")
        except (LogError, sqlite3.Error, UnicodeError):
            fail("cannot read the log")
    if head is None:
        raise InvalidProofError("this proof does not come from this log")
    return head


def _hint(log_path: Path | None, key_path: Path | None, error: InvalidProofError) -> str:
    """Point to --log or --key when the proof is fine but needs something to trust."""
    text = str(error)
    if log_path is None and "trusted tree head" in text:
        default = printable(str(default_log_path()))
        return f". Verify it with --log, for instance --log {default}"
    if key_path is None and ("key of its log" in text or "another log" in text):
        return ". Verify it with --key and the public key of the log that signed it"
    return ""


def _read_proof(path: Path) -> Proof:
    # One byte over the limit is enough for decode_proof to refuse an oversized file.
    with path.open("rb") as stream:
        return decode_proof(stream.read(MAX_PROOF_SIZE + 1))
