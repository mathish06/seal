# SPDX-License-Identifier: AGPL-3.0-or-later
"""The client of a log server: what seal file --server sends, and what it believes.

Only a leaf hash is sent. Nothing in the answer is trusted: the proof made from it must
verify, with the public key the user obtained beforehand, before it is written.
"""

import json
import re
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Annotated, Final, Self
from urllib.parse import urlsplit

import typer

from seal.anchors.http import send
from seal.console import fail
from seal.core.codec import decode_log_entry, parse_json
from seal.core.digests import FileDigests
from seal.core.errors import InvalidProofError
from seal.core.fields import check_fields, read_integer, read_object
from seal.core.proof import SIGNATURE_ALGORITHMS, LogEntry, Proof
from seal.core.sealing import verify_proof
from seal.core.signature import TrustedKey
from seal.files import read_public_key
from seal.signers.slh_dsa import trusted

_WHO: Final = "the log server"
# The server audits its whole log, waits for the other deposits, and signs.
_TIMEOUT: Final = 60.0
# A signature is 16 KB in hex, and the longest inclusion path 4 KB.
_MAX_ANSWER_SIZE: Final = 64 * 1024
# Deliberately narrow, so that no two parsers can read two hosts in one address: no user
# name, no query, no escape.
_ADDRESS: Final = re.compile(
    r"https?://(\[[0-9a-fA-F:]+\]|[A-Za-z0-9.-]+)(:[0-9]{1,5})?(/[A-Za-z0-9._~/-]*)?"
)

ServerAddress = Annotated[
    str | None,
    typer.Option(
        "--server",
        metavar="URL",
        show_default=False,
        help="Seal in the log of this server instead of yours. It only receives a salted "
        "hash. This uses the network, and needs --key.",
    ),
]
ServerKey = Annotated[
    Path | None,
    typer.Option(
        "--key",
        show_default=False,
        help="With --server: the public key of its log, obtained from someone you trust.",
    ),
]


@dataclass(frozen=True, slots=True)
class RemoteLog:
    """A log server, and the key its answers must be signed with."""

    address: str
    key: TrustedKey

    @classmethod
    def from_options(cls, server: str | None, key_path: Path | None, *, log: bool) -> Self | None:
        """What --server and --key name, None without them. Ends with a message if they
        cannot be used, before anything is hashed or sent."""
        if server is None:
            if key_path is not None:
                fail("--key goes with --server: your own log has its key")
            return None
        if log:
            fail("--server and --log name two logs: choose one")
        if key_path is None:
            fail(
                "--server needs --key, the public key of its log: without it, nothing would "
                "tell a proof of this server from a forged one"
            )
        if not _is_address(server):  # not repeated: it may hold a password
            fail("--server is not the address of a log server, such as https://example.org")
        try:
            key = trusted(read_public_key(key_path))
        except OSError as error:
            fail(f"cannot read the key: {error.strerror}")
        return cls(server.rstrip("/"), key)

    def append(self, leaf_hash: bytes) -> LogEntry:
        """Ask the server to add a leaf. The entry returned is well formed, nothing more:
        pass the proof made from it to check."""
        self._check_library()
        request = urllib.request.Request(  # noqa: S310 (the scheme is checked by send)
            f"{self.address}/seal",
            data=json.dumps({"leaf_hash": leaf_hash.hex()}).encode(),
            headers={"Content-Type": "application/json"},
        )
        answer = send(request, _WHO, _TIMEOUT, _MAX_ANSWER_SIZE)
        try:
            document = read_object(parse_json(answer, _MAX_ANSWER_SIZE), "answer")
            check_fields(document, "answer", {"id", "log"})
            entry = decode_log_entry(document["log"])
            if read_integer(document["id"], "id") != entry.leaf_index:
                raise InvalidProofError("id is not the index of the entry")
        except InvalidProofError as error:
            raise InvalidProofError(f"{_WHO} sent an unusable answer: {error}") from None
        return entry

    def check(self, proof: Proof, digests: FileDigests) -> None:
        """Raise unless the proof verifies as it will for anyone holding the key."""
        try:
            verify_proof(proof, digests, trusted_key=self.key)
        except InvalidProofError as error:
            raise InvalidProofError(f"{_WHO} sent an entry that does not hold: {error}") from None

    def _check_library(self) -> None:
        """Raise SignerError now if signatures cannot be checked here: after the deposit,
        the entry would be lost."""
        key = self.key.key
        self.key.verify(key, b"", bytes(SIGNATURE_ALGORITHMS[key.alg][1]))


def _is_address(text: str) -> bool:
    if not _ADDRESS.fullmatch(text):
        return False
    try:
        return urlsplit(text).port != 0
    except ValueError:  # a port or an IPv6 address out of range
        return False
