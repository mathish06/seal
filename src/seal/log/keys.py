# SPDX-License-Identifier: AGPL-3.0-or-later
"""The key of a log: one key, one log, as in Certificate Transparency.

The log records its public key when it is created, and never another one: a log signed by
two keys would leave a verifier unable to tell which heads to trust. Changing keys means
starting a new log. The signature algorithm reaches the log through LogKeys, injected by
the caller (seal.signers.key_file.KeyFile), so that the log never depends on liboqs.
"""

import hmac
from typing import Protocol

from seal.core.errors import InvalidProofError
from seal.core.proof import TreeHead
from seal.core.signature import PublicKey, Signer, TrustedKey, check_head_signature
from seal.log.errors import InconsistentLogError, LogError
from seal.log.store import LogStore


class LogKeys(Protocol):
    """How the signatures of one log are checked, and where its private key is kept."""

    def verify(self, key: PublicKey, message: bytes, signature: bytes) -> bool: ...

    def create_signer(self) -> Signer:
        """Make and keep the key of a new log. FileExistsError if one is already kept."""
        ...

    def load_signer(self) -> Signer:
        """The kept key of an existing log."""
        ...


def signing_key(store: LogStore, keys: LogKeys) -> Signer:
    """The signer of the log, made and recorded first if the log has no key yet.

    The key is made while the write lock is held: two processes creating the same log at
    the same moment cannot record two keys.
    """
    with store.transaction():
        recorded = store.public_key()
        if recorded is None:
            try:
                signer = keys.create_signer()
            except FileExistsError:
                raise LogError(
                    "a private key file is already there, for a log that does not exist: "
                    "restore the log it belongs to, or move the key away to start a new log"
                ) from None
            store.set_public_key(signer.public_key)
            return signer
    signer = keys.load_signer()
    if not hmac.compare_digest(signer.public_key.log_id, recorded.log_id):
        raise LogError("the private key file next to the log is not the key of this log")
    return signer


def check_signed(head: TreeHead, key: PublicKey, keys: LogKeys) -> None:
    """Raise InconsistentLogError unless the key of the log signed this stored head."""
    try:
        check_head_signature(head, key.log_id, TrustedKey(key=key, verify=keys.verify))
    except InvalidProofError:
        raise InconsistentLogError(
            f"the tree head of size {head.tree_size} is not signed by the key of the log"
        ) from None
