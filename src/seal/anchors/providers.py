# SPDX-License-Identifier: AGPL-3.0-or-later
"""One provider for each type of anchor: ask for it, complete it, check it offline.

A new kind of anchor is a new provider in PROVIDERS. request() and complete() use the
network; verify() never does, and is all a verification needs (see Anchors).
"""

from collections.abc import Sequence
from typing import Protocol

from cryptography.x509 import load_pem_x509_certificates

from seal.anchors.errors import AnchorError
from seal.anchors.opentimestamps import submit, upgrade
from seal.anchors.opentimestamps import verify_anchor as verify_opentimestamps
from seal.anchors.rfc3161 import request_anchor
from seal.anchors.rfc3161 import verify_anchor as verify_token
from seal.anchors.tsa import FREETSA, Tsa
from seal.core.anchor import (
    ANCHOR_ORDER,
    OPENTIMESTAMPS,
    RFC3161,
    Anchor,
    AnchorDate,
    OpenTimestampsAnchor,
    Rfc3161Anchor,
    anchor_type,
)


class AnchorProvider(Protocol):
    @property
    def anchor_type(self) -> str: ...

    def request(self, root_hash: bytes) -> Anchor:
        """Return a new anchor of `root_hash`, or raise AnchorError."""
        ...

    def complete(self, anchor: Anchor, root_hash: bytes) -> Anchor:
        """Return `anchor` as complete as it can be made today, or raise AnchorError."""
        ...

    def verify(self, anchor: Anchor, root_hash: bytes) -> AnchorDate:
        """Raise AnchorError unless `anchor` holds for `root_hash`. No network."""
        ...


class OpenTimestampsProvider:
    anchor_type = OPENTIMESTAMPS

    def request(self, root_hash: bytes) -> Anchor:
        return submit(root_hash)

    def complete(self, anchor: Anchor, root_hash: bytes) -> Anchor:
        return upgrade(_opentimestamps(anchor), root_hash)

    def verify(self, anchor: Anchor, root_hash: bytes) -> AnchorDate:
        date = verify_opentimestamps(_opentimestamps(anchor), root_hash)
        if date is None:
            return AnchorDate(time=None)
        return AnchorDate(time=date.time, block_hash=date.block_hash)


class Rfc3161Provider:
    anchor_type = RFC3161

    def __init__(self, tsa: Tsa) -> None:
        self.tsa = tsa

    def request(self, root_hash: bytes) -> Anchor:
        anchor = request_anchor(root_hash, self.tsa.name, self.tsa.url)
        self.verify(anchor, root_hash)  # a token that would not verify is not kept
        return anchor

    def complete(self, anchor: Anchor, root_hash: bytes) -> Anchor:
        self.verify(anchor, root_hash)  # a token is complete from the start
        return anchor

    def verify(self, anchor: Anchor, root_hash: bytes) -> AnchorDate:
        if not isinstance(anchor, Rfc3161Anchor) or anchor.tsa != self.tsa.name:
            raise AnchorError("no trusted root for the time-stamping authority of this anchor")
        roots = load_pem_x509_certificates(self.tsa.root_pem)
        time = verify_token(anchor, root_hash, roots)
        return AnchorDate(time=time, authority=self.tsa.name)


def _opentimestamps(anchor: Anchor) -> OpenTimestampsAnchor:
    if not isinstance(anchor, OpenTimestampsAnchor):
        raise AnchorError("not an opentimestamps anchor")
    return anchor


# In ANCHOR_ORDER, one provider for each type.
PROVIDERS: tuple[AnchorProvider, ...] = (OpenTimestampsProvider(), Rfc3161Provider(FREETSA))


class Anchors:
    """The AnchorVerifier of seal.core: hands each anchor to the provider of its type."""

    def __init__(self, providers: Sequence[AnchorProvider] = PROVIDERS) -> None:
        self._providers = {provider.anchor_type: provider for provider in providers}

    def verify(self, anchor: Anchor, root_hash: bytes) -> AnchorDate:
        provider = self._providers.get(anchor_type(anchor))
        if provider is None:
            raise AnchorError(f"cannot check an anchor of type {anchor_type(anchor)}")
        return provider.verify(anchor, root_hash)


def complete_anchors(
    root_hash: bytes,
    anchors: tuple[Anchor, ...],
    providers: Sequence[AnchorProvider] = PROVIDERS,
) -> tuple[tuple[Anchor, ...], list[AnchorError]]:
    """Request the anchors that are missing and complete the others.

    Return them with what failed. A failure leaves that anchor as it was, or absent, and
    does not stop the others: an anchor already there is never lost.
    """
    present = {anchor_type(anchor): anchor for anchor in anchors}
    failures: list[AnchorError] = []
    for provider in providers:
        anchor = present.get(provider.anchor_type)
        try:
            present[provider.anchor_type] = (
                provider.request(root_hash)
                if anchor is None
                else provider.complete(anchor, root_hash)
            )
        except AnchorError as error:
            failures.append(error)
    return tuple(present[kind] for kind in ANCHOR_ORDER if kind in present), failures
