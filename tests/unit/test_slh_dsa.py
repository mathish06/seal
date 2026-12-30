# SPDX-License-Identifier: AGPL-3.0-or-later
"""SLH-DSA-SHA2-128s through liboqs: real keys, real signatures (a third of a second each)."""

import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from seal.core.signature import PublicKey
from seal.signers import slh_dsa
from seal.signers.errors import SignerError
from seal.signers.slh_dsa import ALG, CONTEXT, SlhDsaSigner, trusted, verify_slh_dsa

MESSAGE = b'{"format":"seal-tree-head"}'


@pytest.fixture(scope="module")
def key() -> SlhDsaSigner:
    return SlhDsaSigner.generate()


@pytest.fixture(scope="module")
def signature(key: SlhDsaSigner) -> bytes:
    return key.sign(MESSAGE)


def flip(value: bytes, position: int = 0) -> bytes:
    changed = bytearray(value)
    changed[position] ^= 1
    return bytes(changed)


def test_sizes_are_those_of_fips_205(key: SlhDsaSigner, signature: bytes) -> None:
    assert key.public_key.alg == ALG == "slh-dsa-sha2-128s"
    assert len(key.public_key.key) == 32
    assert len(key.secret_key) == 64
    assert len(signature) == 7856


def test_a_signature_verifies(key: SlhDsaSigner, signature: bytes) -> None:
    assert verify_slh_dsa(key.public_key, MESSAGE, signature)
    assert trusted(key.public_key).verify(key.public_key, MESSAGE, signature)


@pytest.mark.parametrize(
    ("message", "change"),
    [
        (flip(MESSAGE), lambda signature: signature),
        (MESSAGE + b" ", lambda signature: signature),
        (MESSAGE, lambda signature: flip(signature)),
        (MESSAGE, lambda signature: flip(signature, -1)),
        (MESSAGE, lambda signature: signature[:-1]),
        (MESSAGE, lambda signature: signature + b"\0"),
        (MESSAGE, lambda _: bytes(7856)),
    ],
    ids=["message", "longer-message", "first-byte", "last-byte", "short", "long", "zeros"],
)
def test_any_change_is_rejected(
    key: SlhDsaSigner, signature: bytes, message: bytes, change: object
) -> None:
    assert callable(change)
    assert not verify_slh_dsa(key.public_key, message, change(signature))


def test_another_key_is_rejected(signature: bytes) -> None:
    other = SlhDsaSigner.generate()

    assert not verify_slh_dsa(other.public_key, MESSAGE, signature)


def test_the_context_is_part_of_the_signature(key: SlhDsaSigner, signature: bytes) -> None:
    """A signature made by the same key for another use never passes for a tree head."""
    import oqs  # loaded by then: the key fixture went through slh_dsa._oqs

    name = "SLH_DSA_PURE_SHA2_128S"
    with oqs.Signature(name, key.secret_key) as raw:
        without_context = raw.sign(MESSAGE)
        other_context = raw.sign_with_ctx_str(MESSAGE, b"seal-something-else")
    with oqs.Signature(name) as raw:
        assert raw.verify_with_ctx_str(MESSAGE, signature, CONTEXT, key.public_key.key)
        assert not raw.verify(MESSAGE, signature, key.public_key.key)

    assert not verify_slh_dsa(key.public_key, MESSAGE, without_context)
    assert not verify_slh_dsa(key.public_key, MESSAGE, other_context)


def test_signing_is_randomized(key: SlhDsaSigner, signature: bytes) -> None:
    """Hedged signing (FIPS 205): fresh randomness each time, both signatures valid."""
    again = key.sign(MESSAGE)

    assert again != signature
    assert verify_slh_dsa(key.public_key, MESSAGE, again)


@pytest.mark.usefixtures("ed25519")
def test_a_key_of_another_algorithm_is_never_verified(key: SlhDsaSigner, signature: bytes) -> None:
    assert not verify_slh_dsa(PublicKey("ed25519", key.public_key.key), MESSAGE, signature)


def test_a_key_whose_halves_disagree_is_refused(key: SlhDsaSigner) -> None:
    other = SlhDsaSigner.generate()

    with pytest.raises(SignerError, match="does not match"):
        SlhDsaSigner(other.public_key.key, key.secret_key)
    with pytest.raises(SignerError, match="wrong size"):
        SlhDsaSigner(key.public_key.key, key.secret_key[:-1])
    with pytest.raises(SignerError, match="wrong size"):
        SlhDsaSigner(key.public_key.key + b"\0", key.secret_key)


def test_a_faulty_signature_is_never_returned(
    key: SlhDsaSigner, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A fault during signing can yield a wrong signature, and some faults leak the key
    through it: the signer checks what liboqs returns."""
    real = slh_dsa._oqs()

    class Faulty:
        def __init__(self, *args: object) -> None:
            self._sig = real.Signature(*args)

        def __enter__(self) -> "Faulty":
            self._sig.__enter__()
            return self

        def __exit__(self, *exc: object) -> None:
            self._sig.__exit__(*exc)

        def sign_with_ctx_str(self, message: bytes, context: bytes) -> bytes:
            signature = bytearray(self._sig.sign_with_ctx_str(message, context))
            signature[100] ^= 1
            return bytes(signature)

        def verify_with_ctx_str(self, *args: object) -> bool:
            return bool(self._sig.verify_with_ctx_str(*args))

    monkeypatch.setattr(slh_dsa, "_oqs", lambda: SimpleNamespace(Signature=Faulty))

    with pytest.raises(SignerError, match="invalid signature"):
        key.sign(b"a tree head")


def test_the_private_key_never_shows(key: SlhDsaSigner) -> None:
    for text in (repr(key), str(key)):
        assert key.secret_key.hex() not in text
        assert key.public_key.log_id.hex() in text


@pytest.mark.usefixtures("no_oqs_import")
def test_missing_liboqs_is_reported_and_never_built(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Without the check, importing oqs would clone and build liboqs from the network."""
    monkeypatch.setenv("OQS_INSTALL_PATH", str(tmp_path))
    monkeypatch.setattr(slh_dsa.ctypes.util, "find_library", lambda _: None)

    with pytest.raises(SignerError, match=r"install-liboqs\.sh"):
        slh_dsa._oqs.__wrapped__()  # the uncached check


@pytest.mark.usefixtures("no_oqs_import")
@pytest.mark.parametrize("value", ["", ".", "relative/path"])
def test_liboqs_is_never_taken_from_the_current_folder(
    monkeypatch: pytest.MonkeyPatch, value: str
) -> None:
    """A library planted next to a file to verify would run, and could answer for seal."""
    monkeypatch.setenv("OQS_INSTALL_PATH", value)

    with pytest.raises(SignerError, match="OQS_INSTALL_PATH"):
        slh_dsa._oqs.__wrapped__()


@pytest.mark.usefixtures("no_oqs_import")
def test_on_macos_a_library_of_the_current_folder_is_refused(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """There, find_library looks for the bare file name in the current folder first."""
    monkeypatch.delenv("OQS_INSTALL_PATH", raising=False)
    monkeypatch.setattr(slh_dsa.platform, "system", lambda: "Darwin")
    monkeypatch.setattr(slh_dsa.ctypes.util, "find_library", lambda _: "liboqs.dylib")

    with pytest.raises(SignerError, match="current folder"):
        slh_dsa._oqs.__wrapped__()


@pytest.mark.parametrize(
    ("version", "enabled", "error"),
    [("0.16.0", True, "needs liboqs 0.17.0"), ("0.17.0", False, "lacks SLH-DSA")],
)
def test_another_liboqs_is_refused(version: str, enabled: bool, error: str) -> None:
    fake = SimpleNamespace(
        oqs_version=lambda: version,
        is_sig_enabled=lambda _: enabled,
        sig_supports_context=lambda _: True,
    )

    with pytest.raises(SignerError, match=error):
        slh_dsa._check_liboqs(fake)  # type: ignore[arg-type]


def test_using_liboqs_prints_nothing() -> None:
    """liboqs-python logs a line to standard output when imported; scripts read ours."""
    code = (
        "from seal.signers.slh_dsa import SlhDsaSigner, verify_slh_dsa\n"
        "key = SlhDsaSigner.generate()\n"
        "assert verify_slh_dsa(key.public_key, b'm', key.sign(b'm'))\n"
    )
    result = subprocess.run(  # noqa: S603  # fixed command, no shell
        [sys.executable, "-c", code], capture_output=True, check=True, timeout=60
    )

    assert result.stdout == b""
