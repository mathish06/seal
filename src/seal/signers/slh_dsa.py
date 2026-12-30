# SPDX-License-Identifier: AGPL-3.0-or-later
"""SLH-DSA-SHA2-128s (FIPS 205), through liboqs. No cryptography is implemented here.

SLH-DSA is built from hash functions only: its security does not rest on factoring or
discrete logarithms, which a quantum computer would break. The price is size and speed:
7856-byte signatures, a third of a second to sign. Verifying takes under a millisecond.
"""

import contextlib
import ctypes
import ctypes.util
import functools
import hmac
import io
import logging
import os
import platform
from pathlib import Path
from types import ModuleType
from typing import Final

from seal.core.proof import SIGNATURE_ALGORITHMS
from seal.core.signature import PublicKey, TrustedKey
from seal.signers.errors import SignerError

ALG: Final = "slh-dsa-sha2-128s"
# FIPS 205 context string: binds every signature to this one use. A signature that Seal
# makes cannot be replayed where the same key signs something else, and the reverse.
CONTEXT: Final = b"seal-tree-head-v1"
# The C library that scripts/install-liboqs.sh builds. Another version is refused rather
# than trusted: the signatures of a log must not depend on what happens to be installed.
LIBOQS_VERSION: Final = "0.17.0"
PUBLIC_KEY_SIZE, SIGNATURE_SIZE = SIGNATURE_ALGORITHMS[ALG]
# FIPS 205 secret key: SK.seed, SK.prf, then the public key (PK.seed, PK.root).
SECRET_KEY_SIZE: Final = 64

_OQS_NAME: Final = "SLH_DSA_PURE_SHA2_128S"
_MISSING: Final = "liboqs is not installed: run scripts/install-liboqs.sh"


class SlhDsaSigner:
    """Signs the tree heads of one log. Holds its private key: never print or log one.

    Python cannot wipe bytes from memory; the key stays there until the process ends.
    """

    __slots__ = ("_public", "_secret")

    def __init__(self, public_key: bytes, secret_key: bytes) -> None:
        if len(public_key) != PUBLIC_KEY_SIZE or len(secret_key) != SECRET_KEY_SIZE:
            raise SignerError("the signing key has the wrong size")
        # A key file whose halves disagree would sign heads that its own log then rejects.
        if not hmac.compare_digest(secret_key[SECRET_KEY_SIZE - PUBLIC_KEY_SIZE :], public_key):
            raise SignerError("the private key does not match its public key")
        self._public = PublicKey(alg=ALG, key=public_key)
        self._secret = secret_key

    @classmethod
    def generate(cls) -> "SlhDsaSigner":
        """A new key pair, from the random generator of the operating system."""
        with _oqs().Signature(_OQS_NAME) as sig:
            public_key = bytes(sig.generate_keypair())
            return cls(public_key, bytes(sig.export_secret_key()))

    @property
    def public_key(self) -> PublicKey:
        return self._public

    @property
    def secret_key(self) -> bytes:
        """For the key file only."""
        return self._secret

    def sign(self, message: bytes) -> bytes:
        """Sign `message`. liboqs randomizes each signature (hedged signing, FIPS 205)."""
        try:
            with _oqs().Signature(_OQS_NAME, self._secret) as sig:
                signature = bytes(sig.sign_with_ctx_str(message, CONTEXT))
        except RuntimeError:
            raise SignerError("signing failed") from None
        # A fault during signing can yield a wrong signature, and some faults leak the key
        # through it. Checking costs under a millisecond, against a third of a second.
        if not verify_slh_dsa(self._public, message, signature):
            raise SignerError("signing produced an invalid signature")
        return signature

    def __repr__(self) -> str:
        return f"SlhDsaSigner(log_id={self._public.log_id.hex()})"


def verify_slh_dsa(key: PublicKey, message: bytes, signature: bytes) -> bool:
    """Tell whether `signature` is a valid SLH-DSA signature of `message` under `key`."""
    if key.alg != ALG or len(signature) != SIGNATURE_SIZE:
        return False
    with _oqs().Signature(_OQS_NAME) as verifier:
        return bool(verifier.verify_with_ctx_str(message, signature, CONTEXT, key.key))


def trusted(key: PublicKey) -> TrustedKey:
    """The key of a log, trusted by whoever verifies, with the check that goes with it."""
    return TrustedKey(key=key, verify=verify_slh_dsa)


@functools.cache
def _oqs() -> ModuleType:
    """Import liboqs-python, after making sure that it will not try to build liboqs.

    Without the C library, importing oqs clones liboqs from the network, builds it, and
    exits the process if that fails. Seal finds the library first, and stops otherwise.
    """
    if not any(_loads(candidate) for candidate in _liboqs_candidates()):
        raise SignerError(_MISSING)
    try:
        # oqs logs a line to standard output when imported: it would end up in the output
        # of seal, which scripts read.
        with contextlib.redirect_stdout(io.StringIO()):
            import oqs  # only once liboqs is known to be there
    except SystemExit:
        raise SignerError(_MISSING) from None
    logger = logging.getLogger("oqs.oqs")
    for handler in list(logger.handlers):
        logger.removeHandler(handler)
    module: ModuleType = oqs  # liboqs-python has no type hints
    _check_liboqs(module)
    return module


def _check_liboqs(oqs: ModuleType) -> None:
    if oqs.oqs_version() != LIBOQS_VERSION:
        raise SignerError(f"seal needs liboqs {LIBOQS_VERSION}: run scripts/install-liboqs.sh")
    if not oqs.is_sig_enabled(_OQS_NAME) or not oqs.sig_supports_context(_OQS_NAME):
        raise SignerError("this liboqs lacks SLH-DSA-SHA2-128s: run scripts/install-liboqs.sh")
    with oqs.Signature(_OQS_NAME) as sig:
        sizes = (sig.length_public_key, sig.length_secret_key, sig.length_signature)
    if sizes != (PUBLIC_KEY_SIZE, SECRET_KEY_SIZE, SIGNATURE_SIZE):
        raise SignerError("liboqs gives SLH-DSA-SHA2-128s sizes that FIPS 205 does not")


def _liboqs_candidates() -> list[str]:
    """The files liboqs-python tries to load, in its own order (oqs._load_liboqs).

    An empty or relative install path, which liboqs-python would read from the current
    folder, is refused: a library planted next to a file to verify would run.
    """
    found = [ctypes.util.find_library(name) for name in ("liboqs", "oqs")]
    if "OQS_INSTALL_PATH" in os.environ:
        install = Path(os.environ["OQS_INSTALL_PATH"])
    else:
        install = Path.home() / "_oqs"
    if not install.is_absolute():
        raise SignerError("OQS_INSTALL_PATH and HOME must be absolute paths")
    system = platform.system()
    # On macOS, find_library tries the bare name in the current folder first: a relative
    # answer is such a file. On Linux it returns bare names that the system resolves.
    if system == "Darwin" and any(path and not os.path.isabs(path) for path in found):
        raise SignerError("a liboqs in the current folder is refused: run from another folder")
    if system == "Windows":
        files = [install / "bin" / name for name in ("oqs.dll", "liboqs.dll")]
    else:
        name = "liboqs.dylib" if system == "Darwin" else "liboqs.so"
        files = [install / folder / name for folder in ("lib", "lib64")]
    return [path for path in found if path] + [str(path) for path in files]


def _loads(candidate: str) -> bool:
    try:
        ctypes.CDLL(candidate)
    except OSError:
        return False
    return True
