# SPDX-License-Identifier: Apache-2.0
"""Signed tree heads: SLH-DSA-SHA2-128s (FIPS 205), through liboqs."""

import contextlib
import ctypes
import ctypes.util
import functools
import hashlib
import io
import logging
import os
import platform
from pathlib import Path
from types import ModuleType

import rfc8785

from sealverify.errors import SetupError

ALG = "slh-dsa-sha2-128s"
PUBLIC_KEY_SIZE = 32
SIGNATURE_SIZE = 7856
# The context string of FIPS 205: a signature made for something else does not verify.
_CONTEXT = b"seal-tree-head-v1"
_OQS_NAME = "SLH_DSA_PURE_SHA2_128S"
_LIBOQS_VERSION = "0.17.0"
_MISSING = f"liboqs {_LIBOQS_VERSION} is needed to check signatures: see verifier/README.md"


def log_id(key: bytes) -> bytes:
    """The identity of a log: bound to its key and to the algorithm of that key."""
    return hashlib.sha256(ALG.encode("ascii") + b"\0" + key).digest()


def head_message(key: bytes, tree_size: int, root_hash: str, timestamp: str) -> bytes:
    """The bytes a log signs, in canonical JSON (RFC 8785)."""
    return rfc8785.dumps(
        {
            "format": "seal-tree-head",
            "version": 1,
            "alg": ALG,
            "log_id": log_id(key).hex(),
            "tree_size": tree_size,
            "root_hash": root_hash,
            "timestamp": timestamp,
        }
    )


def verify_signature(key: bytes, message: bytes, signature: bytes) -> bool:
    with _oqs().Signature(_OQS_NAME) as verifier:
        return bool(verifier.verify_with_ctx_str(message, signature, _CONTEXT, key))


@functools.cache
def _oqs() -> ModuleType:
    """Import liboqs-python only once the C library is found: without it, the import
    downloads liboqs and compiles it, which a verifier must never do."""
    if not any(_loads(candidate) for candidate in _candidates()):
        raise SetupError(_MISSING)
    try:
        # Importing oqs writes a line to standard output, which is where the verdict goes.
        with contextlib.redirect_stdout(io.StringIO()):
            import oqs  # only once the library is known to be there
    except SystemExit:
        raise SetupError(_MISSING) from None
    logging.getLogger("oqs.oqs").handlers.clear()
    module: ModuleType = oqs
    if module.oqs_version() != _LIBOQS_VERSION or not module.is_sig_enabled(_OQS_NAME):
        raise SetupError(_MISSING)
    return module


def _candidates() -> list[str]:
    """Where liboqs-python looks for the library, on Linux and macOS, and nowhere else:
    if a file it does not look for were enough, it would be imported and build liboqs."""
    # liboqs-python looks for other files on Windows, which is not supported here.
    if platform.system() == "Windows":
        raise SetupError("signatures cannot be checked on Windows yet")
    found = [ctypes.util.find_library(name) for name in ("liboqs", "oqs")]
    # liboqs-python reads an empty or relative path as one under the current folder, which
    # may hold a library planted next to the files to check.
    configured = os.environ.get("OQS_INSTALL_PATH")
    install = Path.home() / "_oqs" if configured is None else Path(configured)
    if not install.is_absolute():
        raise SetupError("OQS_INSTALL_PATH and HOME must be absolute paths")
    # On macOS, find_library tries the bare name in the current folder first: a relative
    # answer is such a file. On Linux it returns bare names that the system resolves.
    if platform.system() == "Darwin" and any(p and not os.path.isabs(p) for p in found):
        raise SetupError("a liboqs in the current folder is refused: run from another folder")
    name = "liboqs.dylib" if platform.system() == "Darwin" else "liboqs.so"
    files = [str(install / folder / name) for folder in ("lib", "lib64")]
    return [path for path in found if path] + files


def _loads(candidate: str) -> bool:
    try:
        ctypes.CDLL(candidate)
    except OSError:
        return False
    return True
