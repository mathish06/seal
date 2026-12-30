# SPDX-License-Identifier: Apache-2.0
"""Why a verification does not end with VALID. Messages name fields, never their content:
a proof holds a salt, which must not end up in a terminal or a log."""


class VerifierError(Exception):
    """No verdict, or a refused proof (exit code 2)."""


class InvalidProofError(VerifierError):
    """The proof, or the public key file, cannot be accepted."""


class UnsupportedVersionError(VerifierError):
    """A version this verifier does not know: refused rather than guessed."""


class SetupError(VerifierError):
    """Something this computer lacks to check the proof."""


class FileMismatchError(Exception):
    """The proof holds, but the file is not the one it describes (exit code 1)."""
