// SPDX-License-Identifier: AGPL-3.0-or-later
/** Why a verification does not end with VALID. Messages name fields, never their content:
 * a proof holds a salt. */

/** No verdict: the proof or the key cannot be accepted. */
export class InvalidProofError extends Error {
  override name = "InvalidProofError";
}

/** A version this verifier does not know: refused rather than guessed. */
export class UnsupportedVersionError extends InvalidProofError {
  override name = "UnsupportedVersionError";
}

/** The proof holds, but the file is not the one it describes. */
export class FileMismatchError extends Error {
  override name = "FileMismatchError";
}
