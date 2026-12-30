// SPDX-License-Identifier: AGPL-3.0-or-later
/** What makes a proof acceptable, then what makes a file the one it describes. */

import { concatBytes } from "@noble/hashes/utils.js";
import { equalBytes } from "@noble/post-quantum/utils.js";

import { type Digests, hashFile } from "./digests.js";
import { FileMismatchError, InvalidProofError } from "./errors.js";
import { leafHash, verifyInclusion } from "./merkle.js";
import { type Proof, parseProof, parsePublicKey } from "./proof.js";
import { headMessage, logId, verifySignature } from "./signature.js";

/** Return the proof if the file is the one it describes, throw otherwise.
 *
 * An unsigned proof is always refused here: anyone can write one for any file. The anchors
 * are not checked: whoever shows the result must say so when proof.anchors is not empty. */
export async function verify(file: Blob, proofFile: Uint8Array, keyFile: Uint8Array): Promise<Proof> {
  const proof = parseProof(proofFile);
  checkHead(proof, parsePublicKey(keyFile));
  checkInclusion(proof);
  checkFile(proof, await hashFile(file, proof.subject.salt));
  return proof;
}

/** An inclusion path does not bind the size of its tree: the signature vouches for it. */
export function checkHead(proof: Proof, key: Uint8Array): void {
  const { head, signed } = proof;
  if (signed === null) {
    throw new InvalidProofError(
      "this proof is not signed: nothing vouches for its date or its origin",
    );
  }
  if (!equalBytes(signed.logId, logId(key))) {
    throw new InvalidProofError("the proof comes from another log than this key");
  }
  const message = headMessage(key, head.treeSize, head.rootHash, head.timestamp);
  if (!verifySignature(key, message, signed.signature)) {
    throw new InvalidProofError("the signature of the tree head is not valid");
  }
}

export function checkInclusion(proof: Proof): void {
  const { subject, leafHash: leaf, head } = proof;
  if (!equalBytes(leafHash(concatBytes(subject.sha256, subject.blake3)), leaf)) {
    throw new InvalidProofError("leaf_hash does not match the digests of the proof");
  }
  verifyInclusion(leaf, proof.leafIndex, head.treeSize, proof.inclusionPath, head.rootHash);
}

/** Require both digests: the file stays protected if one hash function breaks. */
export function checkFile(proof: Proof, digests: Digests): void {
  const { subject } = proof;
  const sameSha256 = equalBytes(subject.sha256, digests.sha256);
  const sameBlake3 = equalBytes(subject.blake3, digests.blake3);
  if (!sameSha256 || !sameBlake3 || subject.size !== digests.size) {
    const { sha256, blake3, size } = subject; // never the salt: an error can end up in a log
    throw new FileMismatchError("the file does not match the proof", { sha256, blake3, size }, digests);
  }
}
