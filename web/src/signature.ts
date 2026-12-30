// SPDX-License-Identifier: AGPL-3.0-or-later
/** Signed tree heads: SLH-DSA-SHA2-128s (FIPS 205). */

import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex, concatBytes, utf8ToBytes } from "@noble/hashes/utils.js";
import { slh_dsa_sha2_128s } from "@noble/post-quantum/slh-dsa.js";

export const ALG = "slh-dsa-sha2-128s";
export const PUBLIC_KEY_SIZE = 32;
export const SIGNATURE_SIZE = 7856;
// The context string of FIPS 205: a signature made for something else does not verify.
const CONTEXT = utf8ToBytes("seal-tree-head-v1");

/** The identity of a log: bound to its key and to the algorithm of that key. */
export function logId(key: Uint8Array): Uint8Array {
  return sha256(concatBytes(utf8ToBytes(`${ALG}\0`), key));
}

/** The bytes a log signs. In canonical JSON (RFC 8785), keys are sorted; the values here are
 * checked hex, a checked date and an integer, which JSON.stringify writes canonically. */
export function headMessage(
  key: Uint8Array,
  treeSize: number,
  rootHash: Uint8Array,
  timestamp: string,
): Uint8Array {
  return utf8ToBytes(
    JSON.stringify({
      alg: ALG,
      format: "seal-tree-head",
      log_id: bytesToHex(logId(key)),
      root_hash: bytesToHex(rootHash),
      timestamp,
      tree_size: treeSize,
      version: 1,
    }),
  );
}

export function verifySignature(
  key: Uint8Array,
  message: Uint8Array,
  signature: Uint8Array,
): boolean {
  return slh_dsa_sha2_128s.verify(signature, message, key, { context: CONTEXT });
}
