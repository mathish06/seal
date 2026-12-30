// SPDX-License-Identifier: AGPL-3.0-or-later
/** Seal a file on this device: the unsigned proof of a tree that holds this single file. */

import { bytesToHex, concatBytes, randomBytes } from "@noble/hashes/utils.js";

import { checkInclusion } from "./check.js";
import { hashFile } from "./digests.js";
import { leafHash } from "./merkle.js";
import { parseProof } from "./proof.js";

const SALT_SIZE = 32;

/** The bytes of a .seal.json file. A new salt each time: with a known or reused one, the
 * digests would let anyone test guesses about the content. */
export async function sealFile(file: Blob, filename: string): Promise<Uint8Array> {
  return buildProof(file, filename, randomBytes(SALT_SIZE), new Date());
}

/** Apart from sealFile only so that a test can fix the salt and the time. */
export async function buildProof(
  file: Blob,
  filename: string,
  salt: Uint8Array,
  sealedAt: Date,
): Promise<Uint8Array> {
  const { sha256, blake3, size } = await hashFile(file, salt);
  const leaf = bytesToHex(leafHash(concatBytes(sha256, blake3))); // also the root: one leaf
  const timestamp = `${sealedAt.toISOString().slice(0, 19)}Z`;
  // In this order, JSON.stringify writes the canonical form (RFC 8785), as Python does.
  const document = {
    format: "seal-proof",
    log: {
      inclusion_path: [],
      leaf_hash: leaf,
      leaf_index: 0,
      tree_head: { root_hash: leaf, timestamp, tree_size: 1 },
    },
    subject: {
      digests: { blake3: bytesToHex(blake3), sha256: bytesToHex(sha256) },
      filename,
      salt: bytesToHex(salt),
      size,
    },
    version: 1,
  };
  const proof = new TextEncoder().encode(JSON.stringify(document));
  checkInclusion(parseProof(proof)); // a proof that nothing can read must not be handed over
  return proof;
}
