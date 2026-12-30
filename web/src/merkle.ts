// SPDX-License-Identifier: AGPL-3.0-or-later
/** Check an inclusion proof, by the algorithm of RFC 9162 §2.1.3.2. */

import { sha256 } from "@noble/hashes/sha2.js";
import { concatBytes } from "@noble/hashes/utils.js";
import { equalBytes } from "@noble/post-quantum/utils.js";

import { InvalidProofError } from "./errors.js";

// Domain separation (RFC 9162 §2.1.1): without distinct prefixes, an inner node could be
// presented as a leaf.
const LEAF = Uint8Array.of(0);
const NODE = Uint8Array.of(1);

export function leafHash(data: Uint8Array): Uint8Array {
  return sha256(concatBytes(LEAF, data));
}

function nodeHash(left: Uint8Array, right: Uint8Array): Uint8Array {
  return sha256(concatBytes(NODE, left, right));
}

/** Throw unless `path` leads from the leaf at `index` to the root of `treeSize` leaves. */
export function verifyInclusion(
  leaf: Uint8Array,
  index: number,
  treeSize: number,
  path: readonly Uint8Array[],
  root: Uint8Array,
): void {
  if (index < 0 || index >= treeSize) {
    throw new InvalidProofError("leaf_index is outside the tree");
  }
  let node = index;
  let last = treeSize - 1;
  let current = leaf;
  const rise = (): void => {
    // Not >> 1, which would cut these numbers to 32 bits.
    node = Math.floor(node / 2);
    last = Math.floor(last / 2);
  };
  for (const sibling of path) {
    if (last === 0) throw new InvalidProofError("inclusion_path is too long");
    if (node % 2 === 1 || node === last) {
      current = nodeHash(sibling, current);
      // The last node of a level with no sibling moves up without being hashed.
      while (node % 2 === 0 && node !== 0) rise();
    } else {
      current = nodeHash(current, sibling);
    }
    rise();
  }
  if (last !== 0) throw new InvalidProofError("inclusion_path is too short");
  if (!equalBytes(current, root)) {
    throw new InvalidProofError("inclusion_path does not lead to root_hash");
  }
}
