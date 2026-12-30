// SPDX-License-Identifier: AGPL-3.0-or-later
/** Both digests of a file, on this device: nothing is sent. */

import { blake3 } from "@noble/hashes/blake3.js";
import { sha256 } from "@noble/hashes/sha2.js";

// WebCrypto has no streaming hash: it would need the whole file in memory.
const CHUNK_SIZE = 1024 * 1024;

export interface Digests {
  readonly sha256: Uint8Array;
  readonly blake3: Uint8Array;
  readonly size: number;
}

/** Digests of salt followed by the content, read in chunks.
 *
 * A file moved or deleted since it was chosen can claim to be empty, and so can a folder. Its
 * slices then read as empty without an error: only reading it whole fails. */
export async function hashFile(file: Blob, salt: Uint8Array): Promise<Digests> {
  const first = sha256.create().update(salt);
  const second = blake3.create().update(salt);
  if (file.size === 0) await file.arrayBuffer();
  let size = 0;
  while (size < file.size) {
    const chunk = new Uint8Array(await file.slice(size, size + CHUNK_SIZE).arrayBuffer());
    // Never the case for a file that can be read, but the loop would not end.
    if (chunk.length === 0) throw new Error("the file cannot be read to its end");
    first.update(chunk);
    second.update(chunk);
    size += chunk.length;
  }
  return { sha256: first.digest(), blake3: second.digest(), size };
}
