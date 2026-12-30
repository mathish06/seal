// SPDX-License-Identifier: AGPL-3.0-or-later
/** The Bitcoin block that dates a real proof (tests/vectors/anchored_proof.json), hashed in
 * the page. Only the hash is computed here: the path from the proof to the block is checked
 * by the standalone verifier. */

import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex, hexToBytes } from "@noble/hashes/utils.js";

import { byId } from "./dom.js";
import { strip } from "./strip.js";

export const HEADER = hexToBytes(
  "00c0f7235a2fc9b24c2e08cde96ebcb4a238873721e97d488336010000000000" +
    "00000000d9fe61efb6362aea6873dc05ac18b488dba63345c2efce1c04b653ec" +
    "a13ab64cefdb336bda3802175482560f",
);
// The middle of the Merkle root, which stands for everything the block contains.
const CHANGED_BYTE = 50;

/** Bitcoin hashes a header twice, and writes the result with its bytes reversed. */
export function blockHash(header: Uint8Array): string {
  return bytesToHex(sha256(sha256(header)).reverse());
}

export function startBlock(): void {
  const button = byId("tamper", HTMLButtonElement);
  let tampered = false;
  const update = (): void => {
    const header = HEADER.slice();
    if (tampered) header[CHANGED_BYTE] = (header[CHANGED_BYTE] ?? 0) ^ 1;
    const hash = blockHash(header);
    const zeros = /^0*/.exec(hash)?.[0] ?? "";
    const mark = document.createElement("strong");
    mark.textContent = zeros;
    byId("block-strip", HTMLElement).replaceChildren(strip(header));
    byId("block-hash", HTMLElement).replaceChildren(mark, hash.slice(zeros.length));
    byId("block-note", HTMLElement).textContent = tampered
      ? "One bit of the block is different. The zeros are gone, so Bitcoin would refuse this block."
      : `The hash starts with ${zeros.length} zeros: finding it took an enormous amount of computation.`;
    button.textContent = tampered ? "Put the real block back" : "Change one bit of the block";
  };
  button.addEventListener("click", () => {
    tampered = !tampered;
    update();
  });
  update();
}
