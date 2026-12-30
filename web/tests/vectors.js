// SPDX-License-Identifier: AGPL-3.0-or-later
/** The frozen vectors of the repository, shared with the Python implementations. */

import { readFileSync } from "node:fs";

import { ALG, logId } from "../build/signature.js";

export const load = (name) =>
  JSON.parse(readFileSync(new URL(`../../tests/vectors/${name}`, import.meta.url), "utf8"));
export const bytes = (hex) => Uint8Array.from(Buffer.from(hex, "hex"));
export const hex = (data) => Buffer.from(data).toString("hex");
export const text = (value) => new TextEncoder().encode(value);

/** What seal log key prints. */
export const keyFile = (publicKey) =>
  text(
    JSON.stringify({
      format: "seal-public-key",
      version: 1,
      alg: ALG,
      public_key: publicKey,
      log_id: hex(logId(bytes(publicKey))),
    }),
  );

const anchored = load("anchored_proof.json");
/** The real proof of milestone 4: signed with SLH-DSA, with both anchors. */
export const real = {
  file: new Blob([bytes(anchored.content)]),
  content: bytes(anchored.content),
  proof: text(anchored.proof),
  document: () => JSON.parse(anchored.proof),
  key: keyFile(anchored.public_key),
};
