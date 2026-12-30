// SPDX-License-Identifier: AGPL-3.0-or-later
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { test } from "node:test";

import { checkFile, checkInclusion, verify } from "../build/check.js";
import { hashFile } from "../build/digests.js";
import * as errors from "../build/errors.js";
import { leafHash, verifyInclusion } from "../build/merkle.js";
import { parseProof } from "../build/proof.js";
import { headMessage, logId, verifySignature } from "../build/signature.js";
import { bytes, hex, keyFile, load, real, text } from "./vectors.js";

const KINDS = {
  invalid_proof: "InvalidProofError",
  unsupported_version: "UnsupportedVersionError",
  file_mismatch: "FileMismatchError",
};

/** The unsigned vectors: all the checks but the signature, which verify() requires. */
async function checkUnsigned(content, proofText) {
  const proof = parseProof(text(proofText));
  checkInclusion(proof);
  checkFile(proof, await hashFile(new Blob([content]), proof.subject.salt));
}

for (const c of load("digests.json").cases) {
  test(`digests: ${c.name}`, async () => {
    const file = new Blob([Buffer.from(c.content_pattern, "hex").toString("latin1")
      .repeat(c.repeat)].map((s) => Buffer.from(s, "latin1")));
    const digests = await hashFile(file, bytes(c.salt));
    assert.deepEqual(
      [digests.size, hex(digests.sha256), hex(digests.blake3)],
      [c.size, c.sha256, c.blake3],
    );
    assert.equal(hex(leafHash(Buffer.concat([digests.sha256, digests.blake3]))), c.leaf_hash);
  });
}

const nodeHash = (left, right) =>
  createHash("sha256").update(Uint8Array.of(1)).update(left).update(right).digest();
const merkle = load("merkle.json");
const include = (c) =>
  verifyInclusion(
    bytes(c.leaf_hash),
    c.leaf_index,
    c.tree_size,
    c.inclusion_path.map(bytes),
    bytes(c.root_hash),
  );
test("valid inclusion proofs", () => {
  assert.ok(merkle.valid_inclusion.length > 0);
  for (const c of merkle.valid_inclusion) include(c);
});
for (const c of merkle.invalid_inclusion) {
  test(`inclusion refused: ${c.reason} ${c.leaf_index}/${c.tree_size}`, () => {
    assert.throws(() => include(c), errors.InvalidProofError);
  });
}
test("the size of a tree is not cut to 32 bits either", () => {
  // Leaf 0 of 2^33 leaves: 33 siblings, all on the right.
  const sibling = new Uint8Array(32).fill(7);
  let root = new Uint8Array(32);
  for (let level = 0; level < 33; level += 1) root = nodeHash(root, sibling);
  const path = (length) => new Array(length).fill(sibling);
  verifyInclusion(new Uint8Array(32), 0, 2 ** 33, path(33), root);
  assert.throws(() => verifyInclusion(new Uint8Array(32), 0, 2 ** 33, path(32), root), /short/);
});
test("a tree of more than 2^32 leaves is not cut to 32 bits", () => {
  const last = 2 ** 40;
  const leaf = new Uint8Array(32);
  const root = new Uint8Array(32).fill(1);
  // The last leaf of a tree of 2^40 + 1: a single sibling, on the left.
  const expected = leafHash(new Uint8Array(0));
  assert.throws(() => verifyInclusion(leaf, last, last + 1, [], expected), /too short/);
  assert.throws(() => verifyInclusion(leaf, last, last + 1, [root, root], expected), /too long/);
  assert.throws(() => verifyInclusion(leaf, last, last + 1, [root], expected), /does not lead/);
});

for (const c of load("proofs_valid.json").cases) {
  test(`valid proof: ${c.name}`, () => checkUnsigned(bytes(c.content), c.proof));
}
for (const c of load("proofs_invalid.json").cases) {
  test(`refused proof: ${c.name}`, async () => {
    await assert.rejects(checkUnsigned(bytes(c.content), c.proof), { name: KINDS[c.error] });
  });
}

const signed = load("signed_heads.json");
const checkHead = (c) => {
  const head = c.tree_head;
  const key = bytes(signed.public_key);
  const message = headMessage(key, head.tree_size, bytes(head.root_hash), head.timestamp);
  if (c.message !== undefined) assert.equal(new TextDecoder().decode(message), c.message);
  return verifySignature(bytes(c.public_key ?? signed.public_key), message, bytes(c.signature));
};
test("the identity of a log", () => {
  assert.equal(hex(logId(bytes(signed.public_key))), signed.log_id);
});
test("signed tree heads", () => {
  for (const c of signed.valid) assert.equal(checkHead(c), true);
});
for (const c of signed.invalid) {
  test(`signature refused: ${c.reason}`, () => assert.equal(checkHead(c), false));
}
for (const c of signed.proofs) {
  test(`signed proof: ${c.name}`, async () => {
    const result = verify(
      new Blob([bytes(c.content)]),
      text(c.proof),
      keyFile(signed.public_key),
    );
    if (c.error === null) await result;
    else await assert.rejects(result, { name: KINDS[c.error] });
  });
}

const anchors = load("anchor_format.json");
for (const c of anchors.valid) {
  test(`anchors read: ${c.name}`, () => {
    const expected = JSON.parse(c.proof).anchors.map((anchor) => anchor.type);
    assert.deepEqual(parseProof(text(c.proof)).anchors, expected);
  });
}
for (const c of anchors.invalid) {
  test(`anchors refused: ${c.name}`, () => {
    assert.throws(() => parseProof(text(c.proof)), errors.InvalidProofError);
  });
}

test("the real anchored proof", async () => {
  const proof = await verify(real.file, real.proof, real.key);
  assert.deepEqual(proof.anchors, ["opentimestamps", "rfc3161"]);
});
