// SPDX-License-Identifier: AGPL-3.0-or-later
import assert from "node:assert/strict";
import { test } from "node:test";

import { verify } from "../build/check.js";
import { InvalidProofError } from "../build/errors.js";
import { hashFile } from "../build/digests.js";
import { parseProof } from "../build/proof.js";
import { buildProof, sealFile } from "../build/seal.js";
import { bytes, hex, load, real } from "./vectors.js";

const decode = (proof) => new TextDecoder().decode(proof);
const blob = (content) => new Blob([content]);

test("the page writes the same bytes as Python for the frozen unsigned proofs", async () => {
  let compared = 0;
  for (const { name, content, canonical } of load("proofs_valid.json").cases) {
    const { log, subject, anchors } = JSON.parse(canonical);
    if (log.log_id !== undefined || log.tree_head.tree_size !== 1 || anchors) continue;
    const time = new Date(log.tree_head.timestamp);
    const file = blob(bytes(content));
    const proof = await buildProof(file, subject.filename, bytes(subject.salt), time);
    assert.equal(decode(proof), canonical, name);
    compared += 1;
  }
  assert.ok(compared >= 2);
});

test("a sealed file matches its proof, and a changed one does not", async () => {
  const { subject } = parseProof(await sealFile(blob("a contract"), "é \"1\".txt"));
  assert.equal(subject.filename, "é \"1\".txt");
  const digests = async (content) => hex((await hashFile(blob(content), subject.salt)).sha256);
  assert.equal(await digests("a contract"), hex(subject.sha256));
  assert.notEqual(await digests("a contracT"), hex(subject.sha256));
});

test("each proof has its own 32-byte salt", async () => {
  const salts = new Set();
  for (let i = 0; i < 20; i += 1) {
    const { salt } = parseProof(await sealFile(blob("same"), "same.txt")).subject;
    assert.equal(salt.length, 32);
    salts.add(hex(salt));
  }
  assert.equal(salts.size, 20);
});

test("a name that a proof cannot hold is refused, without its content in the error", async () => {
  for (const name of ["", "a\\b.txt", "a/b", "..", "x".repeat(256), "a\ud800"]) {
    await assert.rejects(sealFile(blob("a"), name), (error) => {
      assert.ok(error instanceof InvalidProofError);
      return name.length < 3 || !error.message.includes(name);
    });
  }
});

test("the checker still refuses what the page seals: nobody signed it", async () => {
  const file = blob("a");
  await assert.rejects(verify(file, await sealFile(file, "a.txt"), real.key), /not signed/);
});
