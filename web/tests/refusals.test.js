// SPDX-License-Identifier: AGPL-3.0-or-later
/** Every field counts: one flipped bit anywhere, or one key too many, and nothing is valid. */

import assert from "node:assert/strict";
import { test } from "node:test";

import { verify } from "../build/check.js";
import { hashFile } from "../build/digests.js";
import { InvalidProofError } from "../build/errors.js";
import { parseJson } from "../build/json.js";
import { bytes, keyFile, load, real, text } from "./vectors.js";

const flip = (value, index = 0) =>
  value.slice(0, index) +
  (Number.parseInt(value[index], 16) ^ 1).toString(16) +
  value.slice(index + 1);
const check = (document) => verify(real.file, text(JSON.stringify(document)), real.key);

const CHANGES = {
  size: (d) => (d.subject.size ^= 1),
  salt: (d) => (d.subject.salt = flip(d.subject.salt)),
  sha256: (d) => (d.subject.digests.sha256 = flip(d.subject.digests.sha256)),
  blake3: (d) => (d.subject.digests.blake3 = flip(d.subject.digests.blake3)),
  log_id: (d) => (d.log.log_id = flip(d.log.log_id)),
  leaf_index: (d) => (d.log.leaf_index ^= 1),
  leaf_hash: (d) => (d.log.leaf_hash = flip(d.log.leaf_hash)),
  tree_size: (d) => (d.log.tree_head.tree_size += 1),
  root_hash: (d) => (d.log.tree_head.root_hash = flip(d.log.tree_head.root_hash)),
  timestamp: (d) => (d.log.tree_head.timestamp = "2026-12-01T00:00:00Z"),
  alg: (d) => (d.log.tree_head.signature.alg = "ed25519"),
  "first bit of the signature": (d) =>
    (d.log.tree_head.signature.value = flip(d.log.tree_head.signature.value)),
  "last bit of the signature": (d) =>
    (d.log.tree_head.signature.value = flip(d.log.tree_head.signature.value, 15711)),
  "one more path element": (d) => d.log.inclusion_path.push("00".repeat(32)),
  format: (d) => (d.format = "seal-prooF"),
  version: (d) => (d.version = 2),
  "signature removed": (d) => {
    delete d.log.tree_head.signature;
    delete d.log.log_id;
  },
  "signature removed alone": (d) => delete d.log.tree_head.signature,
};

test("the unaltered document is valid", () => check(real.document()));

for (const [name, change] of Object.entries(CHANGES)) {
  test(`changed ${name}`, async () => {
    const document = real.document();
    change(document);
    await assert.rejects(check(document));
  });
}

test("a changed path element", async () => {
  const signed = load("signed_heads.json");
  const { content, proof } = signed.proofs[0];
  const document = JSON.parse(proof);
  const run = () =>
    verify(new Blob([bytes(content)]), text(JSON.stringify(document)), keyFile(signed.public_key));
  await run();
  for (const index of document.log.inclusion_path.keys()) {
    const kept = document.log.inclusion_path[index];
    document.log.inclusion_path[index] = flip(kept);
    await assert.rejects(run(), InvalidProofError);
    document.log.inclusion_path[index] = kept;
  }
});

test("the file name is not authenticated: a changed one is accepted", async () => {
  const document = real.document();
  document.subject.filename = "other.txt";
  assert.equal((await check(document)).subject.filename, "other.txt");
});

test("one flipped bit in the file is an alteration", async () => {
  for (const index of [0, real.content.length - 1]) {
    const content = Uint8Array.from(real.content);
    content[index] ^= 1;
    await assert.rejects(verify(new Blob([content]), real.proof, real.key), {
      name: "FileMismatchError",
    });
  }
});

test("the key of another log is refused", async () => {
  const other = keyFile(load("signed_heads.json").public_key);
  await assert.rejects(verify(real.file, real.proof, other), /another log/);
});

test("a key file is read as strictly as a proof", async () => {
  const good = JSON.parse(new TextDecoder().decode(real.key));
  const bad = [
    { ...good, log_id: flip(good.log_id) },
    { ...good, public_key: flip(good.public_key) },
    { ...good, alg: "ed25519" },
    { ...good, version: 2 },
    { ...good, format: "seal-proof" },
    { ...good, note: "hello" },
    { ...good, public_key: good.public_key.toUpperCase() },
  ].map((document) => text(JSON.stringify(document)));
  bad.push(new Uint8Array(5000).fill(0x20), new Uint8Array(0));
  for (const key of bad) {
    await assert.rejects(verify(real.file, real.proof, key), InvalidProofError);
  }
});

test("a document over the size limit is refused before it is read", () => {
  assert.throws(() => parseJson(text("{}  "), 3), /too large/);
  parseJson(text("{} "), 3);
});

const BAD_JSON = [
  '{"a":1,"a":1}', '{"a":1,"\\u0061":1}', "-0", "01", "1.", ".5", "+1", "0x1", "NaN", "Infinity",
  "[1,]", "[,1]", '{"a":1,}', "{a:1}", "'a'", '"\t"', '"\\x41"', '"\\u12"', '"a', "[1", "1 2", "",
  "\ufeff1", "\u00a01", "[".repeat(100_000), "tru", "/**/1",
];
for (const [index, bad] of BAD_JSON.entries()) {
  test(`not JSON, case ${index}`, () => {
    assert.throws(() => parseJson(text(bad), 2 ** 20), InvalidProofError);
  });
}
test("invalid UTF-8 is refused", () => {
  assert.throws(() => parseJson(Uint8Array.of(0x22, 0xff, 0x22), 10), InvalidProofError);
});
test("__proto__ is a field like any other", () => {
  const value = parseJson(text('{"__proto__":{"format":"seal-proof"}}'), 100);
  assert.deepEqual([...value.keys()], ["__proto__"]);
  assert.equal(value.get("format"), undefined);
});

test("a file is read in chunks of 1 MiB", async () => {
  const file = new Blob([new Uint8Array(2 * 2 ** 20 + 1)]);
  const sizes = [];
  const slice = file.slice.bind(file);
  file.slice = (start, end) => {
    sizes.push(end - start);
    return slice(start, end);
  };
  assert.equal((await hashFile(file, new Uint8Array(32))).size, 2 * 2 ** 20 + 1);
  assert.deepEqual(sizes, [2 ** 20, 2 ** 20, 2 ** 20]);
});

test("no message repeats what the proof holds", async () => {
  const document = real.document();
  const { salt } = document.subject;
  document.subject.salt += "0";
  await assert.rejects(check(document), (error) => !error.message.includes(salt));
  document.subject = salt;
  await assert.rejects(check(document), (error) => !error.message.includes(salt));
});
