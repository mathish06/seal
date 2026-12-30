// SPDX-License-Identifier: AGPL-3.0-or-later
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

import { HEADER, blockHash } from "../build/block.js";
import { verify } from "../build/check.js";
import { hashFile } from "../build/digests.js";
import { check, quoted } from "../build/report.js";
import { load, real, text } from "./vectors.js";

const demo = (name) => new Uint8Array(readFileSync(new URL(`../public/demo/${name}`, import.meta.url)));
const checkContract = (bytes) =>
  check(new Blob([bytes]), demo("contract.txt.seal.json"), demo("log.pub"));

test("the sample contract is sealed, and each of its bytes counts", async () => {
  const contract = demo("contract.txt");
  const { verdict, digests } = await checkContract(contract);
  assert.equal(verdict, "VALID");
  assert.deepEqual(digests.current, digests.sealed);
  for (const index of [0, contract.indexOf("8".charCodeAt(0)), contract.length - 1]) {
    const altered = contract.slice();
    altered[index] ^= 1;
    const report = await checkContract(altered);
    assert.equal(report.verdict, "ALTERED");
    assert.notDeepEqual(report.digests.current.sha256, digests.sealed.sha256);
    assert.notDeepEqual(report.digests.current.blake3, digests.sealed.blake3);
    assert.deepEqual(report.digests.sealed.sha256, digests.sealed.sha256);
  }
});

/** The block height that the OpenTimestamps proof names: a tag, a length, then a varint. */
function attestedHeight(anchor) {
  const encoded = Object.values(anchor).find((value) => /^(004f70656e|AE9wZW5)/.test(value));
  const bytes = Buffer.from(encoded, encoded.startsWith("00") ? "hex" : "base64");
  const tag = Buffer.from("0588960d73d71901", "hex");
  const start = bytes.indexOf(tag) + tag.length;
  assert.ok(start >= tag.length);
  const varint = bytes.subarray(start + 1, start + 1 + bytes[start]);
  return varint.reduce((height, byte, index) => height + (byte & 127) * 128 ** index, 0);
}

test("the block shown is the one that dates the real proof", () => {
  const anchored = load("anchored_proof.json");
  const [bitcoin] = real.document().anchors;
  assert.equal(Buffer.from(HEADER).toString("hex"), bitcoin.block_header);
  assert.equal(blockHash(HEADER), anchored.block_hash);
  const page = readFileSync(new URL("../public/technical.html", import.meta.url), "utf8");
  const shown = (label, value) =>
    assert.ok(page.includes(`<dt>${label}</dt><dd>${value}</dd>`), `${label}: ${value}`);
  const day = { day: "numeric", month: "long", year: "numeric", timeZone: "UTC" };
  const time = (iso) =>
    `${new Date(iso).toLocaleDateString("en-GB", day)}, ${iso.slice(11, 19)} UTC`;
  shown("Date signed by the log", time(real.document().log.tree_head.timestamp));
  shown("Block dated", time(anchored.bitcoin_time));
  const height = attestedHeight(bitcoin);
  shown("Bitcoin block", height);
  assert.ok(page.includes(`hash of block ${height} with`));
});

test("a valid report says what it does not cover", async () => {
  const { verdict, lines, filename, entry } = await check(real.file, real.proof, real.key);
  const { log } = real.document();
  assert.ok(entry.includes(log.log_id));
  assert.ok(entry.startsWith(`Entry ${log.leaf_index} of the ${log.tree_head.tree_size} `));
  assert.equal(filename, real.document().subject.filename);
  assert.equal(verdict, "VALID");
  assert.match(lines.join("\n"), /could sign any date/);
  assert.doesNotMatch(lines.join("\n"), new RegExp(filename));
  assert.match(lines.join("\n"), /anchors.*does not check them/);
});

test("a proof whose size was changed is told apart from a changed file", async () => {
  const document = real.document();
  document.subject.size += 1;
  const { verdict, lines } = await check(real.file, text(JSON.stringify(document)), real.key);
  assert.equal(verdict, "ALTERED");
  assert.match(lines.join(), /size written in the proof/);
});

test("the salt never leaves the verification", async () => {
  const altered = new Blob(["x"]);
  await assert.rejects(verify(altered, real.proof, real.key), (error) => {
    assert.deepEqual(Object.keys(error.sealed).sort(), ["blake3", "sha256", "size"]);
    return true;
  });
  for (const file of [altered, real.file]) {
    const { digests } = await check(file, real.proof, real.key);
    assert.deepEqual(Object.keys(digests.sealed).sort(), ["blake3", "sha256", "size"]);
  }
});

test("a file that claims to be empty is read, and an empty one is accepted", async () => {
  const salt = new Uint8Array(32);
  assert.equal((await hashFile(new Blob([]), salt)).size, 0);
  const moved = new Blob([]);
  moved.arrayBuffer = () => Promise.reject(new Error("not found"));
  await assert.rejects(hashFile(moved, salt), /not found/);
});

test("a refused proof gives no verdict", async () => {
  const report = await check(real.file, text("{}"), real.key);
  assert.equal(report.verdict, "NO VERDICT");
  assert.equal(report.digests, undefined);
});

test("a file that cannot be read gives no verdict, and its error is not shown", async () => {
  const file = new Blob(["x"]);
  file.slice = () => {
    throw new Error("a detail");
  };
  const report = await check(file, real.proof, real.key);
  assert.equal(report.verdict, "NO VERDICT");
  assert.doesNotMatch(report.lines.join(), /a detail/);
});

test("what a file name could hide or draw over the report is escaped", () => {
  const names = {
    "pièce n° 4.pdf": "pièce n° 4.pdf",
    "契約書.pdf": "契約書.pdf",
    "a\\u{22}": "a\\u{5c}u{22}",
    "e\u0302\u0301.pdf": "e\u0302\u0301.pdf",
    ["a" + "\u0301".repeat(4)]: "a\u0301\u0301\\u{301}\\u{301}",
    "a\u202eb": "a\\u{202e}b",
    "a\n\u2028b": "a\\u{a}\\u{2028}b",
    "a\u00a0\u2800b": "a\\u{a0}\\u{2800}b",
    "a   b": "a \\u{20}\\u{20}b",
    "- \u034f": "- \\u{34f}",
  };
  for (const [name, shown] of Object.entries(names)) assert.equal(quoted(name), shown);
});
