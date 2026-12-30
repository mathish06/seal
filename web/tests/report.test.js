// SPDX-License-Identifier: AGPL-3.0-or-later
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

import { HEADER, blockHash } from "../build/block.js";
import { Bitmap } from "../build/bitmap.js";
import { check, quoted } from "../build/report.js";
import { load, real, text } from "./vectors.js";

const demo = (name) => new Uint8Array(readFileSync(new URL(`../public/demo/${name}`, import.meta.url)));
const checkPicture = (bytes) =>
  check(new Blob([bytes]), demo("picture.bmp.seal.json"), demo("log.pub"));

test("the demo picture is sealed, and each of its pixels counts", async () => {
  const bitmap = new Bitmap(demo("picture.bmp"));
  assert.equal((await checkPicture(bitmap.bytes)).verdict, "VALID");
  for (const [x, y] of [[0, 0], [bitmap.width - 1, 0], [0, bitmap.height - 1], [20, 20]]) {
    const before = bitmap.color(x, y);
    bitmap.invert(x, y);
    assert.notEqual(bitmap.color(x, y), before);
    assert.equal((await checkPicture(bitmap.bytes)).verdict, "ALTERED");
    bitmap.invert(x, y);
  }
  assert.equal((await checkPicture(bitmap.bytes)).verdict, "VALID");
});

test("one inverted pixel changes its three bytes and no other", () => {
  const original = demo("picture.bmp");
  const bitmap = new Bitmap(original.slice());
  bitmap.invert(5, 7);
  assert.equal(bitmap.bytes.filter((byte, index) => byte !== original[index]).length, 3);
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
  const page = readFileSync(new URL("../public/index.html", import.meta.url), "utf8");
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
  const { verdict, lines, filename } = await check(real.file, real.proof, real.key);
  assert.equal(filename, real.document().subject.filename);
  assert.equal(verdict, "VALID");
  assert.match(lines.join("\n"), /could sign any date/);
  assert.doesNotMatch(lines.join("\n"), new RegExp(filename));
  assert.match(lines.join("\n"), /anchors.*does not check them/);
});

test("a refused proof gives no verdict", async () => {
  assert.equal((await check(real.file, text("{}"), real.key)).verdict, "NO VERDICT");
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
