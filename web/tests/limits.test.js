// SPDX-License-Identifier: AGPL-3.0-or-later
/** The exact edges of what is accepted, where the signature would not catch a mistake. */

import assert from "node:assert/strict";
import { test } from "node:test";

import { verify } from "../build/check.js";
import { hashFile } from "../build/digests.js";
import { InvalidProofError } from "../build/errors.js";
import { base64, integer, timestamp } from "../build/fields.js";
import { NotAnInteger } from "../build/json.js";
import { parseProof, parsePublicKey } from "../build/proof.js";
import { real, text } from "./vectors.js";

const read = (change) => {
  const document = real.document();
  change(document);
  return parseProof(text(JSON.stringify(document)));
};
const accepts = (change) => assert.doesNotThrow(() => read(change));
const refuses = (change) => assert.throws(() => read(change), InvalidProofError);

test("file names", () => {
  const named = (name) => (d) => (d.subject.filename = name);
  for (const name of ["a".repeat(255), "🦭".repeat(255), "...", "a b"]) accepts(named(name));
  const bad = ["a".repeat(256), "🦭".repeat(256), "", ".", "..", "a/b", "a\\b", "a\0b", "\ud800"];
  for (const name of bad) refuses(named(name));
});

test("the length of an inclusion path", () => {
  const path = (length) => (d) => (d.log.inclusion_path = new Array(length).fill("ab".repeat(32)));
  accepts(path(64));
  refuses(path(65));
});

test("anchors", () => {
  const { anchors } = real.document();
  accepts((d) => (d.anchors = [anchors[0]]));
  accepts((d) => (d.anchors = [anchors[1]]));
  const bad = [[], [anchors[1], anchors[0]], [anchors[0], anchors[0]], [...anchors, anchors[1]]];
  for (const list of bad) refuses((d) => (d.anchors = list));
  const tsa = (name) => (d) => (d.anchors[1].tsa = name);
  accepts(tsa("a".repeat(253)));
  for (const name of ["a".repeat(254), "", "Freetsa.org", "a b"]) refuses(tsa(name));
});

test("log_id and the signature go together", () => {
  refuses((d) => delete d.log.log_id);
  refuses((d) => delete d.log.tree_head.signature);
});

test("the size of the documents", () => {
  const padded = (raw, size) => {
    const document = new Uint8Array(size).fill(0x20);
    document.set(raw);
    return document;
  };
  parseProof(padded(real.proof, 256 * 1024));
  assert.throws(() => parseProof(padded(real.proof, 256 * 1024 + 1)), /too large/);
  parsePublicKey(padded(real.key, 4096));
  assert.throws(() => parsePublicKey(padded(real.key, 4097)), /too large/);
});

test("dates", () => {
  const good = ["0001-01-01T00:00:00Z", "2024-02-29T23:59:59Z", "2000-02-29T00:00:00Z",
    "2026-01-31T00:00:00Z", "2026-04-30T00:00:00Z", "9999-12-31T00:00:00Z"];
  for (const date of good) assert.equal(timestamp(date), date);
  const bad = ["0000-01-01T00:00:00Z", "2026-00-01T00:00:00Z", "2026-13-01T00:00:00Z",
    "2026-01-00T00:00:00Z", "2026-01-32T00:00:00Z", "2026-02-29T00:00:00Z", "1900-02-29T00:00:00Z",
    "2024-02-30T00:00:00Z", "2026-04-31T00:00:00Z", "2026-06-31T00:00:00Z", "2026-09-31T00:00:00Z",
    "2026-11-31T00:00:00Z", "2026-01-01T24:00:00Z", "2026-01-01T00:60:00Z", "2026-01-01T00:00:60Z",
    "2026-01-01T00:00:00Z\n", "2026-01-01t00:00:00z", 5];
  for (const date of bad) assert.throws(() => timestamp(date), InvalidProofError, String(date));
});

test("integers", () => {
  assert.equal(integer(Number.MAX_SAFE_INTEGER, "n"), 2 ** 53 - 1);
  for (const value of [2n ** 53n, -1, NotAnInteger, true, null, "1"]) {
    assert.throws(() => integer(value, "n"), InvalidProofError);
  }
});

test("base64", () => {
  for (const value of ["AA==", "AAA=", "AAAA"]) base64(value, "b", 3);
  for (const value of ["", "AB==", "AAB=", "AA", "AA=", "AAAAAA==", "A A=", "AA==\n", "__8="]) {
    assert.throws(() => base64(value, "b", 3), InvalidProofError, value);
  }
});

test("a file cut short while it is read gives an error, not an endless loop", async () => {
  const file = new Blob(["abc"]);
  file.slice = () => new Blob([]);
  await assert.rejects(hashFile(file, new Uint8Array(32)), /cannot be read to its end/);
  await assert.rejects(verify(file, real.proof, real.key), /cannot be read to its end/);
});
