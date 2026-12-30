// SPDX-License-Identifier: AGPL-3.0-or-later
import assert from "node:assert/strict";
import { test } from "node:test";

import { sortFiles } from "../build/roles.js";

const named = (...names) => names.map((name) => ({ name }));

test("files dropped together are told apart by their names", () => {
  const [file, proof, key] = named("a.pdf", "a.pdf.SEAL.json", "log.pub");
  assert.deepEqual(sortFiles([proof, key, file]), { file, proof, key });
  assert.deepEqual(sortFiles([proof]), { proof });
  // Any other .json can be a sealed file.
  const [data] = named("data.json");
  assert.deepEqual(sortFiles([data]), { file: data });
});

test("two files for the same part are refused, not guessed", () => {
  assert.equal(sortFiles(named("a.pdf", "b.pdf")), null);
  assert.equal(sortFiles(named("a.seal.json", "b.seal.json", "c")), null);
  assert.equal(sortFiles(named("a.pub", "log.pub")), null);
});
