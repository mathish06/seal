// SPDX-License-Identifier: AGPL-3.0-or-later
/** Two parsers that disagree about one document are a weakness: the verdicts of the
 * standalone Python verifier on damaged proofs are the reference. */

import assert from "node:assert/strict";
import { test } from "node:test";

import { verify } from "../build/check.js";
import { FileMismatchError, InvalidProofError } from "../build/errors.js";
import { bytes, keyFile, load, text } from "./vectors.js";

test("the same verdicts as the Python verifier on damaged proofs", async () => {
  for (const group of load("damaged_proofs.json").groups) await compare(group);
});

async function compare({ public_key: publicKey, content, proof, cases }) {
  assert.ok(cases.some((c) => c.accepted) && cases.some((c) => !c.accepted));
  const [file, key] = [new Blob([bytes(content)]), keyFile(publicKey)];
  for (const { at, remove, insert, accepted } of cases) {
    const edited = proof.slice(0, at) + insert + proof.slice(at + remove);
    let verdict = true;
    try {
      await verify(file, text(edited), key);
    } catch (error) {
      const refused = error instanceof InvalidProofError || error instanceof FileMismatchError;
      if (!refused) throw error;
      verdict = false;
    }
    assert.equal(verdict, accepted, JSON.stringify({ at, remove, insert }));
  }
}
