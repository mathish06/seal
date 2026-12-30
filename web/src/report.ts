// SPDX-License-Identifier: AGPL-3.0-or-later
/** Say what a verdict means, what it rests on, and what it does not cover. */

import { bytesToHex } from "@noble/hashes/utils.js";

import { verify } from "./check.js";
import { FileMismatchError, InvalidProofError } from "./errors.js";
import type { Proof } from "./proof.js";

export interface Report {
  readonly verdict: "VALID" | "ALTERED" | "NO VERDICT";
  readonly lines: readonly string[];
  /** From the proof, not authenticated, and to be shown apart from the lines. */
  readonly filename?: string;
}

export async function check(file: Blob, proof: Uint8Array, key: Uint8Array): Promise<Report> {
  try {
    const valid = await verify(file, proof, key);
    return { verdict: "VALID", lines: describe(valid), filename: quoted(valid.subject.filename) };
  } catch (error) {
    if (error instanceof FileMismatchError) {
      const line = "This is not the file that was sealed: at least one byte is different.";
      return { verdict: "ALTERED", lines: [line] };
    }
    // The message of any other error is not written by seal: it could quote the proof.
    const reason =
      error instanceof InvalidProofError
        ? `The proof or the key cannot be accepted: ${error.message}.`
        : "One of the files could not be read. Choose them again and retry.";
    return { verdict: "NO VERDICT", lines: [reason] };
  }
}

function describe(proof: Proof): string[] {
  const { head, signed } = proof;
  const log = signed === null ? "" : bytesToHex(signed.logId);
  const lines = [
    "This file matches its proof, byte for byte.",
    `It is entry ${proof.leafIndex} of the ${head.treeSize} entries signed by the log ${log}.`,
    `That log dates it ${head.timestamp}. Whoever holds its key could sign any date.`,
  ];
  if (proof.anchors.length > 0) {
    lines.push(
      "This proof also carries anchors, which date it independently of the log. This page " +
        "does not check them: they could be false. Use the standalone verifier for that.",
    );
  }
  return lines;
}

/** The file name is chosen by whoever made the proof: characters that draw nothing or reorder
 * the text are written as escapes, and so are accents piled on one letter. No character is
 * enough to keep it apart from the report, so it is shown in a frame of its own. */
export function quoted(name: string): string {
  return name.replace(
    /\\|[\p{C}\p{Zl}\p{Zp}\u115f\u1160\u2800\u3164\uffa0]|(?! )\p{Zs}|(?<=(?: |^)) |(?<![\p{L}\p{N}\p{M}])\p{M}|(?<=\p{M}{2})\p{M}/gu,
    (character) => `\\u{${(character.codePointAt(0) ?? 0).toString(16)}}`,
  );
}
