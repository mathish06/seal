// SPDX-License-Identifier: AGPL-3.0-or-later
/** Say what a verdict means, what it rests on, and what it does not cover. */

import { bytesToHex } from "@noble/hashes/utils.js";
import { equalBytes } from "@noble/post-quantum/utils.js";

import { verify } from "./check.js";
import type { Digests } from "./digests.js";
import { FileMismatchError, InvalidProofError } from "./errors.js";
import type { Proof } from "./proof.js";

export interface Report {
  readonly verdict: "VALID" | "ALTERED" | "NO VERDICT";
  readonly lines: readonly string[];
  /** Where the entry is, for whoever wants to look it up. */
  readonly entry?: string;
  /** The digests of the proof and those of the file, when the proof is accepted. */
  readonly digests?: { readonly sealed: Digests; readonly current: Digests };
  /** From the proof, not authenticated, and to be shown apart from the lines. */
  readonly filename?: string;
}

export async function check(file: Blob, proof: Uint8Array, key: Uint8Array): Promise<Report> {
  try {
    const valid = await verify(file, proof, key);
    return {
      verdict: "VALID",
      lines: describe(valid),
      entry: locate(valid),
      digests: { sealed: digestsOf(valid.subject), current: digestsOf(valid.subject) },
      filename: quoted(valid.subject.filename),
    };
  } catch (error) {
    if (error instanceof FileMismatchError) {
      const { sealed, current } = error;
      const line = sameContent(sealed, current)
        ? "The content matches both digests, but not the size written in the proof: that size was " +
          "changed after the sealing."
        : "This is not the file that was sealed: at least one byte is different.";
      return { verdict: "ALTERED", lines: [line], digests: { sealed, current } };
    }
    // The message of any other error is not written by seal: it could quote the proof.
    const reason =
      error instanceof InvalidProofError
        ? `The proof or the key cannot be accepted: ${error.message}.`
        : "One of the files could not be read. Choose them again and retry.";
    return { verdict: "NO VERDICT", lines: [reason] };
  }
}

/** Without the salt, which nothing outside the verification needs. */
const digestsOf = ({ sha256, blake3, size }: Digests): Digests => ({ sha256, blake3, size });

export function sameContent(sealed: Digests, current: Digests): boolean {
  const same = equalBytes(sealed.sha256, current.sha256);
  return equalBytes(sealed.blake3, current.blake3) && same;
}

function describe(proof: Proof): string[] {
  const lines = [
    "This file matches its proof, byte for byte.",
    `Its log dates it ${proof.head.timestamp}. Whoever holds the key of the log could sign any date.`,
  ];
  if (proof.anchors.length > 0) {
    lines.push(
      "This proof also carries anchors, which date it independently of the log. This page " +
        "does not check them: they could be false. Use the standalone verifier for that.",
    );
  }
  return lines;
}

function locate({ head, signed, leafIndex }: Proof): string {
  const log = signed === null ? "" : bytesToHex(signed.logId);
  return `Entry ${leafIndex} of the ${head.treeSize} entries signed by the log ${log}.`;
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
