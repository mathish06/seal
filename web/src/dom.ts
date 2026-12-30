// SPDX-License-Identifier: AGPL-3.0-or-later
import { concatBytes } from "@noble/hashes/utils.js";

import type { Digests } from "./digests.js";
import { type Report, sameContent } from "./report.js";
import { paint } from "./strip.js";

const WORDS = { VALID: "Valid", ALTERED: "Altered", "NO VERDICT": "No verdict" } as const;
/** What each verdict says of the digests, of the place in the log and of its signature: the
 * proof is accepted before the file is compared, and nothing is said of a refused one. */
const CHECKS = {
  VALID: ["pass", "pass", "pass"],
  ALTERED: ["fail", "pass", "pass"],
  "NO VERDICT": ["none", "none", "none"],
} as const;
const SPOKEN = { pass: "Checked: ", fail: "Failed: ", none: "Not established: " } as const;

export function byId<T extends HTMLElement>(id: string, type: new () => T): T {
  const element = document.getElementById(id);
  if (!(element instanceof type)) throw new Error(`no ${id} in the page`);
  return element;
}

export function onChoice(input: HTMLInputElement, take: (files: readonly File[]) => void): void {
  input.addEventListener("change", () => {
    const files = Array.from(input.files ?? []);
    input.value = ""; // choosing the same file again must count again
    take(files);
  });
}

/** Text only, never HTML: a line can quote the proof. */
export function show(report: Report): void {
  say(WORDS[report.verdict], report.lines, report.verdict);
  CHECKS[report.verdict].forEach((state, index) => mark(index, state));
  if (report.digests === undefined) {
    empty("sealed", "current");
  } else {
    const { sealed, current } = report.digests;
    if (sameContent(sealed, current)) mark(0, "pass"); // only the size in the proof is wrong
    paint(byId("sealed", HTMLElement), row(sealed));
    paint(byId("current", HTMLElement), row(current), row(sealed));
  }
  byId("details", HTMLElement).replaceChildren(...details(report));
}

/** Nothing of an earlier check stays next to files it is not about. */
export function clear(word: string, line: string): void {
  say(word, [line], "");
  [0, 1, 2].forEach((index) => mark(index, "none"));
  empty("sealed", "current", "details");
}

function empty(...ids: string[]): void {
  for (const id of ids) byId(id, HTMLElement).replaceChildren();
}

function details({ entry, filename }: Report): HTMLElement[] {
  if (entry === undefined || filename === undefined) return [];
  const label = paragraph("File name in the proof. Anyone could have changed it:");
  return [paragraph(entry), label, framedName(filename)];
}

function say(word: string, lines: readonly string[], verdict: string): void {
  const title = paragraph(word);
  title.className = "word";
  const target = byId("verdict", HTMLElement);
  target.dataset["verdict"] = verdict;
  target.replaceChildren(title, ...lines.map(paragraph));
}

function mark(index: number, state: keyof typeof SPOKEN): void {
  const item = byId(`check-${index}`, HTMLElement);
  item.dataset["state"] = state;
  const spoken = item.querySelector(".visually-hidden");
  if (spoken !== null) spoken.textContent = SPOKEN[state];
}

const row = ({ sha256, blake3 }: Digests): Uint8Array => concatBytes(sha256, blake3);

function paragraph(text: string): HTMLElement {
  const element = document.createElement("p");
  element.textContent = text;
  return element;
}

function framedName(name: string): HTMLElement {
  const frame = document.createElement("bdi"); // its direction cannot reach the report
  frame.className = "name";
  frame.textContent = name;
  return frame;
}
