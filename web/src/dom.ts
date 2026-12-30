// SPDX-License-Identifier: AGPL-3.0-or-later
import { lettering } from "./lettering.js";
import type { Report } from "./report.js";

export function byId<T extends HTMLElement>(id: string, type: new () => T): T {
  const element = document.getElementById(id);
  if (!(element instanceof type)) throw new Error(`no ${id} in the page`);
  return element;
}

/** Text only, never HTML: a line can quote the proof. */
export function show(target: HTMLElement, report: Report): void {
  const word = document.createElement("p");
  word.className = "word";
  const spoken = document.createElement("span");
  spoken.className = "visually-hidden";
  spoken.textContent = report.verdict;
  word.append(spoken, lettering(report.verdict));
  const lines = report.lines.map((line) => {
    const paragraph = document.createElement("p");
    paragraph.textContent = line;
    return paragraph;
  });
  target.dataset["verdict"] = report.verdict;
  target.replaceChildren(word, ...lines, ...framedName(report.filename));
}

function framedName(name: string | undefined): HTMLElement[] {
  if (name === undefined) return [];
  const label = document.createElement("p");
  label.textContent = "File name in the proof. Anyone could have changed it:";
  const frame = document.createElement("bdi"); // its direction cannot reach the report
  frame.className = "name";
  frame.textContent = name;
  return [label, frame];
}
