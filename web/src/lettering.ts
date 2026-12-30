// SPDX-License-Identifier: AGPL-3.0-or-later
/** The verdict and the name, drawn with the same square pixels as the picture. */

const GLYPHS: Record<string, string[]> = {
  A: ["01110", "11011", "11011", "11111", "11011", "11011", "11011"],
  C: ["01111", "11000", "11000", "11000", "11000", "11000", "01111"],
  D: ["11110", "11011", "11011", "11011", "11011", "11011", "11110"],
  E: ["11111", "11000", "11000", "11110", "11000", "11000", "11111"],
  I: ["11", "11", "11", "11", "11", "11", "11"],
  L: ["11000", "11000", "11000", "11000", "11000", "11000", "11111"],
  N: ["11001", "11101", "11101", "11111", "11011", "11011", "11001"],
  O: ["01110", "11011", "11011", "11011", "11011", "11011", "01110"],
  R: ["11110", "11011", "11011", "11110", "11100", "11110", "11011"],
  S: ["01111", "11000", "11000", "01110", "00011", "00011", "11110"],
  T: ["111111", "001100", "001100", "001100", "001100", "001100", "001100"],
  V: ["11011", "11011", "11011", "11011", "11011", "01110", "00100"],
  " ": ["000", "000", "000", "000", "000", "000", "000"],
};
const SVG = "http://www.w3.org/2000/svg";

/** An image of the word, for eyes only: the word itself must be in the page as text. */
export function lettering(word: string): SVGSVGElement {
  const image = document.createElementNS(SVG, "svg");
  let left = 0;
  for (const letter of word) {
    const rows = GLYPHS[letter] ?? [];
    rows.forEach((row, y) => {
      [...row].forEach((bit, x) => {
        if (bit === "1") image.append(square(left + x, y));
      });
    });
    left += (rows[0]?.length ?? 0) + 1;
  }
  image.setAttribute("viewBox", `0 0 ${left - 1} 7`);
  image.setAttribute("aria-hidden", "true");
  image.setAttribute("shape-rendering", "crispEdges");
  return image;
}

function square(x: number, y: number): SVGRectElement {
  const rect = document.createElementNS(SVG, "rect");
  for (const [name, value] of Object.entries({ x, y, width: 1, height: 1 })) {
    rect.setAttribute(name, String(value));
  }
  return rect;
}
