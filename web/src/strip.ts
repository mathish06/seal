// SPDX-License-Identifier: AGPL-3.0-or-later
/** Bytes as colours, one cell each: enough to see that two rows differ. The verdict never
 * comes from here. */

const SVG = "http://www.w3.org/2000/svg";

/** Cool colours, and warm ones for the bytes that are not those of the reference. */
export function shade(byte: number, changed: boolean): string {
  // Multiplied by a number prime to 256, so that close values get different lightness.
  const light = (byte * 7) % 256;
  return changed
    ? `hsl(${6 + (byte % 24)} 85% ${34 + Math.round(light / 7.5)}%)`
    : `hsl(${168 + Math.round(byte * 0.36)} ${58 + (byte % 20)}% ${26 + Math.round(light / 6.4)}%)`;
}

/** Cells already there are kept, so that their colour can fade to the new one. */
export function paint(target: HTMLElement, bytes: Uint8Array, reference = bytes): void {
  let cells = Array.from(target.querySelectorAll("rect"));
  if (cells.length !== bytes.length) {
    cells = Array.from(bytes, (_, x) => cell(x));
    const image = document.createElementNS(SVG, "svg");
    image.setAttribute("viewBox", `0 0 ${bytes.length} 1`);
    image.setAttribute("preserveAspectRatio", "none");
    image.setAttribute("aria-hidden", "true");
    image.append(...cells);
    target.replaceChildren(image);
  }
  bytes.forEach((byte, x) => cells[x]?.setAttribute("fill", shade(byte, byte !== reference[x])));
}

function cell(x: number): SVGRectElement {
  const rect = document.createElementNS(SVG, "rect");
  rect.setAttribute("x", String(x));
  rect.setAttribute("width", "1.02"); // no hairline between two cells
  rect.setAttribute("height", "1");
  return rect;
}
