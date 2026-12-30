// SPDX-License-Identifier: AGPL-3.0-or-later
/** Bytes as shades, one cell each: enough to see that two rows differ. */
export function strip(bytes: Uint8Array): SVGSVGElement {
  const svg = "http://www.w3.org/2000/svg";
  const image = document.createElementNS(svg, "svg");
  image.setAttribute("viewBox", `0 0 ${bytes.length} 1`);
  image.setAttribute("preserveAspectRatio", "none");
  image.setAttribute("shape-rendering", "crispEdges");
  bytes.forEach((byte, x) => {
    const cell = document.createElementNS(svg, "rect");
    cell.setAttribute("x", String(x));
    cell.setAttribute("width", "1");
    cell.setAttribute("height", "1");
    cell.setAttribute("fill", `hsl(${215 - byte / 9} 75% ${12 + byte / 3.2}%)`);
    image.append(cell);
  });
  return image;
}
