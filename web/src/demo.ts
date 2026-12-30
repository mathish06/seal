// SPDX-License-Identifier: AGPL-3.0-or-later
/** The demo: a sealed picture whose pixels can be changed, and checked again each time. */

import { equalBytes } from "@noble/post-quantum/utils.js";

import proofFile from "demo-proof";

import key from "../public/demo/log.pub";
import picture from "../public/demo/picture.bmp";
import { Bitmap } from "./bitmap.js";
import { hashFile } from "./digests.js";
import { byId, show } from "./dom.js";
import { parseProof } from "./proof.js";
import { check } from "./report.js";

const SCALE = 16;
const MOVES: Record<string, [number, number]> = {
  ArrowLeft: [-1, 0],
  ArrowRight: [1, 0],
  ArrowUp: [0, -1],
  ArrowDown: [0, 1],
};

export function startDemo(): void {
  void new Demo().update();
}

type Cell = readonly [number, number];

class Demo {
  private readonly canvas = byId("picture", HTMLCanvasElement);
  private readonly restore = byId("restore", HTMLButtonElement);
  private readonly proof = parseProof(proofFile);
  private bitmap = new Bitmap(picture.slice());
  /** The pixel chosen with the keyboard, if any. */
  private cursor: Cell | null = null;
  private latest = 0;

  constructor() {
    this.canvas.width = this.bitmap.width * SCALE;
    this.canvas.height = this.bitmap.height * SCALE;
    this.canvas.addEventListener("click", (event) => this.click(event));
    this.canvas.addEventListener("keydown", (event) => this.press(event));
    this.canvas.addEventListener("blur", () => this.moveTo(null));
    this.restore.addEventListener("click", () => {
      this.bitmap = new Bitmap(picture.slice());
      void this.update();
      this.canvas.focus({ preventScroll: true }); // the button is about to be disabled
    });
  }

  /** Draw the picture, then check it as the file it has become. */
  async update(): Promise<void> {
    paint(this.canvas, this.bitmap, this.cursor);
    const turn = (this.latest += 1);
    const file = new Blob([this.bitmap.bytes.slice()]);
    const [report, digests] = await Promise.all([
      check(file, proofFile, key),
      hashFile(file, this.proof.subject.salt),
    ]);
    if (turn !== this.latest) return; // another pixel changed in the meantime
    show(byId("demo-verdict", HTMLElement), report);
    strip("sha256", this.proof.subject.sha256, digests.sha256);
    strip("blake3", this.proof.subject.blake3, digests.blake3);
    this.restore.disabled = report.verdict === "VALID";
  }

  private invert([x, y]: Cell): void {
    this.bitmap.invert(x, y);
    void this.update();
  }

  private moveTo(cell: Cell | null): void {
    this.cursor = cell;
    paint(this.canvas, this.bitmap, cell);
    const place = cell === null ? "" : `Column ${cell[0] + 1}, row ${cell[1] + 1}`;
    byId("cursor", HTMLElement).textContent = place;
  }

  private click(event: MouseEvent): void {
    const box = this.canvas.getBoundingClientRect();
    const { width, height } = this.bitmap;
    this.moveTo(null);
    this.invert([
      clamp(Math.floor(((event.clientX - box.left) / box.width) * width), width),
      clamp(Math.floor(((event.clientY - box.top) / box.height) * height), height),
    ]);
  }

  private press(event: KeyboardEvent): void {
    const { width, height } = this.bitmap;
    const move = MOVES[event.key];
    const [x, y] = this.cursor ?? [width >> 1, height >> 1];
    if (move !== undefined) {
      this.moveTo([clamp(x + move[0], width), clamp(y + move[1], height)]);
    } else if (event.key === "Enter" || event.key === " ") {
      this.moveTo([x, y]);
      this.invert([x, y]);
    } else {
      return;
    }
    event.preventDefault();
  }
}

function clamp(value: number, count: number): number {
  return Math.min(count - 1, Math.max(0, value));
}

function paint(canvas: HTMLCanvasElement, bitmap: Bitmap, cursor: Cell | null): void {
  const context = canvas.getContext("2d");
  if (context === null) return;
  for (let y = 0; y < bitmap.height; y += 1) {
    for (let x = 0; x < bitmap.width; x += 1) {
      context.fillStyle = bitmap.color(x, y);
      context.fillRect(x * SCALE, y * SCALE, SCALE, SCALE);
    }
  }
  if (cursor === null) return;
  context.lineWidth = 4;
  context.strokeStyle = "#fff";
  context.strokeRect(cursor[0] * SCALE - 2, cursor[1] * SCALE - 2, SCALE + 4, SCALE + 4);
  context.lineWidth = 2;
  context.strokeStyle = "#061528";
  context.strokeRect(cursor[0] * SCALE - 5, cursor[1] * SCALE - 5, SCALE + 10, SCALE + 10);
}

/** The bytes of a digest as shades, the sealed ones above those of the picture shown. */
function strip(name: string, sealed: Uint8Array, current: Uint8Array): void {
  const same = equalBytes(sealed, current);
  byId(`${name}-sealed`, HTMLElement).replaceChildren(...cells(sealed));
  byId(`${name}-current`, HTMLElement).replaceChildren(...cells(current));
  byId(`${name}-note`, HTMLElement).textContent = same ? "identical" : "different";
}

function cells(digest: Uint8Array): SVGSVGElement[] {
  const svg = "http://www.w3.org/2000/svg";
  const image = document.createElementNS(svg, "svg");
  image.setAttribute("viewBox", `0 0 ${digest.length} 1`);
  image.setAttribute("preserveAspectRatio", "none");
  image.setAttribute("shape-rendering", "crispEdges");
  digest.forEach((byte, x) => {
    const cell = document.createElementNS(svg, "rect");
    cell.setAttribute("x", String(x));
    cell.setAttribute("width", "1");
    cell.setAttribute("height", "1");
    cell.setAttribute("fill", `hsl(${215 - byte / 9} 75% ${12 + byte / 3.2}%)`);
    image.append(cell);
  });
  return [image];
}
