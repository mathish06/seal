// SPDX-License-Identifier: AGPL-3.0-or-later
/** The pixels of the demo picture: a BMP of 24 bits without compression, stored from the
 * bottom row up. Changing one pixel changes its three bytes and nothing else. */

export class Bitmap {
  readonly width: number;
  readonly height: number;
  private readonly offset: number;
  private readonly stride: number;

  constructor(readonly bytes: Uint8Array) {
    const header = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    this.offset = header.getUint32(10, true);
    this.width = header.getInt32(18, true);
    this.height = header.getInt32(22, true);
    this.stride = Math.ceil((this.width * 3) / 4) * 4;
  }

  /** A CSS colour. */
  color(x: number, y: number): string {
    const at = this.position(x, y);
    const [blue, green, red] = this.bytes.subarray(at, at + 3);
    return `rgb(${red} ${green} ${blue})`;
  }

  /** Replace a pixel with its negative: visible on any colour, and undone by a second time. */
  invert(x: number, y: number): void {
    const at = this.position(x, y);
    for (let index = at; index < at + 3; index += 1) {
      this.bytes[index] = 255 - (this.bytes[index] ?? 0);
    }
  }

  private position(x: number, y: number): number {
    return this.offset + (this.height - 1 - y) * this.stride + x * 3;
  }
}
