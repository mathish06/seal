// SPDX-License-Identifier: AGPL-3.0-or-later
/** The part of the page that seals a file, and hands its proof over as a download. */

import { byId, onChoice } from "./dom.js";
import { InvalidProofError } from "./errors.js";
import { quoted } from "./report.js";
import { sealFile } from "./seal.js";

export function startSealer(): void {
  new Sealer().start();
}

class Sealer {
  private readonly note = byId("seal-note", HTMLElement);
  private readonly result = byId("seal-result", HTMLElement);
  private readonly link = byId("seal-download", HTMLAnchorElement);
  private latest = 0;

  start(): void {
    onChoice(byId("choose-seal", HTMLInputElement), (files) => this.take(files));
    const zone = byId("seal-drop", HTMLElement);
    zone.addEventListener("dragover", () => zone.classList.add("over"));
    zone.addEventListener("dragleave", () => zone.classList.remove("over"));
    zone.addEventListener("drop", (event) => {
      event.preventDefault(); // tells the checker that these files are not for it
      zone.classList.remove("over");
      this.take(Array.from(event.dataTransfer?.files ?? []));
    });
  }

  private take(files: readonly File[]): void {
    const [file] = files;
    if (file === undefined) return;
    this.latest += 1;
    this.forget();
    if (files.length > 1) {
      this.note.textContent = "Nothing was sealed. Choose one file at a time.";
      return;
    }
    this.note.textContent = "Sealing… A large file can take a while.";
    void this.seal(file, this.latest);
  }

  private async seal(file: File, turn: number): Promise<void> {
    try {
      const proof = await sealFile(file, file.name);
      if (turn === this.latest) this.offer(proof, file.name);
    } catch (error) {
      if (turn !== this.latest) return; // another file was chosen in the meantime
      this.note.textContent =
        error instanceof InvalidProofError
          ? "Not sealed: a proof cannot hold this file name. Rename the file and retry."
          : "Not sealed: the file could not be read. Choose it again and retry.";
    }
  }

  private offer(proof: Uint8Array, name: string): void {
    const content = new Blob([proof.slice()], { type: "application/json" });
    this.link.href = URL.createObjectURL(content);
    this.link.download = `${name}.seal.json`;
    byId("seal-name", HTMLElement).textContent = quoted(name);
    this.note.textContent = "Proof ready. Download it: this page does not keep it.";
    this.result.hidden = false;
  }

  /** The proof of an earlier file must not stay on screen: it would pass for this one's. */
  private forget(): void {
    this.result.hidden = true;
    if (this.link.href !== "") URL.revokeObjectURL(this.link.href);
    this.link.removeAttribute("href");
  }
}
