// SPDX-License-Identifier: AGPL-3.0-or-later
/** The checker: it opens on a sealed sample, then takes the visitor's own files. */

import { byId, clear, show } from "./dom.js";
import { MAX_PROOF_SIZE, MAX_PUBLIC_KEY_SIZE } from "./proof.js";
import { type Report, check, quoted } from "./report.js";
import { type Chosen, ROLES, type Role, sortFiles } from "./roles.js";
import { SAMPLE } from "./sample.js";

const NEEDED = { file: "the file", proof: "its proof", key: "the public key of the log" } as const;

export function startChecker(): void {
  new Checker().start();
}

class Checker {
  private readonly intact = byId("intact", HTMLButtonElement);
  private readonly altered = byId("altered", HTMLButtonElement);
  private readonly note = byId("files-note", HTMLElement);
  /** The visitor's own files. Empty while the sample is shown: the two never mix. */
  private own: Chosen<File> = {};
  private latest = 0;

  start(): void {
    this.intact.addEventListener("click", () => this.showSample(false));
    this.altered.addEventListener("click", () => this.showSample(true));
    for (const role of ROLES) {
      onChoice(byId(`choose-${role}`, HTMLInputElement), ([file]) => {
        if (file !== undefined) this.add({ [role]: file });
      });
    }
    onChoice(byId("choose-all", HTMLInputElement), (files) => this.sort(files));
    this.acceptDrops();
    this.showSample(false);
  }

  private showSample(altered: boolean): void {
    this.own = {};
    this.note.textContent = "";
    this.press(altered ? this.altered : this.intact);
    this.name("file", altered ? "contract.txt, €49,000" : "contract.txt, €48,000");
    this.name("proof", "contract.txt.seal.json");
    this.name("key", "log.pub");
    const content = altered ? SAMPLE.altered : SAMPLE.contract;
    void this.finish(check(new Blob([content.slice()]), SAMPLE.proof, SAMPLE.key));
  }

  private sort(files: readonly File[]): void {
    if (files.length === 0) return;
    const chosen = sortFiles(files);
    if (chosen !== null) return this.add(chosen);
    // The result on screen is not about these files: it must not look like their verdict.
    this.own = {};
    this.latest += 1;
    this.press(null);
    for (const role of ROLES) this.name(role, undefined);
    const line = "Several of these files could play the same part. Choose them one by one.";
    this.note.textContent = `Nothing was taken. ${line}`;
    clear("Not checked", line);
  }

  private add(files: Chosen<File>): void {
    // Read now: a file moved later would claim to be empty, instead of failing to be read.
    for (const file of Object.values(files)) void file.size;
    this.own = { ...this.own, ...files };
    this.note.textContent = "";
    this.press(null);
    for (const role of ROLES) this.name(role, this.own[role]?.name);
    const { file, proof, key } = this.own;
    if (file === undefined || proof === undefined || key === undefined) {
      this.latest += 1; // a check under way is no longer about these files
      const missing = ROLES.filter((role) => this.own[role] === undefined);
      clear("Not checked yet", `Still needed: ${missing.map((role) => NEEDED[role]).join(", ")}.`);
      return;
    }
    clear("Checking…", "A large file can take a while.");
    void this.finish(run(file, proof, key));
  }

  private async finish(pending: Promise<Report>): Promise<void> {
    const turn = (this.latest += 1);
    const report = await pending;
    if (turn !== this.latest) return; // other files were chosen in the meantime
    show(report);
  }

  private press(pressed: HTMLButtonElement | null): void {
    for (const button of [this.intact, this.altered]) {
      button.setAttribute("aria-pressed", String(button === pressed));
    }
  }

  private name(role: Role, name: string | undefined): void {
    const target = byId(`name-${role}`, HTMLElement);
    target.textContent = name === undefined ? `Missing: ${NEEDED[role]}` : quoted(name);
    target.classList.toggle("missing", name === undefined);
  }

  /** Anywhere on the page: a file dropped beside the zone would replace the page. */
  private acceptDrops(): void {
    const zone = byId("drop", HTMLElement);
    const highlight = (on: boolean): void => void zone.classList.toggle("over", on);
    document.addEventListener("dragover", (event) => {
      event.preventDefault();
      highlight(true);
    });
    document.addEventListener("dragleave", (event) => {
      if (event.relatedTarget === null) highlight(false);
    });
    document.addEventListener("drop", (event) => {
      event.preventDefault();
      highlight(false);
      this.sort(Array.from(event.dataTransfer?.files ?? []));
    });
  }
}

function onChoice(input: HTMLInputElement, take: (files: readonly File[]) => void): void {
  input.addEventListener("change", () => {
    const files = Array.from(input.files ?? []);
    input.value = ""; // choosing the same file again must check it again
    take(files);
  });
}

/** One byte over the limit is enough for the parser to refuse the file. */
async function readBounded(file: File, limit: number): Promise<Uint8Array> {
  return new Uint8Array(await file.slice(0, limit + 1).arrayBuffer());
}

async function run(file: File, proof: File, key: File): Promise<Report> {
  try {
    const proofBytes = await readBounded(proof, MAX_PROOF_SIZE);
    return await check(file, proofBytes, await readBounded(key, MAX_PUBLIC_KEY_SIZE));
  } catch {
    const lines = ["One of the files could not be read. Choose them again and retry."];
    return { verdict: "NO VERDICT", lines };
  }
}
