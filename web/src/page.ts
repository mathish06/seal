// SPDX-License-Identifier: AGPL-3.0-or-later
import { startBlock } from "./block.js";
import { startDemo } from "./demo.js";
import { byId, show } from "./dom.js";
import { lettering } from "./lettering.js";
import { MAX_PROOF_SIZE, MAX_PUBLIC_KEY_SIZE } from "./proof.js";
import { check } from "./report.js";

/** One byte over the limit is enough for the parser to refuse the file. */
async function readBounded(file: File, limit: number): Promise<Uint8Array> {
  return new Uint8Array(await file.slice(0, limit + 1).arrayBuffer());
}

function startOwnFile(): void {
  const form = byId("own-file", HTMLFormElement);
  const inputs = ["file", "proof", "key"].map((id) => byId(id, HTMLInputElement));
  const button = byId("check", HTMLButtonElement);
  const result = byId("own-verdict", HTMLElement);
  let latest = 0;

  form.addEventListener("submit", (event) => {
    event.preventDefault();
    const [file, proof, key] = inputs.map((input) => input.files?.[0]);
    if (file === undefined || proof === undefined || key === undefined) return;
    const turn = (latest += 1);
    // Not disabled: the button would lose the keyboard focus. Another click starts again.
    button.textContent = "Checking…";
    void run(file, proof, key).then((report) => {
      if (turn !== latest) return; // other files were chosen, or another check was started
      button.textContent = "Check this file";
      show(result, report);
    });
  });
  // A verdict must not stay next to files it is not about.
  form.addEventListener("change", () => {
    latest += 1;
    button.textContent = "Check this file";
    delete result.dataset["verdict"];
    result.replaceChildren();
  });
}

async function run(file: File, proof: File, key: File): ReturnType<typeof check> {
  try {
    const proofBytes = await readBounded(proof, MAX_PROOF_SIZE);
    return await check(file, proofBytes, await readBounded(key, MAX_PUBLIC_KEY_SIZE));
  } catch {
    const lines = ["One of the files could not be read. Choose them again and retry."];
    return { verdict: "NO VERDICT", lines };
  }
}

byId("brand", HTMLElement).append(lettering("SEAL"));
startDemo();
startBlock();
startOwnFile();
