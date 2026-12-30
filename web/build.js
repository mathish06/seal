// SPDX-License-Identifier: AGPL-3.0-or-later
/** Write the whole site in dist/: the files of public/, and one script per page. */

import { cpSync, readFileSync, rmSync, writeFileSync } from "node:fs";

import { build } from "esbuild";

rmSync("dist", { recursive: true, force: true });
cpSync("public", "dist", { recursive: true });
await build({
  entryPoints: ["src/page.ts", "src/technical.ts"],
  outdir: "dist",
  bundle: true,
  minify: true,
  format: "esm",
  target: "es2022",
  charset: "utf8",
  legalComments: "eof",
  alias: { "demo-proof": "./public/demo/contract.txt.seal.json" },
  loader: { ".txt": "binary", ".json": "binary", ".pub": "binary" },
});

// Their licence asks that its text goes along with the code of the libraries.
const licenses = ["hashes", "curves", "post-quantum"].map(
  (name) => `@noble/${name}\n\n${readFileSync(`node_modules/@noble/${name}/LICENSE`, "utf8")}`,
);
const own = "The page itself is part of Seal, licensed under AGPL-3.0-or-later:\n\n";
licenses.push(own + readFileSync("../LICENSE", "utf8"));
licenses.push(`The Archivo font\n\n${readFileSync("public/fonts/OFL.txt", "utf8")}`);
writeFileSync("dist/licenses.txt", licenses.join(`\n${"-".repeat(72)}\n\n`));
