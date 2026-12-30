// SPDX-License-Identifier: AGPL-3.0-or-later
/** Files that esbuild puts in the page itself, so that it has nothing to download. */

declare module "*.bmp" {
  const content: Uint8Array;
  export default content;
}
// A name of its own (see build.js): TypeScript reads a .json path itself.
declare module "demo-proof" {
  const content: Uint8Array;
  export default content;
}
declare module "*.pub" {
  const content: Uint8Array;
  export default content;
}
