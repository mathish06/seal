# Web demo

A static site that checks a sealed file in the browser. It opens on a sealed contract: change
one byte, and the verdict goes from `Valid` to `Altered`. Visitors can also drop their own
file, with its proof and the public key of the log, or seal a file.

```bash
npm ci
npm test               # types, vectors, damaged proofs
npm run test:browser   # the site itself, in Chrome, which must be installed
npm run page           # writes the site in dist/
```

Node.js 24 is used in CI. To look at the page: `python3 -m http.server -d dist`.

`index.html` holds the checker, how a file is sealed, what someone could try, and what a seal
does not prove. `technical.html` explains the Bitcoin date and the post-quantum signature. It
hashes the header of the Bitcoin block that dates the real proof of
`tests/vectors/anchored_proof.json`, and a test compares its header, height and dates with that
proof.

## What it checks

The same things as the [standalone verifier](../verifier/README.md), except the anchors: the
page reads them, does not check them, and says so. An unsigned proof is always refused.

- `src/check.ts` and the files it imports are the verification, without anything of the page.
- `src/json.ts` is a strict JSON parser: `JSON.parse` accepts duplicate keys, `1.0` for `1`
  and `-0`, which the proof format refuses.
- SHA-256 and BLAKE3 come from `@noble/hashes`. Only its version 1.0.0 was audited, without
  its BLAKE3. SLH-DSA comes from `@noble/post-quantum`, which has had no independent audit.

## What it seals

`src/seal.ts` writes the proof that `seal file` would write for a log of one entry, without a
signature: same format, same bytes, as a test against the frozen vectors checks. The salt comes
from `crypto.getRandomValues`. The proof only leaves the page as a download.

Such a proof never says who made it, and has no date until `seal upgrade` gives it one, from
FreeTSA at once and from Bitcoin a few hours later. The checker of the page always refuses it,
since nobody signed it. `seal verify` and the standalone verifier refuse it too, unless given
`--allow-unsigned`.

The proof holds the salt and is an ordinary download: unlike the command line, the page cannot
make it readable by its owner only. The browser can also change its name.

## Limits

- **You trust the site that serves the page.** When the answer matters, run the standalone
  verifier on your own computer.
- The files you check or seal stay in the browser: nothing in the page sends them. A content security
  policy also blocks requests, images, frames and forms, but not every way out: a script could
  still leave the page, use WebRTC, or load a script, style or font from its own
  site.

- **Another site can show this one in a frame**, and draw over it. Only an HTTP header forbids
  that, and GitHub Pages does not let a site choose its headers. Look at the address bar.

## Publication

CI publishes `dist/` to GitHub Pages from `main`, after every check has passed, and only while
the repository is public.

## The sample contract

`public/demo/contract.txt` was sealed in a log made for this demo, whose private key was
deleted. Its proof is public, salt included, unlike a real one. The altered version differs by
one byte: 48,000 euros become 49,000.

## The font

`public/fonts/archivo.woff2` is [Archivo](https://github.com/Omnibus-Type/Archivo), latin
subset, under the SIL Open Font License (`OFL.txt`, also in the licences page). It is served
with the site: nothing is loaded from elsewhere.
