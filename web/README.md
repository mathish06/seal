# Web demo

A static page that checks a sealed file in the browser. It opens on a sealed picture: change
one pixel, and the verdict goes from `VALID` to `ALTERED`. Visitors can also check their own
file, with its proof and the public key of the log.

```bash
npm ci
npm test               # types, vectors, damaged proofs
npm run test:browser   # the page itself, in Chrome, which must be installed
npm run page           # writes the site in dist/
```

Node.js 24 is used in CI. To look at the page: `python3 -m http.server -d dist`.

Around the demo, the page explains how a file is sealed, what the Bitcoin date and the
post-quantum signature bring, what someone could try, and what a seal does not prove. It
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

## Limits

- **You trust the site that serves the page.** When the answer matters, run the standalone
  verifier on your own computer.
- The files you check stay in the browser: nothing in the page sends them. A content security
  policy also blocks requests, images, frames and forms, but not every way out: a script could
  still leave the page, use WebRTC, or load a script or style from its own site.

## The demo picture

`demo/draw_picture.py` draws `public/demo/picture.bmp`, an uncompressed image: one pixel is
three bytes of the file, and no other byte depends on it. It was sealed in a log made for this
demo, whose private key was deleted. Its proof is public, salt included, unlike a real one.
