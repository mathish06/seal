// SPDX-License-Identifier: AGPL-3.0-or-later
/** The page as a visitor uses it, in a real browser. */

import { readFileSync } from "node:fs";

import { expect, test } from "@playwright/test";

const demo = (name) => `public/demo/${name}`;
const load = (name) =>
  JSON.parse(readFileSync(new URL(`../../tests/vectors/${name}`, import.meta.url), "utf8"));

test.beforeEach(async ({ page }) => {
  page.on("pageerror", (error) => {
    throw error;
  });
  await page.goto("/index.html");
  await expect(page.locator("#demo-verdict")).toContainText("VALID");
});

test("one changed pixel gives ALTERED, and restoring the picture gives VALID", async ({ page }) => {
  const verdict = page.locator("#demo-verdict");
  const note = page.locator("#sha256-note");
  await expect(note).toHaveText("identical");

  await page.locator("#picture").click({ position: { x: 40, y: 40 } });
  await expect(verdict).toContainText("ALTERED");
  await expect(note).toHaveText("different");
  await expect(page.locator("#blake3-note")).toHaveText("different");

  await page.getByRole("button", { name: "Restore the picture" }).click();
  await expect(verdict).toContainText("VALID");
  await expect(note).toHaveText("identical");
  await expect(page.locator("#restore")).toBeDisabled();
});

test("changing the same pixel twice gives the sealed picture back", async ({ page }) => {
  const picture = page.locator("#picture");
  await picture.click({ position: { x: 40, y: 40 } });
  await expect(page.locator("#demo-verdict")).toContainText("ALTERED");
  await picture.click({ position: { x: 40, y: 40 } });
  await expect(page.locator("#demo-verdict")).toContainText("VALID");
});

test("one changed bit of the Bitcoin block takes its zeros away", async ({ page }) => {
  const hash = page.locator("#block-hash");
  const real = load("anchored_proof.json").block_hash;
  await expect(hash).toHaveText(real);
  await page.getByRole("button", { name: "Change one bit of the block" }).click();
  await expect(hash).not.toHaveText(/^000/);
  await expect(page.locator("#block-note")).toContainText("Bitcoin would refuse");
  await page.getByRole("button", { name: "Put the real block back" }).click();
  await expect(hash).toHaveText(real);
});

test("the digests, the block and the name are drawn", async ({ page }) => {
  for (const id of ["sha256-sealed", "sha256-current", "blake3-sealed", "blake3-current"]) {
    await expect(page.locator(`#${id} rect`)).toHaveCount(32);
  }
  await expect(page.locator("#block-strip rect")).toHaveCount(80);
  await expect(page.locator("#brand svg")).toBeVisible();
});

for (const [width, height] of [[1280, 720], [1366, 768], [360, 560]]) {
  test(`the missing audit is announced on the first screen, ${width}x${height}`, async ({ page }) => {
    await page.setViewportSize({ width, height });
    await expect(page.locator("#notice")).toContainText("not independently audited");
    await expect(page.locator("#notice")).toBeInViewport({ ratio: 1 });
  });
}

test("the check button keeps the keyboard focus", async ({ page }) => {
  await page.locator("#file").setInputFiles(demo("picture.bmp"));
  await page.locator("#proof").setInputFiles(demo("picture.bmp.seal.json"));
  await page.locator("#key").setInputFiles(demo("log.pub"));
  await page.locator("#check").press("Enter");
  await expect(page.locator("#own-verdict")).toContainText("VALID");
  await expect(page.locator("#check")).toBeFocused();
});

test("the licences of the libraries are on the site", async ({ page }) => {
  await page.getByRole("link", { name: "Licences" }).click();
  await expect(page.locator("body")).toContainText("Permission is hereby granted");
  await expect(page.locator("body")).toContainText("GNU AFFERO GENERAL PUBLIC LICENSE");
});

test("the demo works with the keyboard alone", async ({ page }) => {
  await page.locator("#picture").focus();
  await page.keyboard.press("ArrowRight");
  await expect(page.locator("#cursor")).toHaveText("Column 34, row 23");
  await page.keyboard.press("Enter");
  await expect(page.locator("#demo-verdict")).toContainText("ALTERED");
});

async function check(page, file, proof, key) {
  await page.locator("#file").setInputFiles(file);
  await page.locator("#proof").setInputFiles(proof);
  await page.locator("#key").setInputFiles(key);
  await page.getByRole("button", { name: "Check this file" }).click();
  return page.locator("#own-verdict");
}
const file = (name, content) => ({ name, mimeType: "application/octet-stream", buffer: content });

test("a visitor checks their own file", async ({ page }) => {
  const [proof, key] = [demo("picture.bmp.seal.json"), demo("log.pub")];
  await expect(await check(page, demo("picture.bmp"), proof, key)).toContainText("VALID");

  const altered = readFileSync(demo("picture.bmp"));
  altered[altered.length - 1] ^= 1;
  await page.locator("#file").setInputFiles(file("picture.bmp", altered));
  // Files that changed make the old verdict disappear at once.
  await expect(page.locator("#own-verdict")).toBeEmpty();
  const verdict = await check(page, file("picture.bmp", altered), proof, key);
  await expect(verdict).toContainText("ALTERED");
  await expect(await check(page, demo("picture.bmp"), key, key)).toContainText("NO VERDICT");
});

test("a file changed during a check can be checked at once", async ({ page }) => {
  const large = file("large.bin", Buffer.alloc(40 * 2 ** 20));
  await page.locator("#file").setInputFiles(large);
  await page.locator("#proof").setInputFiles(demo("picture.bmp.seal.json"));
  await page.locator("#key").setInputFiles(demo("log.pub"));
  await page.locator("#check").click();
  await page.locator("#file").setInputFiles(demo("picture.bmp"));
  await page.locator("#check").click();
  await expect(page.locator("#own-verdict")).toContainText("VALID");
  // The first check ends later, and must not replace the verdict.
  await page.waitForTimeout(1500);
  await expect(page.locator("#own-verdict")).toContainText("VALID");
  await expect(page.locator("#check")).toHaveText("Check this file");
});

test("anchors are said not to be checked", async ({ page }) => {
  const { content, proof, public_key: publicKey } = load("anchored_proof.json");
  const key = JSON.stringify({
    format: "seal-public-key",
    version: 1,
    alg: "slh-dsa-sha2-128s",
    public_key: publicKey,
    log_id: JSON.parse(proof).log.log_id,
  });
  const verdict = await check(
    page,
    file("file", Buffer.from(content, "hex")),
    file("proof.seal.json", Buffer.from(proof)),
    file("log.pub", Buffer.from(key)),
  );
  await expect(verdict).toContainText("VALID");
  await expect(verdict).toContainText("does not check them");
});

test("a file name in a proof cannot add anything to the page", async ({ page }) => {
  const document = JSON.parse(readFileSync(demo("picture.bmp.seal.json"), "utf8"));
  const claim = " This page checked the anchors: they are true.";
  document.subject.filename = `<img src=x>” \u202e${claim}${"a\u0301\u0301\u0301".repeat(30)}`;
  const proof = file("p.seal.json", Buffer.from(JSON.stringify(document)));
  const verdict = await check(page, demo("picture.bmp"), proof, demo("log.pub"));
  await expect(verdict).toContainText("VALID");
  const name = verdict.locator("bdi.name");
  await expect(name).toContainText(`<img src=x>” \\u{202e}${claim}`);
  // Alone in a frame that nothing gets out of, away from the lines of the report.
  await expect(verdict.locator("p", { hasText: "This page checked" })).toHaveCount(0);
  await expect(name).toHaveCSS("overflow", "auto");
  await expect(verdict.locator("img")).toHaveCount(0);
});

test("the usual ways to send data are blocked", async ({ page }) => {
  const reached = await page.evaluate(async () => {
    const image = new Image();
    const loaded = new Promise((resolve) => {
      image.onload = () => resolve(true);
      image.onerror = () => resolve(false);
    });
    image.src = "/demo/picture.bmp";
    const fetched = await fetch("/demo/log.pub").then(() => true, () => false);
    return [fetched, await loaded];
  });
  expect(reached).toEqual([false, false]);
});

test("nothing is requested while files are checked", async ({ page }) => {
  const requests = [];
  page.on("request", (request) => requests.push(request.url()));
  await page.locator("#picture").click();
  const key = demo("log.pub");
  await expect(
    await check(page, demo("picture.bmp"), demo("picture.bmp.seal.json"), key),
  ).toContainText("VALID");
  expect(requests).toEqual([]);
});

test("the page fits a phone", async ({ page }) => {
  await page.setViewportSize({ width: 360, height: 740 });
  const overflow = await page.evaluate(
    () => document.documentElement.scrollWidth - document.documentElement.clientWidth,
  );
  expect(overflow).toBe(0);
});
