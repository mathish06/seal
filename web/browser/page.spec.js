// SPDX-License-Identifier: AGPL-3.0-or-later
/** The page as a visitor uses it, in a real browser. */

import { readFileSync } from "node:fs";

import { expect, test } from "@playwright/test";

const demo = (name) => `public/demo/${name}`;
const load = (name) =>
  JSON.parse(readFileSync(new URL(`../../tests/vectors/${name}`, import.meta.url), "utf8"));

const verdictOf = (page) => page.locator("#verdict .word");
const fills = (page, id) =>
  page.locator(`#${id} rect`).evaluateAll((cells) => cells.map((c) => c.getAttribute("fill")));

test.beforeEach(async ({ page }) => {
  page.on("pageerror", (error) => {
    throw error;
  });
  await page.goto("/index.html");
  await expect(verdictOf(page)).toHaveText("Valid");
});

test("one changed byte gives Altered, and the sealed contract is valid again", async ({ page }) => {
  const digests = page.locator("#check-0");
  const [altered, intact] = ["One byte changed", "Sealed contract"].map((name) =>
    page.getByRole("button", { name }),
  );
  await expect(intact).toHaveAttribute("aria-pressed", "true");
  await expect(digests).toHaveAttribute("data-state", "pass");
  expect(await fills(page, "current")).toEqual(await fills(page, "sealed"));

  await altered.click();
  await expect(verdictOf(page)).toHaveText("Altered");
  await expect(altered).toHaveAttribute("aria-pressed", "true");
  await expect(digests).toHaveAttribute("data-state", "fail");
  await expect(digests).toContainText("Failed");
  await expect(page.locator("#check-2")).toHaveAttribute("data-state", "pass");
  await expect(page.locator("#details")).toBeEmpty();
  expect(await fills(page, "current")).not.toEqual(await fills(page, "sealed"));

  await intact.click();
  await expect(verdictOf(page)).toHaveText("Valid");
  await expect(digests).toHaveAttribute("data-state", "pass");
  expect(await fills(page, "current")).toEqual(await fills(page, "sealed"));
});

test("one changed bit of the Bitcoin block takes its zeros away", async ({ page }) => {
  await page.getByRole("link", { name: "Read the technical detail" }).click();
  const hash = page.locator("#block-hash");
  const real = load("anchored_proof.json").block_hash;
  await expect(hash).toHaveText(real);
  await expect(page.locator("#block-strip rect")).toHaveCount(80);
  await page.getByRole("button", { name: "Change one bit of the block" }).click();
  await expect(hash).not.toHaveText(/^000/);
  await expect(page.locator("#block-note")).toContainText("Bitcoin would refuse");
  await page.getByRole("button", { name: "Put the real block back" }).click();
  await expect(hash).toHaveText(real);
});

test("both digests are drawn, 64 bytes a strip", async ({ page }) => {
  for (const id of ["sealed", "current"]) {
    await expect(page.locator(`#${id} rect`)).toHaveCount(64);
    const { height } = await page.locator(`#${id} rect`).last().boundingBox();
    expect(height).toBeGreaterThan(20);
  }
});

test("the font comes with the site", async ({ page }) => {
  expect(await page.evaluate(() => document.fonts.check("16px Archivo"))).toBe(true);
  const loaded = () => [...document.fonts].map((font) => font.status);
  await expect.poll(() => page.evaluate(loaded)).toEqual(["loaded"]);
});

for (const path of ["/index.html", "/technical.html"]) {
  for (const [width, height] of [[1280, 720], [1366, 768], [360, 560]]) {
    test(`${path} announces the missing audit first, ${width}x${height}`, async ({ page }) => {
      await page.setViewportSize({ width, height });
      await page.goto(path);
      await expect(page.locator("#notice")).toContainText("not independently audited");
      await expect(page.locator("#notice")).toBeInViewport({ ratio: 1 });
    });
  }
}

test("a control keeps the keyboard focus", async ({ page }) => {
  const altered = page.getByRole("button", { name: "One byte changed" });
  await altered.focus();
  await page.keyboard.press("Enter");
  await expect(verdictOf(page)).toHaveText("Altered");
  await expect(altered).toBeFocused();
});

test("the licences of the libraries are on the site", async ({ page }) => {
  await page.getByRole("link", { name: "Licences" }).click();
  await expect(page.locator("body")).toContainText("Permission is hereby granted");
  await expect(page.locator("body")).toContainText("GNU AFFERO GENERAL PUBLIC LICENSE");
  await expect(page.locator("body")).toContainText("SIL OPEN FONT LICENSE");
});

/** Choose the three files at once, and give the block that holds the verdict and the lines. */
async function check(page, ...files) {
  await page.locator("#choose-all").setInputFiles(files);
  await expect(verdictOf(page)).toHaveText(/^(Valid|Altered|No verdict)$/);
  return page.locator("#verdict");
}
const file = (name, content) => ({ name, mimeType: "application/octet-stream", buffer: content });

const [CONTRACT, PROOF, KEY] = ["contract.txt", "contract.txt.seal.json", "log.pub"].map(demo);
const read = (path) => file(path.split("/").pop(), readFileSync(path));

test("a visitor checks their own file", async ({ page }) => {
  await expect(await check(page, CONTRACT, PROOF, KEY)).toContainText("Valid");
  await expect(page.locator(".switch [aria-pressed=true]")).toHaveCount(0);

  const altered = readFileSync(CONTRACT);
  altered[altered.length - 1] ^= 1;
  await page.locator("#choose-file").setInputFiles(file("mine.txt", altered));
  await expect(verdictOf(page)).toHaveText("Altered");
  await expect(page.locator("#name-file")).toHaveText("mine.txt");

  // A refused proof: nothing of the last check stays, and no check is said to have passed.
  await page.locator("#choose-proof").setInputFiles(file("p.seal.json", Buffer.from("{}")));
  await expect(verdictOf(page)).toHaveText("No verdict");
  await expect(page.locator(".checks [data-state=none]")).toHaveCount(4);
  for (const id of ["sealed", "current", "details"]) {
    await expect(page.locator(`#${id}`)).toBeEmpty();
  }
});

test("the visitor's files are never mixed with the sample", async ({ page }) => {
  await page.locator("#choose-file").setInputFiles(CONTRACT);
  await expect(verdictOf(page)).toHaveText("Not checked yet");
  await expect(page.locator("#verdict")).toContainText("its proof, the public key of the log");
  await expect(page.locator("#details")).toBeEmpty();
  await expect(page.locator(".checks [data-state=none]")).toHaveCount(4);
  await page.getByRole("button", { name: "Sealed contract" }).click();
  await expect(verdictOf(page)).toHaveText("Valid");
  await page.locator("#choose-key").setInputFiles(KEY);
  await expect(page.locator("#verdict")).toContainText("the file, its proof");
});

test("files can be dropped anywhere, and two for the same part are refused", async ({ page }) => {
  const drop = (names) =>
    page.evaluate((files) => {
      const dataTransfer = new DataTransfer();
      for (const [name, content] of files) dataTransfer.items.add(new File([content], name));
      const event = new DragEvent("drop", { dataTransfer, bubbles: true, cancelable: true });
      document.querySelector("footer").dispatchEvent(event);
      return event.defaultPrevented;
    }, names);
  const text = (path) => [path.split("/").pop(), readFileSync(path, "utf8")];
  expect(await drop([["a.txt", "a"], ["b.txt", "b"]])).toBe(true);
  await expect(page.locator("#files-note")).toContainText("Nothing was taken");
  await expect(page.locator("#name-file")).toContainText("€48,000");
  await drop([["contract.txt", "other"], text(PROOF), text(KEY)]);
  await expect(verdictOf(page)).toHaveText("Altered");
  await expect(page.locator("#files-note")).toBeEmpty();
  await drop([text(CONTRACT)]);
  await expect(verdictOf(page)).toHaveText("Valid");
});

test("a file changed during a check can be checked at once", async ({ page }) => {
  const large = file("large.bin", Buffer.alloc(40 * 2 ** 20));
  await page.locator("#choose-all").setInputFiles([large, read(PROOF), read(KEY)]);
  await expect(verdictOf(page)).toHaveText("Checking…");
  await page.locator("#choose-file").setInputFiles(CONTRACT);
  await expect(verdictOf(page)).toHaveText("Valid");
  // The first check ends later, and must not replace the verdict.
  await page.waitForTimeout(1500);
  await expect(verdictOf(page)).toHaveText("Valid");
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
  await expect(verdict).toContainText("Valid");
  await expect(verdict).toContainText("does not check them");
});

test("a file name in a proof cannot add anything to the page", async ({ page }) => {
  const document = JSON.parse(readFileSync(PROOF, "utf8"));
  const claim = " This page checked the anchors: they are true.";
  document.subject.filename = `<img src=x>” \u202e${claim}${"a\u0301\u0301\u0301".repeat(30)}`;
  const proof = file("p.seal.json", Buffer.from(JSON.stringify(document)));
  const verdict = await check(page, read(CONTRACT), proof, read(KEY));
  await expect(verdict).toContainText("Valid");
  const name = page.locator("#details bdi.name");
  await expect(name).toContainText(`<img src=x>” \\u{202e}${claim}`);
  // Alone in a frame that nothing gets out of, away from the lines of the report.
  await expect(page.locator(".tool p", { hasText: "This page checked" })).toHaveCount(0);
  await expect(name).toHaveCSS("overflow", "auto");
  await expect(page.locator("img")).toHaveCount(0);
});

test("the usual ways to send data are blocked", async ({ page }) => {
  const reached = await page.evaluate(async () => {
    const image = new Image();
    const loaded = new Promise((resolve) => {
      image.onload = () => resolve(true);
      image.onerror = () => resolve(false);
    });
    image.src = "/demo/contract.txt";
    const fetched = await fetch("/demo/log.pub").then(() => true, () => false);
    return [fetched, await loaded];
  });
  expect(reached).toEqual([false, false]);
});

test("nothing is requested while files are checked", async ({ page }) => {
  const requests = [];
  page.on("request", (request) => requests.push(request.url()));
  await page.getByRole("button", { name: "One byte changed" }).click();
  await expect(verdictOf(page)).toHaveText("Altered");
  await expect(await check(page, CONTRACT, PROOF, KEY)).toContainText("Valid");
  expect(requests).toEqual([]);
});

test("the pages fit a phone", async ({ page }) => {
  await page.setViewportSize({ width: 360, height: 740 });
  for (const path of ["/index.html", "/technical.html"]) {
    await page.goto(path);
    const overflow = await page.evaluate(
      () => document.documentElement.scrollWidth - document.documentElement.clientWidth,
    );
    expect(overflow).toBe(0);
  }
});
