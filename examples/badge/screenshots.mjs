#!/usr/bin/env node
// Takes pictures of the badge demo that build.mjs writes, for the README.
//
//   node examples/badge/build.mjs out
//   PLAYWRIGHT_DIR=/path/with/node_modules/playwright node examples/badge/screenshots.mjs out shots
//
// Playwright is not a dependency of this repository: CI installs it into a
// separate folder and drives the Chrome that the runner already has, so no
// browser is downloaded. Build the page without .corpus/ so the pictures hold
// only the signed test fixtures, which this repository may share.
import { mkdir } from "node:fs/promises";
import { createRequire } from "node:module";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";

const [site = "out", shots = "shots"] = process.argv.slice(2);
const pwDir = process.env.PLAYWRIGHT_DIR;
if (!pwDir) throw new Error("Set PLAYWRIGHT_DIR to a folder where playwright is installed");
const { chromium } = createRequire(join(resolve(pwDir), "noop.js"))("playwright");

await mkdir(shots, { recursive: true });
const browser = await chromium.launch({ channel: process.env.PLAYWRIGHT_CHANNEL ?? "chrome" });
try {
  // Reduced motion turns off the panel's fade-in, so a picture never catches it half drawn.
  const page = await browser.newPage({ viewport: { width: 1280, height: 900 }, deviceScaleFactor: 2, reducedMotion: "reduce" });
  await page.goto(pathToFileURL(resolve(site, "index.html")).href);
  await page.waitForLoadState("networkidle");

  // The whole page with every badge closed.
  await page.screenshot({ path: join(shots, "badge-states.png"), fullPage: true });

  // One card per state with its panel open.
  const states = [
    ["captured", "verified"],
    ["ai-generated", "ai-generated"],
    ["untrusted-signer", "untrusted"],
    ["tampered", "changed"],
    ["stripped", "none"],
  ];
  for (const [fixture, name] of states) {
    const card = page.locator("li.card", { has: page.getByRole("heading", { level: 2, name: `Test fixture: ${fixture}`, exact: true }) });
    if ((await card.count()) !== 1) throw new Error(`no single card for the ${fixture} fixture`);
    const badge = card.locator(".ppb-badge");
    await badge.click();
    const panel = card.locator(".ppb-panel");
    await panel.waitFor({ state: "visible" });
    // boundingBox() is relative to the viewport; a full-page clip needs page coordinates.
    const scroll = await page.evaluate(() => ({ x: window.scrollX, y: window.scrollY }));
    const shift = (r) => ({ ...r, x: r.x + scroll.x, y: r.y + scroll.y });
    const a = shift(await card.boundingBox());
    const b = shift(await panel.boundingBox());
    const pad = 12;
    const x = Math.max(0, Math.min(a.x, b.x) - pad);
    const y = Math.max(0, Math.min(a.y, b.y) - pad);
    const clip = {
      x,
      y,
      width: Math.max(a.x + a.width, b.x + b.width) + pad - x,
      height: Math.max(a.y + a.height, b.y + b.height) + pad - y,
    };
    await page.screenshot({ path: join(shots, `badge-${name}.png`), clip, fullPage: true });
    await card.locator(".ppb-close").click();
  }
  console.log(`Wrote pictures to ${shots}`);
} finally {
  await browser.close();
}
