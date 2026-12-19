#!/usr/bin/env node
// A fake watermark plug-in for tests, so the plug-in contract can be tested
// without a model. It hides a short text in the least significant bits of the
// red channel: lossless copies keep it, a resize or a lossy re-encode loses it.
// It is not a real watermark and is not robust to anything.
//
//   fake-watermark.mjs decode [--mode=<mode>] <image>
//   fake-watermark.mjs encode [--mode=<mode>] <input> <output> [<value>]
//
// Modes, to test failures: bad-json, not-object, no-alg, fail, sleep, silent, no-output, other-alg.
import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import sharp from "sharp";

const ALG = "org.provenancepath.test.lsb";
const MAGIC = 0xa55a;
const [cmd, ...rest] = process.argv.slice(2);
const mode = rest[0]?.startsWith("--mode=") ? rest.shift().slice(7) : "";

if (mode === "fail") {
  process.stderr.write("the fake tool was told to fail\n");
  process.exit(3);
}
if (mode === "sleep") await new Promise((r) => setTimeout(r, 30_000));
if (mode === "silent") process.exit(0);
if (mode === "bad-json") {
  console.log("not json at all");
  process.exit(0);
}
if (mode === "not-object") {
  console.log("[1, 2]");
  process.exit(0);
}
if (mode === "no-alg") {
  console.log(JSON.stringify({ found: false }));
  process.exit(0);
}

const alg = mode === "other-alg" ? "org.provenancepath.test.other" : ALG;

async function pixels(path) {
  const { data, info } = await sharp(path).removeAlpha().raw().toBuffer({ resolveWithObject: true });
  return { data, info };
}

function readBits(data, from, n) {
  let v = 0;
  for (let i = 0; i < n; i++) v = (v << 1) | (data[(from + i) * 3] & 1);
  return v >>> 0;
}

if (cmd === "decode") {
  const { data } = await pixels(rest[0]);
  // A log line first, as real tools print: only the last line counts.
  console.log("fake-watermark: decoding");
  if (readBits(data, 0, 16) !== MAGIC) {
    console.log(JSON.stringify({ alg, found: false }));
  } else {
    const len = readBits(data, 16, 8);
    const bytes = Buffer.alloc(len);
    for (let i = 0; i < len; i++) bytes[i] = readBits(data, 24 + i * 8, 8);
    console.log(JSON.stringify({ alg, found: true, value: bytes.toString("utf8"), confidence: 1 }));
  }
} else if (cmd === "encode") {
  const [input, output, given] = rest;
  const value = given ?? `fake-${createHash("sha256").update(await readFile(input)).digest("hex").slice(0, 12)}`;
  const { data, info } = await pixels(input);
  const payload = Buffer.from(value, "utf8");
  const bits = [];
  for (let i = 15; i >= 0; i--) bits.push((MAGIC >> i) & 1);
  for (let i = 7; i >= 0; i--) bits.push((payload.length >> i) & 1);
  for (const b of payload) for (let i = 7; i >= 0; i--) bits.push((b >> i) & 1);
  bits.forEach((b, i) => {
    data[i * 3] = (data[i * 3] & 0xfe) | b;
  });
  if (mode !== "no-output") {
    const img = sharp(data, { raw: { width: info.width, height: info.height, channels: 3 } });
    const ext = output.slice(output.lastIndexOf(".") + 1).toLowerCase();
    await (ext === "jpg" || ext === "jpeg" ? img.jpeg({ quality: 95 }) : ext === "webp" ? img.webp({ lossless: true }) : img.png()).toFile(output);
  }
  console.log(JSON.stringify({ alg, value }));
} else {
  process.stderr.write("usage: fake-watermark.mjs decode|encode ...\n");
  process.exit(2);
}
