// Downloads one test image from the Worker, as uploaded or through Cloudflare's resizing.
//
//   node fetch.mjs <options> <input> <output>
//
// <options> is what goes after /cdn-cgi/image/, such as width=120,format=webp, or
// "original" for the file as uploaded. The image is found by the SHA-256 of <input>, so
// it must be one that prepare.mjs copied and Wrangler uploaded.
//
// Needs CF_IMAGES_URL, the address `wrangler deploy` prints. Node 22 built-ins only.
import { createHash } from "node:crypto";
import { readFile, writeFile } from "node:fs/promises";
import { extname } from "node:path";

// What Chrome sends for an image. It decides the result: without image/webp or image/avif
// here, Cloudflare answers format=webp and format=avif with a JPEG.
const accept = process.env.CF_IMAGES_ACCEPT ?? "image/avif,image/webp,image/apng,image/svg+xml,image/*,*/*;q=0.8";
const base = process.env.CF_IMAGES_URL;
const [options, input, output] = process.argv.slice(2);

function fail(message) {
  process.stderr.write(`${message}\n`);
  process.exit(1);
}

if (!base) fail("set CF_IMAGES_URL to the Worker's address, such as https://provenancepath-image-test.<your-subdomain>.workers.dev");
if (!options || !input || !output) fail("usage: node fetch.mjs <options|original> <input> <output>");

const sent = await readFile(input);
const sha256 = (b) => createHash("sha256").update(b).digest("hex");
const path = `/i/${sha256(sent)}${extname(input).toLowerCase()}`;
const url = new URL(options === "original" ? path : `/cdn-cgi/image/${options}${path}`, base);

const res = await fetch(url, { headers: { accept }, redirect: "manual", signal: AbortSignal.timeout(50_000) });
// Cloudflare explains a failed transformation in this header, as "err=<code>".
const why = res.headers.get("cf-resized");
if (res.status !== 200) fail(`GET ${url.pathname}: HTTP ${res.status}${why ? ` (cf-resized: ${why})` : ""}`);
if (options !== "original") {
  // With no cf-resized header the image never went through Cloudflare Images (resizing is
  // off, say), and the result would say nothing about it.
  if (!why) fail(`GET ${url.pathname}: no cf-resized header, so Cloudflare did not process this image`);
  if (why && /\berr=/.test(why)) fail(`GET ${url.pathname}: cf-resized: ${why}`);
}
await writeFile(output, Buffer.from(await res.arrayBuffer()));
