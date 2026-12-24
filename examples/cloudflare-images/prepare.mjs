// Copies the test images from ./fixtures to ./public/i, named by their SHA-256, for Wrangler to upload.
//
//   node prepare.mjs
//
// Only the images are copied: the fixtures folder also holds the test signer's key and
// certificates, which have no business on a public address. Node 22 built-ins only.
import { createHash } from "node:crypto";
import { mkdir, readFile, rm, writeFile } from "node:fs/promises";
import { extname, join } from "node:path";

const formats = new Set(["jpeg", "png", "webp"]);
const index = JSON.parse(await readFile("fixtures/index.json", "utf8"));
await rm("public", { recursive: true, force: true });
await mkdir("public/i", { recursive: true });
// Kept out of search engines, and cached for an hour: Cloudflare spends less effort on
// images that may not be cached, which is not what a real site gets.
await writeFile("public/_headers", "/*\n  X-Robots-Tag: noindex\n  Cache-Control: public, max-age=3600\n");

let count = 0;
for (const f of index.fixtures) {
  if (!formats.has(f.format)) continue;
  const bytes = await readFile(join("fixtures", f.file));
  const hash = createHash("sha256").update(bytes).digest("hex");
  await writeFile(`public/i/${hash}${extname(f.file)}`, bytes);
  count++;
}
if (!count) {
  process.stderr.write("no JPEG, PNG or WebP fixtures found; run: npx provenancepath fixtures fixtures --formats jpeg,png,webp\n");
  process.exit(1);
}
process.stdout.write(`${count} images ready in public/i\n`);
