// Uploads an image to Ghost through the Admin API and downloads one rendition of it.
//
//   node upload.mjs <rendition> <input> <output>
//
// Renditions:
//   original    the untouched original Ghost keeps beside the served image (name_o.ext)
//   served      the image at the URL the upload returns, which posts embed
//   w600        a responsive size from the theme's image_sizes: /content/images/size/w600/...
//               (Ghost never enlarges, so for an image 600 px wide or less this is the served image)
//   w160        a smaller size, which really resizes the 320 px fixtures: /content/images/size/w160/...
//   w160-webp   the same size converted: /content/images/size/w160/format/webp/...
//   w160-avif   the same size converted: /content/images/size/w160/format/avif/...
//
// Ghost serves only the widths the active theme lists in image_sizes (the default theme,
// Source, lists 160, 320, 600, 960, 1200 and 2000) and redirects any other.
//
// Needs GHOST_ADMIN_API_KEY ("id:secret", printed by setup.mjs). Node 22 built-ins only.
import { createHmac, randomBytes } from "node:crypto";
import { readFile, writeFile } from "node:fs/promises";
import { extname } from "node:path";

const base = process.env.GHOST_URL ?? "http://127.0.0.1:2368";
const key = process.env.GHOST_ADMIN_API_KEY;
const [rendition, input, output] = process.argv.slice(2);
const sizes = {
  original: null,
  served: null,
  w600: "size/w600/",
  w160: "size/w160/",
  "w160-webp": "size/w160/format/webp/",
  "w160-avif": "size/w160/format/avif/",
};

if (!key || !key.includes(":")) fail("set GHOST_ADMIN_API_KEY to the Admin API key printed by setup.mjs");
if (!(rendition in sizes) || !input || !output) fail(`usage: node upload.mjs <${Object.keys(sizes).join("|")}> <input> <output>`);

function fail(message) {
  process.stderr.write(`${message}\n`);
  process.exit(1);
}

// A short-lived Admin API token: an HS256 JWT signed with the key's secret.
function token() {
  const [id, secret] = key.trim().split(":");
  const enc = (o) => Buffer.from(JSON.stringify(o)).toString("base64url");
  const now = Math.floor(Date.now() / 1000);
  const body = `${enc({ alg: "HS256", typ: "JWT", kid: id })}.${enc({ iat: now, exp: now + 300, aud: "/admin/" })}`;
  return `${body}.${createHmac("sha256", Buffer.from(secret, "hex")).update(body).digest("base64url")}`;
}

const types = { ".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".png": "image/png", ".webp": "image/webp", ".avif": "image/avif", ".gif": "image/gif" };
const ext = extname(input).toLowerCase();
const form = new FormData();
// A random name, so Ghost never has to number a duplicate.
form.append("file", new Blob([await readFile(input)], { type: types[ext] ?? "application/octet-stream" }), `pp-${randomBytes(6).toString("hex")}${ext}`);
form.append("purpose", "image");

const res = await fetch(`${base}/ghost/api/admin/images/upload/`, {
  method: "POST",
  headers: { Authorization: `Ghost ${token()}`, "Accept-Version": "v6.0" },
  body: form,
});
const text = await res.text();
if (!res.ok) fail(`upload failed: HTTP ${res.status} ${text.slice(0, 300)}`);
const served = new URL(JSON.parse(text).images[0].url);
const path = served.pathname; // /content/images/2026/12/pp-....jpg

let url;
if (rendition === "served") url = path;
else if (rendition === "original") url = path.replace(/(\.[a-z0-9]+)$/i, "_o$1");
else url = path.replace("/content/images/", `/content/images/${sizes[rendition]}`);

const img = await fetch(new URL(url, base), { redirect: "manual" });
if (img.status !== 200) fail(`GET ${url}: HTTP ${img.status}`);
await writeFile(output, Buffer.from(await img.arrayBuffer()));
