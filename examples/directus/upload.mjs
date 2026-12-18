// Uploads an image to Directus (POST /files) and downloads one rendition of it from /assets.
//
//   node upload.mjs <rendition> <input> <output>
//
// Renditions:
//   original     /assets/<id>                   the stored file, as uploaded
//   width-256    /assets/<id>?width=256         a resize (sharp)
//   webp         /assets/<id>?format=webp       a format conversion
//   avif         /assets/<id>?format=avif       a format conversion
//   quality-90   /assets/<id>?quality=90        a re-encode in the same format
//   thumbnail    /assets/<id>?key=system-large-contain   a preset the Data Studio uses (800x600, contain)
//
// Uses DIRECTUS_TOKEN (the static ADMIN_TOKEN the container was started with). Node 22 built-ins only.
import { readFile, writeFile } from "node:fs/promises";
import { basename, extname } from "node:path";

const base = process.env.DIRECTUS_URL ?? "http://127.0.0.1:8055";
const token = process.env.DIRECTUS_TOKEN ?? "pp-local-test-token";
const [rendition, input, output] = process.argv.slice(2);
const queries = {
  original: "",
  "width-256": "?width=256",
  webp: "?format=webp",
  avif: "?format=avif",
  "quality-90": "?quality=90",
  thumbnail: "?key=system-large-contain",
};

if (!(rendition in queries) || !input || !output) {
  process.stderr.write(`usage: node upload.mjs <${Object.keys(queries).join("|")}> <input> <output>\n`);
  process.exit(1);
}
const auth = { Authorization: `Bearer ${token}` };

const types = { ".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".png": "image/png", ".webp": "image/webp", ".avif": "image/avif" };
const ext = extname(input).toLowerCase();
const form = new FormData();
// Directus reads the fields before the file, so the file goes last.
form.append("title", basename(input));
form.append("file", new Blob([await readFile(input)], { type: types[ext] ?? "application/octet-stream" }), basename(input));

const res = await fetch(`${base}/files`, { method: "POST", headers: auth, body: form });
const text = await res.text();
if (!res.ok) {
  process.stderr.write(`upload failed: HTTP ${res.status} ${text.slice(0, 300)}\n`);
  process.exit(1);
}
const id = JSON.parse(text).data.id;

const img = await fetch(`${base}/assets/${id}${queries[rendition]}`, { headers: auth, redirect: "manual" });
if (img.status !== 200) {
  process.stderr.write(`GET /assets/${id}${queries[rendition]}: HTTP ${img.status} ${(await img.text()).slice(0, 300)}\n`);
  process.exit(1);
}
await writeFile(output, Buffer.from(await img.arrayBuffer()));
