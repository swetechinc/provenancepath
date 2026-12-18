#!/usr/bin/env node
// Uploads an image to WordPress's REST API the way the block editor does, downloads one
// rendition of it, then deletes the attachment. Used as a ProvenancePath `command` step.
// Node 22 built-ins only.
//
//   node upload.mjs <rendition> <input> <output> [--variant <name>] [--keep]
//
// rendition: original   the file WordPress stored from the upload (original_image when it
//                       made a "-scaled" copy, else source_url)
//            full       what WordPress serves as the full size (source_url)
//            medium, thumbnail, large, medium_large, ...   a registered sub-size, or the
//                       full size when the upload is too small for it, as WordPress serves it
//            webp, avif the first sub-size WordPress saved in that format (an output-format
//                       conversion), from media_details.sizes or their "sources"
// --variant  sent as X-ProvenancePath-Variant; mu-plugins/provenancepath-variants.php reads it
// --keep     leave the attachment in the media library
//
// Environment: WP_URL (default http://127.0.0.1:8081), WP_USER (default pp-admin),
// WP_APP_PASSWORD (default: the .wp-app-password file next to this script).

import { readFile, writeFile } from "node:fs/promises";
import { basename, dirname, extname, join } from "node:path";
import { fileURLToPath } from "node:url";

const MIME = { ".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".png": "image/png", ".webp": "image/webp", ".avif": "image/avif", ".gif": "image/gif", ".heic": "image/heic" };

function fail(message) {
  process.stderr.write(`upload.mjs: ${message}\n`);
  process.exit(1);
}

const args = process.argv.slice(2);
const flags = { variant: "", keep: false };
const positional = [];
for (let i = 0; i < args.length; i++) {
  if (args[i] === "--variant") flags.variant = args[++i] ?? "";
  else if (args[i] === "--keep") flags.keep = true;
  else positional.push(args[i]);
}
const [rendition, input, output] = positional;
if (!rendition || !input || !output) fail("usage: node upload.mjs <rendition> <input> <output> [--variant <name>] [--keep]");

const base = (process.env.WP_URL ?? "http://127.0.0.1:8081").replace(/\/+$/, "");
const user = process.env.WP_USER ?? "pp-admin";
const here = dirname(fileURLToPath(import.meta.url));
const password = (process.env.WP_APP_PASSWORD ?? (await readFile(join(here, ".wp-app-password"), "utf8").catch(() => ""))).trim();
if (!password) fail("no application password: set WP_APP_PASSWORD or run ./stack.sh up");
const auth = `Basic ${Buffer.from(`${user}:${password}`).toString("base64")}`;
const origin = new URL(base).origin;

const type = MIME[extname(input).toLowerCase()];
if (!type) fail(`unknown image type: ${input}`);
const bytes = await readFile(input);
const name = `pp-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 8)}${extname(input).toLowerCase()}`;

const headers = { Authorization: auth, ...(flags.variant ? { "X-ProvenancePath-Variant": flags.variant } : {}) };
const res = await fetch(`${base}/wp-json/wp/v2/media`, {
  method: "POST",
  headers: { ...headers, "Content-Type": type, "Content-Disposition": `attachment; filename="${name}"` },
  body: bytes,
  redirect: "error",
  signal: AbortSignal.timeout(280_000),
});
const text = await res.text();
let media;
try {
  media = JSON.parse(text);
} catch {
  fail(`upload returned ${res.status}, not JSON: ${text.slice(0, 200)}`);
}
if (!res.ok) fail(`upload returned ${res.status}: ${media.code ?? ""} ${media.message ?? ""}`);

let error;
try {
  const url = pick(media, rendition);
  // Only download from WordPress itself, never from an address elsewhere.
  if (new URL(url).origin !== origin) throw new Error(`rendition URL is not on ${origin}`);
  const file = await fetch(url, { redirect: "error", signal: AbortSignal.timeout(60_000) });
  if (!file.ok) throw new Error(`download of ${rendition} returned ${file.status}`);
  await writeFile(output, Buffer.from(await file.arrayBuffer()));
} catch (e) {
  error = e;
}
if (!flags.keep) {
  await fetch(`${base}/wp-json/wp/v2/media/${media.id}?force=true`, { method: "DELETE", headers, redirect: "error" }).catch(() => {});
}
if (error) fail(error.message);

function pick(media, rendition) {
  const details = media.media_details ?? {};
  const sizes = details.sizes ?? {};
  const sibling = (file) => new URL(file, media.source_url).href;
  switch (rendition) {
    case "original":
      return details.original_image ? sibling(basename(details.original_image)) : media.source_url;
    case "full":
      return media.source_url;
    case "webp":
    case "avif": {
      const want = `image/${rendition}`;
      for (const size of Object.values(sizes)) {
        if (size.mime_type === want && size.source_url) return size.source_url;
        const source = size.sources?.[want];
        if (source?.file) return sibling(source.file);
      }
      throw new Error(`no ${rendition} rendition (sizes: ${Object.entries(sizes).map(([k, s]) => `${k}=${s.mime_type}`).join(", ") || "none"})`);
    }
    default: {
      const size = sizes[rendition];
      if (size?.source_url) return size.source_url;
      // WordPress makes no sub-size larger than the upload; a theme that asks for one
      // gets the full size instead (image_downsize), so serve that too.
      process.stderr.write(`upload.mjs: no "${rendition}" size (WordPress made: ${Object.keys(sizes).join(", ") || "none"}); using full, as WordPress does\n`);
      return media.source_url;
    }
  }
}
