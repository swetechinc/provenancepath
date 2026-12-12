#!/usr/bin/env node
// Download the real-world corpus listed in corpus/corpus.json into .corpus/.
// Media files are checked against their pinned sha256; a mismatch is an error.
// Trust lists change as the C2PA adds members, so they are not pinned.
import { createHash } from "node:crypto";
import { mkdir, readFile, writeFile, access } from "node:fs/promises";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const corpus = JSON.parse(await readFile(join(root, "corpus", "corpus.json"), "utf8"));
const out = join(root, ".corpus");
await mkdir(out, { recursive: true });
const sha = (b) => createHash("sha256").update(b).digest("hex");
const exists = (p) => access(p).then(() => true, () => false);

async function get(url) {
  for (let attempt = 1; ; attempt++) {
    try {
      const res = await fetch(url, { redirect: "follow" });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      return new Uint8Array(await res.arrayBuffer());
    } catch (e) {
      if (attempt >= 3) throw new Error(`${url}: ${e.message}`);
      await new Promise((r) => setTimeout(r, 1000 * attempt));
    }
  }
}

let failed = 0;
for (const t of corpus.trust) {
  const p = join(out, t.file);
  if (await exists(p)) continue;
  await writeFile(p, await get(t.url));
  console.log(`trust  ${t.file}`);
}
for (const f of corpus.files) {
  const p = join(out, f.file);
  if (await exists(p) && sha(await readFile(p)) === f.sha256) continue;
  let bytes;
  try {
    bytes = await get(f.url);
  } catch (e) {
    // Optional files come from sources that may disappear; the corpus test skips them when absent.
    if (f.optional) {
      console.warn(`skipped optional ${f.file}: ${e.message}`);
      continue;
    }
    throw e;
  }
  if (sha(bytes) !== f.sha256 && f.optional) {
    console.warn(`skipped optional ${f.file}: its sha256 changed upstream (got ${sha(bytes)}).`);
    continue;
  }
  if (sha(bytes) !== f.sha256) {
    console.error(`MISMATCH ${f.file}: expected ${f.sha256}, got ${sha(bytes)}. The upstream file changed; review it before updating corpus.json.`);
    failed++;
    continue;
  }
  await writeFile(p, bytes);
  console.log(`file   ${f.file}`);
}
if (failed) process.exit(1);
console.log(`corpus ready in ${out}`);
