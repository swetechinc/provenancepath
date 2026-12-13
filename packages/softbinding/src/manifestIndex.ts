/**
 * A manifest index on disk: manifest stores and the soft bindings that find
 * them. It is what a C2PA manifest repository keeps, small enough to build from
 * a folder of fixtures or a product's own output and to serve with the test
 * resolution server.
 *
 * Layout: <dir>/index.json lists the entries; <dir>/stores/<sha256>.c2pa holds
 * each manifest store once.
 */
import { createHash } from "node:crypto";
import { mkdir, readFile, rename, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { softBindingKind, type SoftBindingKind } from "./algorithms.js";
import { ISCC_ALG, matchIscc, type Fingerprint } from "./binding.js";
import { DEFAULT_THRESHOLD, decodeSeq, type IsccUnit } from "./iscc.js";

export interface IndexEntry {
  /** The active manifest's label (urn:c2pa:…): the id the resolution API returns. */
  manifestId: string;
  alg: string;
  kind: SoftBindingKind | "unlisted";
  /** Base64 of the value's bytes, or the value's text (TrustMark). */
  value: string;
  valueKind: "bytes" | "text";
  /** "assertion": the manifest's own soft binding. "computed": a fingerprint the indexer computed from the signed file. */
  source: "assertion" | "computed";
  /** File name of the manifest store under stores/. */
  store: string;
  /** Where the entry came from, for people reading the index. */
  asset?: string;
}

export interface IndexMatch {
  manifestId: string;
  /** 0 to 100: 100 for an identical value (or Instance-Code), else the IEP-0020 similarity. */
  similarityScore: number;
  alg: string;
  source: IndexEntry["source"];
  asset?: string;
}

const INDEX_FILE = "index.json";
const VERSION = 1;

export class ManifestIndex {
  /** Entries in the file that were not valid and were left out when it was loaded. */
  dropped = 0;
  private readonly stores = new Map<string, Uint8Array>();
  private readonly decoded = new Map<IndexEntry, IsccUnit[]>();

  private constructor(
    readonly dir: string,
    readonly entries: IndexEntry[],
  ) {}

  /** An empty index that will be saved in `dir`. */
  static create(dir: string): ManifestIndex {
    return new ManifestIndex(dir, []);
  }

  static async load(dir: string): Promise<ManifestIndex> {
    let raw: unknown;
    try {
      raw = JSON.parse(await readFile(join(dir, INDEX_FILE), "utf8"));
    } catch (e) {
      throw new Error(`${join(dir, INDEX_FILE)} is not a manifest index: ${(e as Error).message}`);
    }
    const doc = raw as { version?: unknown; entries?: unknown };
    if (doc.version !== VERSION || !Array.isArray(doc.entries)) throw new Error(`${join(dir, INDEX_FILE)} is not a version ${VERSION} manifest index`);
    const entries = doc.entries.filter((e): e is IndexEntry => {
      const x = e as Partial<IndexEntry>;
      return (
        typeof x.manifestId === "string" &&
        typeof x.alg === "string" &&
        typeof x.value === "string" &&
        typeof x.store === "string" &&
        /^[0-9a-f]{64}\.c2pa$/.test(x.store) &&
        (x.valueKind === "bytes" || x.valueKind === "text") &&
        (x.source === "assertion" || x.source === "computed")
      );
    });
    const loaded = new ManifestIndex(dir, []);
    for (const e of entries) {
      if (!loaded.entries.some((o) => o.manifestId === e.manifestId && o.alg === e.alg && o.value === e.value)) loaded.entries.push({ ...e, kind: softBindingKind(e.alg) });
    }
    loaded.dropped = doc.entries.length - entries.length;
    return loaded;
  }

  /**
   * Adds a manifest store with one soft binding. The same manifest with the
   * same binding is kept once.
   */
  add(entry: Omit<IndexEntry, "store" | "kind">, store: Uint8Array): IndexEntry {
    const name = `${createHash("sha256").update(store).digest("hex")}.c2pa`;
    this.stores.set(name, store);
    const existing = this.entries.find((e) => e.manifestId === entry.manifestId && e.alg === entry.alg && e.value === entry.value);
    if (existing) {
      // Keep the newer store for the same manifest, so no store is written without an entry.
      if (existing.store !== name) {
        this.stores.delete(existing.store);
        existing.store = name;
      }
      return existing;
    }
    const full: IndexEntry = { ...entry, kind: softBindingKind(entry.alg), store: name };
    this.entries.push(full);
    return full;
  }

  async save(): Promise<void> {
    await mkdir(join(this.dir, "stores"), { recursive: true });
    for (const [name, bytes] of this.stores) await writeFile(join(this.dir, "stores", name), bytes);
    // Write the list beside the old one and rename it into place, so a reader never sees half a file.
    const tmp = join(this.dir, `.${INDEX_FILE}.${process.pid}.${Date.now()}.tmp`);
    await writeFile(tmp, JSON.stringify({ version: VERSION, entries: this.entries }, null, 2) + "\n");
    await rename(tmp, join(this.dir, INDEX_FILE));
  }

  /** The manifest store for an id, or undefined. */
  async manifest(manifestId: string): Promise<Uint8Array | undefined> {
    const entry = this.entries.find((e) => e.manifestId === manifestId);
    if (!entry) return undefined;
    const cached = this.stores.get(entry.store);
    if (cached) return cached;
    let bytes: Uint8Array;
    try {
      bytes = new Uint8Array(await readFile(join(this.dir, "stores", entry.store)));
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code === "ENOENT") return undefined;
      throw e;
    }
    this.stores.set(entry.store, bytes);
    return bytes;
  }

  /** Algorithms the index can answer for, by kind, as the resolution API lists them. */
  algorithms(): { watermarks: Array<{ alg: string }>; fingerprints: Array<{ alg: string }> } {
    const algs = new Set(this.entries.map((e) => e.alg));
    algs.add(ISCC_ALG);
    const all = [...algs].sort();
    return {
      watermarks: all.filter((a) => softBindingKind(a) === "watermark").map((alg) => ({ alg })),
      fingerprints: all.filter((a) => softBindingKind(a) !== "watermark").map((alg) => ({ alg })),
    };
  }

  /** Entries whose ISCC soft binding matches a file's fingerprint, best first. */
  matchFingerprint(fp: Fingerprint, threshold = DEFAULT_THRESHOLD, maxResults = 10): IndexMatch[] {
    const out: IndexMatch[] = [];
    for (const e of this.entries) {
      if (e.alg !== ISCC_ALG || e.valueKind !== "bytes") continue;
      const units = this.units(e);
      if (!units) continue;
      const m = matchIscc(units, fp, threshold);
      if (m.matches) out.push(this.match(e, m.score));
    }
    return best(out, maxResults);
  }

  /**
   * Entries for a soft binding value: equal values for a watermark or other
   * algorithm, IEP-0020 similarity for io.iscc.v0.
   */
  matchBinding(alg: string, value: { bytes?: Uint8Array; text?: string }, threshold = DEFAULT_THRESHOLD, maxResults = 10): IndexMatch[] {
    if (alg === ISCC_ALG) {
      if (!value.bytes) return [];
      const units = decodeSeq(value.bytes);
      return this.matchFingerprint({ units, codes: [], seq: value.bytes, base64: "" }, threshold, maxResults);
    }
    const want = value.bytes ? Buffer.from(value.bytes).toString("base64") : value.text;
    const kind = value.bytes ? "bytes" : "text";
    return best(
      this.entries.filter((e) => e.alg === alg && e.valueKind === kind && e.value === want).map((e) => this.match(e, 100)),
      maxResults,
    );
  }

  private units(e: IndexEntry): IsccUnit[] | undefined {
    if (!this.decoded.has(e)) {
      try {
        this.decoded.set(e, decodeSeq(Uint8Array.from(Buffer.from(e.value, "base64"))));
      } catch {
        return undefined;
      }
    }
    return this.decoded.get(e);
  }

  private match(e: IndexEntry, score: number): IndexMatch {
    return { manifestId: e.manifestId, similarityScore: score, alg: e.alg, source: e.source, ...(e.asset ? { asset: e.asset } : {}) };
  }
}

/** One match per manifest (its best), best first, then by id so results are stable. */
function best(matches: IndexMatch[], max: number): IndexMatch[] {
  const byId = new Map<string, IndexMatch>();
  for (const m of matches) {
    const prev = byId.get(m.manifestId);
    if (!prev || m.similarityScore > prev.similarityScore) byId.set(m.manifestId, m);
  }
  return [...byId.values()].sort((a, b) => b.similarityScore - a.similarityScore || a.manifestId.localeCompare(b.manifestId)).slice(0, Math.max(1, max));
}
