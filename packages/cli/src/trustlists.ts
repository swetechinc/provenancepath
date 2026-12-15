import { createHash } from "node:crypto";
import { mkdir, readFile, rename, writeFile } from "node:fs/promises";
import { homedir } from "node:os";
import { join } from "node:path";
import { guardedRequest, pemText } from "@provenancepath/verifier-c2pa";

/**
 * The trust lists that real Content Credentials are checked against, kept in
 * a cache so that `--c2pa-trust` works without cloning this repository. They
 * are the same lists as corpus/corpus.json uses. They change as the C2PA adds
 * members, so they are not pinned to a hash: each copy is refreshed after a
 * week, and an older copy is used, with a note, when a refresh fails.
 */
export const TRUST_LISTS = [
  {
    file: "C2PA-TRUST-LIST.pem",
    url: "https://raw.githubusercontent.com/c2pa-org/conformance-public/main/trust-list/C2PA-TRUST-LIST.pem",
    kind: "anchors",
    source: "C2PA conformance program trust list",
  },
  {
    file: "verify-anchors.pem",
    url: "https://raw.githubusercontent.com/contentauth/verify-site/main/static/trust/anchors.pem",
    kind: "anchors",
    source: "Content Authenticity Initiative Verify interim known anchors",
  },
  {
    file: "verify-allowed.pem",
    url: "https://raw.githubusercontent.com/contentauth/verify-site/main/static/trust/allowed.pem",
    kind: "allowed",
    source: "Content Authenticity Initiative Verify interim known end-entity certificates",
  },
  {
    file: "C2PA-TSA-TRUST-LIST.pem",
    url: "https://raw.githubusercontent.com/c2pa-org/conformance-public/main/trust-list/C2PA-TSA-TRUST-LIST.pem",
    kind: "tsa",
    source: "C2PA conformance program time-stamp authority trust list",
  },
] as const;

/** How old a cached copy may be before it is refreshed. */
export const TRUST_MAX_AGE_MS = 7 * 24 * 60 * 60 * 1000;
const TRUST_HOSTS = ["raw.githubusercontent.com"];
const MAX_BYTES = 4 * 1024 * 1024;
const META = "fetched.json";

export class TrustListError extends Error {}

/** Where the lists are cached: PROVENANCEPATH_TRUST_DIR, else the user's cache folder. */
export function trustCacheDir(env: NodeJS.ProcessEnv = process.env): string {
  if (env.PROVENANCEPATH_TRUST_DIR) return env.PROVENANCEPATH_TRUST_DIR;
  const base = env.XDG_CACHE_HOME || (process.platform === "darwin" ? join(homedir(), "Library", "Caches") : process.platform === "win32" && env.LOCALAPPDATA ? env.LOCALAPPDATA : join(homedir(), ".cache"));
  return join(base, "provenancepath", "trust");
}

/** Downloads one list's text. Replaced in tests. */
export type TrustFetcher = (url: string) => Promise<string>;

const fetchOverHttps: TrustFetcher = async (url) => {
  const r = await guardedRequest(url, { allowHosts: TRUST_HOSTS, maxBytes: MAX_BYTES, timeoutMs: 20_000 }, { accept: "application/x-pem-file, text/plain" });
  if (!r.ok) throw new Error(r.detail);
  if (r.status !== 200) throw new Error(`HTTP ${r.status}`);
  return new TextDecoder().decode(r.body);
};

export interface TrustLists {
  anchors: string[];
  allowed: string[];
  tsa: string[];
  dir: string;
  fetchedAt: Date;
  /** Set when the copy used is older than a week because a refresh failed: why it failed. */
  stale?: string;
  /** True when this call downloaded the lists. */
  downloaded: boolean;
}

interface Meta {
  fetchedAt: string;
  files: Record<string, { url: string; sha256: string }>;
}

async function readCache(dir: string): Promise<{ meta: Meta; texts: Record<string, string> } | undefined> {
  let meta: Meta;
  try {
    meta = JSON.parse(await readFile(join(dir, META), "utf8")) as Meta;
  } catch {
    return undefined;
  }
  const texts: Record<string, string> = {};
  for (const l of TRUST_LISTS) {
    try {
      const text = await readFile(join(dir, l.file), "utf8");
      // A file that was changed by hand, or cut short, is not used.
      if (createHash("sha256").update(text).digest("hex") !== meta.files?.[l.file]?.sha256) return undefined;
      texts[l.file] = text;
    } catch {
      return undefined;
    }
  }
  if (Number.isNaN(Date.parse(meta.fetchedAt))) return undefined;
  return { meta, texts };
}

/** Download all four lists, check each is PEM with certificates that parse, then write them. */
export async function downloadTrustLists(dir: string, fetcher: TrustFetcher = fetchOverHttps, now = new Date()): Promise<Record<string, string>> {
  const texts: Record<string, string> = {};
  for (const l of TRUST_LISTS) {
    let text: string;
    try {
      text = await fetcher(l.url);
    } catch (e) {
      throw new TrustListError(`could not download the ${l.source} from ${l.url}: ${e instanceof Error ? e.message : String(e)}`);
    }
    try {
      pemText(text, l.file);
    } catch (e) {
      throw new TrustListError(`the ${l.source} from ${l.url} is not a PEM certificate list: ${e instanceof Error ? e.message : String(e)}`);
    }
    texts[l.file] = text;
  }
  await mkdir(dir, { recursive: true });
  const meta: Meta = { fetchedAt: now.toISOString(), files: {} };
  // Write each list beside its final name and rename it into place, then the
  // metadata last, so a run that stops half way leaves no list that is used.
  for (const l of TRUST_LISTS) {
    const text = texts[l.file]!;
    const tmp = join(dir, `.${l.file}.${process.pid}.tmp`);
    await writeFile(tmp, text);
    await rename(tmp, join(dir, l.file));
    meta.files[l.file] = { url: l.url, sha256: createHash("sha256").update(text).digest("hex") };
  }
  const tmp = join(dir, `.${META}.${process.pid}.tmp`);
  await writeFile(tmp, JSON.stringify(meta, null, 2) + "\n");
  await rename(tmp, join(dir, META));
  return texts;
}

/**
 * The C2PA trust lists from the cache, downloaded first when there is no
 * usable copy, when the copy is older than a week, or when refresh is set.
 * A failed refresh falls back to the cached copy and says so in `stale`.
 */
export async function c2paTrustLists(opts: { dir?: string; refresh?: boolean; fetcher?: TrustFetcher; now?: Date } = {}): Promise<TrustLists> {
  const dir = opts.dir ?? trustCacheDir();
  const now = opts.now ?? new Date();
  const cached = await readCache(dir);
  const fresh = cached && now.getTime() - Date.parse(cached.meta.fetchedAt) < TRUST_MAX_AGE_MS;
  let texts: Record<string, string>;
  let fetchedAt: Date;
  let stale: string | undefined;
  let downloaded = false;
  if (cached && fresh && !opts.refresh) {
    texts = cached.texts;
    fetchedAt = new Date(cached.meta.fetchedAt);
  } else {
    try {
      texts = await downloadTrustLists(dir, opts.fetcher, now);
      fetchedAt = now;
      downloaded = true;
    } catch (e) {
      const why = e instanceof Error ? e.message : String(e);
      if (!cached) throw new TrustListError(`${why}. Check the network, or pass trust lists you already have with --trust, --allowed and --tsa`);
      texts = cached.texts;
      fetchedAt = new Date(cached.meta.fetchedAt);
      stale = why;
    }
  }
  const pick = (kind: string) => TRUST_LISTS.filter((l) => l.kind === kind).map((l) => texts[l.file]!);
  return { anchors: pick("anchors"), allowed: pick("allowed"), tsa: pick("tsa"), dir, fetchedAt, downloaded, ...(stale ? { stale } : {}) };
}
