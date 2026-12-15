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
/** After a failed refresh, how long to use the old copy before trying again, so an offline machine doesn't wait on every run. */
export const TRUST_RETRY_MS = 60 * 60 * 1000;
const TRUST_HOSTS = ["raw.githubusercontent.com"];
const MAX_BYTES = 4 * 1024 * 1024;
/** One file holds all four lists, so a write is a single rename and two runs can't mix their copies. */
const BUNDLE = "trust-lists.json";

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
  /** Each list's text, by file name. */
  texts: Record<string, string>;
  dir: string;
  fetchedAt: Date;
  /** Set when the copy used is older than a week because a refresh failed or was tried within the hour: why. */
  stale?: string;
  /** Set when the lists were downloaded but could not be saved in the cache: why. They are still used for this run. */
  notSaved?: string;
  /** True when this call downloaded the lists. */
  downloaded: boolean;
}

interface Bundle {
  fetchedAt: string;
  /** When a refresh last failed, and why. */
  lastFailure?: { at: string; why: string };
  lists: Record<string, { url: string; sha256: string; text: string }>;
}

const sha256 = (t: string) => createHash("sha256").update(t).digest("hex");

async function readBundle(dir: string): Promise<Bundle | undefined> {
  let b: Bundle;
  try {
    b = JSON.parse(await readFile(join(dir, BUNDLE), "utf8")) as Bundle;
  } catch {
    return undefined;
  }
  if (typeof b?.fetchedAt !== "string" || Number.isNaN(Date.parse(b.fetchedAt))) return undefined;
  for (const l of TRUST_LISTS) {
    const e = b.lists?.[l.file];
    // A copy that was changed by hand, or that a different version wrote, is not used.
    if (typeof e?.text !== "string" || e.sha256 !== sha256(e.text)) return undefined;
  }
  return b;
}

async function writeBundle(dir: string, b: Bundle): Promise<void> {
  await mkdir(dir, { recursive: true });
  const tmp = join(dir, `.${BUNDLE}.${process.pid}.${Date.now()}.tmp`);
  await writeFile(tmp, JSON.stringify(b) + "\n");
  await rename(tmp, join(dir, BUNDLE));
}

/** Download all four lists and check each is PEM whose certificates parse. Writes nothing. */
export async function fetchTrustLists(fetcher: TrustFetcher = fetchOverHttps): Promise<Record<string, string>> {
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
  return texts;
}

const bundleOf = (texts: Record<string, string>, at: Date): Bundle => ({
  fetchedAt: at.toISOString(),
  lists: Object.fromEntries(TRUST_LISTS.map((l) => [l.file, { url: l.url, sha256: sha256(texts[l.file]!), text: texts[l.file]! }])),
});

/** Download the lists and save them in the cache folder. For tests and for seeding a cache. */
export async function downloadTrustLists(dir: string, fetcher: TrustFetcher = fetchOverHttps, now = new Date()): Promise<Record<string, string>> {
  const texts = await fetchTrustLists(fetcher);
  await writeBundle(dir, bundleOf(texts, now));
  return texts;
}

/**
 * The C2PA trust lists from the cache, downloaded first when there is no
 * usable copy, when the copy is older than a week (or dated in the future),
 * or when refresh is set. A failed refresh falls back to the cached copy and
 * says so in `stale`, and the next try waits an hour unless refresh is set.
 */
export async function c2paTrustLists(opts: { dir?: string; refresh?: boolean; fetcher?: TrustFetcher; now?: Date } = {}): Promise<TrustLists> {
  const dir = opts.dir ?? trustCacheDir();
  const now = opts.now ?? new Date();
  const cached = await readBundle(dir);
  const age = cached ? now.getTime() - Date.parse(cached.fetchedAt) : Infinity;
  const fresh = age >= 0 && age < TRUST_MAX_AGE_MS;
  const lastFailure = cached?.lastFailure;
  const failedAgo = lastFailure ? now.getTime() - Date.parse(lastFailure.at) : Infinity;
  const recentlyFailed = failedAgo >= 0 && failedAgo < TRUST_RETRY_MS;
  const result = (texts: Record<string, string>, fetchedAt: Date, extra: Partial<TrustLists>): TrustLists => {
    const pick = (kind: string) => TRUST_LISTS.filter((l) => l.kind === kind).map((l) => texts[l.file]!);
    return { anchors: pick("anchors"), allowed: pick("allowed"), tsa: pick("tsa"), texts, dir, fetchedAt, downloaded: false, ...extra };
  };
  const cachedTexts = (b: Bundle) => Object.fromEntries(TRUST_LISTS.map((l) => [l.file, b.lists[l.file]!.text]));

  if (cached && !opts.refresh && (fresh || recentlyFailed)) {
    return result(cachedTexts(cached), new Date(cached.fetchedAt), fresh ? {} : { stale: `the last refresh failed within the hour: ${lastFailure!.why}` });
  }
  let texts: Record<string, string>;
  try {
    texts = await fetchTrustLists(opts.fetcher);
  } catch (e) {
    const why = e instanceof Error ? e.message : String(e);
    if (!cached) throw new TrustListError(`${why}. Check the network, or pass trust lists you already have with --trust, --allowed and --tsa`);
    // Remember the failure so the next runs don't wait on the network again; not saving it is harmless.
    await writeBundle(dir, { ...cached, lastFailure: { at: now.toISOString(), why } }).catch(() => undefined);
    return result(cachedTexts(cached), new Date(cached.fetchedAt), { stale: why });
  }
  try {
    await writeBundle(dir, bundleOf(texts, now));
  } catch (e) {
    return result(texts, now, { downloaded: true, notSaved: `${dir}: ${e instanceof Error ? e.message : String(e)}` });
  }
  return result(texts, now, { downloaded: true });
}
