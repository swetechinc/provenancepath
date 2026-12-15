import { createHash } from "node:crypto";
import { isIP } from "node:net";
import { c2paLinkFromHeader, guardedRequest, isPublicAddress } from "@provenancepath/verifier-c2pa";

/**
 * Reading a file from a URL, the way a browser asks for it. Image CDNs and
 * services such as Next.js Image, Cloudinary or imgproxy pick the format they
 * serve from the request's Accept header, so the same URL can keep a
 * credential for one browser and drop it for another. Each profile sends the
 * Accept header that browser sends for an <img>; versions differ a little.
 * Only the Accept header changes: a CDN that also picks the format from the
 * User-Agent can still serve a real browser something else.
 */
export const ACCEPT_PROFILES: Record<string, string> = {
  any: "*/*",
  chrome: "image/avif,image/webp,image/apng,image/svg+xml,image/*,*/*;q=0.8",
  firefox: "image/avif,image/webp,image/png,image/svg+xml,image/*;q=0.8,*/*;q=0.5",
  safari: "image/webp,image/avif,image/jxl,image/heic,image/heic-sequence,video/*;q=0.8,image/png,image/svg+xml,image/*;q=0.8,*/*;q=0.5",
};

/** Largest file read from a URL, and how long a request may take, redirects included. */
export const URL_MAX_BYTES = 64 * 1024 * 1024;
export const URL_TIMEOUT_MS = 30_000;

export const isUrl = (s: string) => /^https?:\/\//i.test(s);

/** Profiles from --as: a comma-separated list of names, or "all". */
export function profilesFrom(value: string | undefined, fallback: string[]): string[] {
  if (!value) return fallback;
  const names = value.split(",").map((s) => s.trim()).filter(Boolean);
  if (names.includes("all")) return Object.keys(ACCEPT_PROFILES);
  const unknown = names.filter((n) => !(n in ACCEPT_PROFILES));
  if (unknown.length || !names.length) throw new UrlError(`--as takes ${Object.keys(ACCEPT_PROFILES).join(", ")} or all, not ${unknown.join(", ") || "nothing"}`);
  return names;
}

export class UrlError extends Error {}

export interface FetchedUrl {
  url: string;
  profile: string;
  accept: string;
  /** The URL that answered, after redirects. */
  finalUrl: string;
  status: number;
  contentType?: string;
  bytes: Uint8Array;
  sha256: string;
  /** A remote manifest named by the response's Link header (rel="c2pa-manifest"). */
  linkUrl?: string;
}

/**
 * GET a URL with one profile's Accept header. HTTPS to public addresses only,
 * like remote manifests, unless allowPrivate: then private addresses, other
 * ports and plain http to this machine are allowed, for a local dev server.
 */
export async function fetchUrl(url: string, profile: string, opts: { allowPrivate?: boolean; accept?: string } = {}): Promise<FetchedUrl> {
  const accept = opts.accept ?? ACCEPT_PROFILES[profile]!;
  let host: string;
  try {
    host = new URL(url).hostname.replace(/^\[|\]$/g, "").toLowerCase();
  } catch {
    throw new UrlError(`${url} is not a valid URL`);
  }
  const res = await guardedRequest(
    url,
    {
      maxBytes: URL_MAX_BYTES,
      timeoutMs: URL_TIMEOUT_MS,
      // --allow-private is for the server the user named: redirects may not leave that host for another one,
      // so a public site cannot send the request into this network.
      ...(opts.allowPrivate ? { allowPrivateNetworks: true, allowHosts: [host] } : {}),
    },
    { accept, ...(opts.allowPrivate ? { allowLoopbackHttp: true } : {}) },
  );
  if (!res.ok) {
    const local = host === "localhost" || host.endsWith(".localhost") || (isIP(host) !== 0 && !isPublicAddress(host));
    const hint = res.refused && !opts.allowPrivate && (local || /resolves only to addresses that are not public/.test(res.detail)) ? " (for a server on this machine or your own network, add --allow-private)" : "";
    throw new UrlError(`${url}: ${res.detail}${hint}`);
  }
  if (res.status !== 200) throw new UrlError(`${url} answered ${res.status}`);
  const linkUrl = c2paLinkFromHeader(res.link, res.url);
  return {
    url,
    profile,
    accept,
    finalUrl: res.url,
    status: res.status,
    ...(res.contentType ? { contentType: res.contentType } : {}),
    bytes: res.body,
    sha256: createHash("sha256").update(res.body).digest("hex"),
    ...(linkUrl ? { linkUrl } : {}),
  };
}

export function formatBytes(n: number): string {
  return n < 1024 ? `${n} B` : n < 1024 * 1024 ? `${(n / 1024).toFixed(1)} KB` : `${(n / 1024 / 1024).toFixed(1)} MB`;
}
