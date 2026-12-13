import { lookup as dnsLookup } from "node:dns";
import { constants } from "node:fs";
import { open, realpath, stat } from "node:fs/promises";
import { request } from "node:https";
import { rootCertificates } from "node:tls";
import { BlockList, isIP } from "node:net";
import { isAbsolute, join, resolve, sep } from "node:path";
import type { LookupFunction } from "node:net";
import type { RemoteManifestCheck, RemoteSource } from "@provenancepath/core";

/**
 * Where to find manifests that live outside the files they describe. Both
 * ways are off unless set: a link inside a file is written by whoever made the
 * file, so following it is a request the file's author chooses.
 */
export interface RemoteManifestOptions {
  /**
   * Read manifests from local folders instead of the network: a URL that
   * starts with a key is read from the folder it maps to, with the rest of the
   * URL's path as the file's path. Keys must end with "/".
   * Example: { "https://cdn.example.com/manifests/": "./manifests" }.
   */
  directories?: Record<string, string>;
  /** Fetch manifests over HTTPS, with the guards in RemoteFetchOptions. Off by default. */
  fetch?: boolean | RemoteFetchOptions;
}

export interface RemoteFetchOptions {
  /** Fetch only from these hosts: exact names, or "*.example.com" for any subdomain. Default: any public host. */
  allowHosts?: string[];
  /** Give up after this long, redirects included. Default 10 000 ms. */
  timeoutMs?: number;
  /** Largest manifest store accepted. Default 16 MiB. */
  maxBytes?: number;
  /** Redirects followed, each checked like the first request. Default 3. */
  maxRedirects?: number;
  /**
   * Allow loopback, private, link-local and other non-public addresses, and
   * ports other than 443. Off by default: a file could otherwise make the
   * verifier send requests into the network it runs in. Turn it on only for a
   * manifest server on your own network, together with allowHosts.
   */
  allowPrivateNetworks?: boolean;
  /** Extra PEM certificate authorities to trust for HTTPS, for an internal manifest server; added to the default roots. */
  ca?: string;
}

/** What looking up a remote manifest found. */
export type RemoteLookup =
  | { found: true; bytes: Uint8Array; source: RemoteSource; detail?: string }
  | { found: false; status: Exclude<RemoteManifestCheck["status"], "verified" | "not-c2pa">; detail: string };

const DEFAULT_MAX = 16 * 1024 * 1024;
/** The media type C2PA gives a manifest store served on its own. */
export const C2PA_MEDIA_TYPE = "application/c2pa";

/** Addresses no remote manifest is fetched from unless private networks are allowed. */
const BLOCKED = (() => {
  const b = new BlockList();
  for (const [net, bits] of [
    ["0.0.0.0", 8], ["10.0.0.0", 8], ["100.64.0.0", 10], ["127.0.0.0", 8], ["169.254.0.0", 16], ["172.16.0.0", 12],
    ["192.0.0.0", 24], ["192.0.2.0", 24], ["192.88.99.0", 24], ["192.168.0.0", 16], ["198.18.0.0", 15], ["198.51.100.0", 24],
    ["203.0.113.0", 24], ["224.0.0.0", 4], ["240.0.0.0", 4],
  ] as const) b.addSubnet(net, bits, "ipv4");
  for (const [net, bits] of [
    // IPv4-mapped addresses (::ffff:a.b.c.d) are checked by BlockList against the IPv4 rules.
    // ::/96 (IPv4-compatible, deprecated) and ::ffff:0:0:0/96 (IPv4-translated) embed an IPv4 address too; both are refused whole.
    ["::", 96], ["::ffff:0:0:0", 96], ["64:ff9b:1::", 48], ["100::", 64], ["2001::", 32],
    ["2001:db8::", 32], ["2002::", 16], ["fc00::", 7], ["fe80::", 10], ["fec0::", 10], ["ff00::", 8],
  ] as const) b.addSubnet(net, bits, "ipv6");
  return b;
})();

/**
 * Whether an IP address is on the public internet. An IPv4 address mapped into
 * IPv6 is judged as the IPv4 address, and so is a NAT64 address; 6to4, Teredo
 * and the other forms that embed an IPv4 address are refused whole.
 */
export function isPublicAddress(ip: string): boolean {
  const kind = isIP(ip);
  if (kind === 0) return false;
  // NAT64's well-known prefix (64:ff9b::/96) carries an IPv4 address in its last 32 bits; on an
  // IPv6-only network with DNS64 every IPv4 host resolves into it, so judge the IPv4 address.
  if (kind === 6 && BLOCKED_NAT64.check(ip, "ipv6")) {
    const v4 = nat64Ipv4(ip);
    return v4 !== undefined && isPublicAddress(v4);
  }
  return !BLOCKED.check(ip, kind === 4 ? "ipv4" : "ipv6");
}

const BLOCKED_NAT64 = (() => {
  const b = new BlockList();
  b.addSubnet("64:ff9b::", 96, "ipv6");
  return b;
})();

/** The IPv4 address in the last 32 bits of a NAT64 address. */
function nat64Ipv4(ip: string): string | undefined {
  const s = ip.toLowerCase().replace(/^\[|\]$/g, "");
  const dotted = /(\d+\.\d+\.\d+\.\d+)$/.exec(s);
  if (dotted) return isIP(dotted[1]!) === 4 ? dotted[1] : undefined;
  // Expand :: and read the last two 16-bit groups.
  const [head, tail = ""] = s.split("::");
  const h = head ? head.split(":") : [];
  const t = tail ? tail.split(":") : [];
  const groups = s.includes("::") ? [...h, ...Array(8 - h.length - t.length).fill("0"), ...t] : h;
  if (groups.length !== 8) return undefined;
  const hi = parseInt(groups[6]!, 16), lo = parseInt(groups[7]!, 16);
  if (Number.isNaN(hi) || Number.isNaN(lo)) return undefined;
  return `${hi >> 8}.${hi & 255}.${lo >> 8}.${lo & 255}`;
}

const hostAllowed = (host: string, allow: string[] | undefined) =>
  !allow ||
  allow.some((a) => {
    const h = a.toLowerCase();
    return h.startsWith("*.") ? host.endsWith(h.slice(1)) && host.length > h.length - 1 : host === h;
  });

/** Look up a remote manifest: in a mapped folder first, then over HTTPS when fetching is on. */
export async function resolveRemoteManifest(url: string, options: RemoteManifestOptions = {}): Promise<RemoteLookup> {
  const dirs = Object.entries(options.directories ?? {}).sort((a, b) => b[0].length - a[0].length);
  for (const [prefix, folder] of dirs) {
    if (!prefix.endsWith("/")) throw new Error(`remote manifest folder key "${prefix}" must end with "/"`);
    if (url.startsWith(prefix)) return readFromFolder(url.slice(prefix.length), folder, url);
  }
  const fetchOpts = options.fetch === true ? {} : options.fetch || undefined;
  if (!fetchOpts) {
    return {
      found: false,
      status: "not-fetched",
      detail: dirs.length ? "no folder is mapped to this URL, and fetching remote manifests is off" : "fetching remote manifests is off",
    };
  }
  return fetchManifest(url, fetchOpts);
}

async function readFromFolder(rest: string, folder: string, url: string): Promise<RemoteLookup> {
  const path = rest.replace(/[?#].*$/, "");
  const parts = path.split("/");
  let segments: string[];
  try {
    segments = parts.map((p) => decodeURIComponent(p));
  } catch {
    return { found: false, status: "refused", detail: "the URL's path is not valid" };
  }
  if (segments.some((s) => s === "" || s === "." || s === ".." || /[/\\\0]/.test(s) || isAbsolute(s))) {
    return { found: false, status: "refused", detail: "the URL's path does not name a file inside the mapped folder" };
  }
  const root = resolve(folder);
  let file: string;
  try {
    file = await realpath(join(root, ...segments));
    const realRoot = await realpath(root);
    if (!file.startsWith(realRoot + sep)) return { found: false, status: "refused", detail: "the file is outside the mapped folder" };
  } catch {
    return { found: false, status: "unreachable", detail: `no file ${segments.join("/")} in the folder mapped to ${url.slice(0, url.length - rest.length)}` };
  }
  // Check before opening: opening a FIFO for reading blocks until something writes to it.
  if (!(await stat(file)).isFile()) return { found: false, status: "unreachable", detail: `${segments.join("/")} is not a file` };
  const h = await open(file, constants.O_RDONLY | constants.O_NONBLOCK);
  try {
    const st = await h.stat();
    if (!st.isFile()) return { found: false, status: "unreachable", detail: `${segments.join("/")} is not a file` };
    if (st.size > DEFAULT_MAX) return { found: false, status: "unreachable", detail: `the manifest is larger than ${DEFAULT_MAX} bytes` };
    return { found: true, bytes: new Uint8Array(await h.readFile()), source: "directory" };
  } finally {
    await h.close();
  }
}

class Refused extends Error {}

/**
 * Fetch one manifest store over HTTPS. Every hop of a redirect is checked: the
 * scheme must be https, the host allowed, and each address the name resolves
 * to public. The connection uses the address that was checked, so a name that
 * resolves differently on a second lookup can't move it.
 */
async function fetchManifest(url: string, opts: RemoteFetchOptions): Promise<RemoteLookup> {
  const max = opts.maxBytes ?? DEFAULT_MAX;
  const deadline = AbortSignal.timeout(opts.timeoutMs ?? 10_000);
  const allowPrivate = opts.allowPrivateNetworks === true;
  let current = url;
  for (let hop = 0; hop <= (opts.maxRedirects ?? 3); hop++) {
    let u: URL;
    try {
      u = new URL(current);
    } catch {
      return { found: false, status: "refused", detail: "the link is not a valid URL" };
    }
    if (u.protocol !== "https:") return { found: false, status: "refused", detail: `only https links are followed, not ${u.protocol.replace(":", "")}` };
    if (u.username || u.password) return { found: false, status: "refused", detail: "links with a user name or password are not followed" };
    const host = u.hostname.replace(/^\[|\]$/g, "").toLowerCase();
    if (!hostAllowed(host, opts.allowHosts)) return { found: false, status: "refused", detail: `${host} is not in allowHosts` };
    if (!allowPrivate && u.port && u.port !== "443") return { found: false, status: "refused", detail: `port ${u.port} is not followed` };
    if (isIP(host) && !allowPrivate && !isPublicAddress(host)) return { found: false, status: "refused", detail: `${host} is not a public address` };
    let res: { status: number; location?: string; contentType?: string; body?: Uint8Array };
    try {
      res = await get(u, { max, signal: deadline, allowPrivate, ...(opts.ca ? { ca: opts.ca } : {}) });
    } catch (e) {
      if (e instanceof Refused) return { found: false, status: "refused", detail: e.message };
      const msg = deadline.aborted ? "timed out" : (e as Error).message;
      return { found: false, status: "unreachable", detail: `${u.host}: ${msg}` };
    }
    if (res.status >= 300 && res.status < 400 && res.location) {
      current = new URL(res.location, u).toString();
      continue;
    }
    if (res.status !== 200) return { found: false, status: "unreachable", detail: `${u.host} answered ${res.status}` };
    const type = res.contentType?.split(";")[0]!.trim().toLowerCase();
    return {
      found: true,
      bytes: res.body!,
      source: "https",
      ...(type !== C2PA_MEDIA_TYPE ? { detail: `served as ${type || "no content type"}, not ${C2PA_MEDIA_TYPE}` } : {}),
    };
  }
  return { found: false, status: "unreachable", detail: "too many redirects" };
}

function get(u: URL, o: { max: number; signal: AbortSignal; allowPrivate: boolean; ca?: string }): Promise<{ status: number; location?: string; contentType?: string; body?: Uint8Array }> {
  const lookup: LookupFunction = (hostname, options, callback) => {
    dnsLookup(hostname, { all: true, verbatim: true }, (err, addresses) => {
      if (err) return (callback as (e: Error) => void)(err);
      const usable = o.allowPrivate ? addresses : addresses.filter((a) => isPublicAddress(a.address));
      if (usable.length === 0) return (callback as (e: Error) => void)(new Refused(`${hostname} resolves only to addresses that are not public`));
      if ((options as { all?: boolean }).all) return (callback as (e: null, a: typeof usable) => void)(null, usable);
      (callback as (e: null, a: string, f: number) => void)(null, usable[0]!.address, usable[0]!.family);
    });
  };
  return new Promise((resolvePromise, reject) => {
    const req = request(
      u,
      {
        method: "GET",
        headers: { accept: `${C2PA_MEDIA_TYPE}, */*;q=0.1`, "user-agent": "provenancepath" },
        lookup,
        signal: o.signal,
        // The verifier talks to the manifest's host directly; an HTTPS proxy in the environment is not used.
        agent: false,
        // Added to Node's own roots, not in place of them, so redirects to public hosts still work.
        ...(o.ca ? { ca: [...rootCertificates, o.ca] } : {}),
      },
      (res) => {
        const status = res.statusCode ?? 0;
        const location = res.headers.location;
        const contentType = res.headers["content-type"];
        if (status !== 200) {
          res.resume();
          return resolvePromise({ status, ...(location ? { location } : {}) });
        }
        const declared = Number(res.headers["content-length"] ?? "0");
        if (declared > o.max) {
          res.destroy();
          return reject(new Error(`the manifest is larger than ${o.max} bytes`));
        }
        const chunks: Buffer[] = [];
        let total = 0;
        res.on("data", (c: Buffer) => {
          total += c.length;
          if (total > o.max) {
            res.destroy();
            reject(new Error(`the manifest is larger than ${o.max} bytes`));
            return;
          }
          chunks.push(c);
        });
        res.on("end", () => resolvePromise({ status, ...(contentType ? { contentType } : {}), body: new Uint8Array(Buffer.concat(chunks)) }));
        res.on("error", reject);
      },
    );
    req.on("error", reject);
    req.end();
  });
}

/** The first rel="c2pa-manifest" target of an HTTP Link header, resolved against the response's URL. */
export function c2paLinkFromHeader(header: string | null | undefined, base?: string): string | undefined {
  if (!header) return undefined;
  for (const part of header.split(/,(?=\s*<)/)) {
    const m = /^\s*<([^>]*)>(.*)$/.exec(part);
    if (!m) continue;
    const rel = /;\s*rel\s*=\s*(?:"([^"]*)"|([^;\s]+))/i.exec(m[2]!);
    const rels = (rel?.[1] ?? rel?.[2] ?? "").toLowerCase().split(/\s+/);
    if (!rels.includes("c2pa-manifest")) continue;
    try {
      return new URL(m[1]!, base).toString();
    } catch {
      return undefined;
    }
  }
  return undefined;
}
