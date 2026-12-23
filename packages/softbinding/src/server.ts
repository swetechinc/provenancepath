/**
 * A small C2PA Soft Binding Resolution API server over a ManifestIndex, for
 * testing a product's lookup code against known manifests without a real
 * repository. It answers the query and fetch routes of the API (version 2.x):
 *
 *   GET  /services/supportedAlgorithms
 *   GET  /matches/byBinding?alg=…&value=…[&maxResults=…]
 *   POST /matches/byBinding            {"alg": "…", "value": "…"}
 *   POST /matches/byContent?alg=io.iscc.v0[&maxResults=…]   (the asset as the body)
 *   GET  /manifests/{manifestId}
 *
 * It does not take stores or bindings (the store routes): build the index with
 * `provenancepath index` instead. It is meant for a test machine: it listens on
 * 127.0.0.1 unless told otherwise, and takes an optional bearer token in place
 * of the API's OAuth2.
 */
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { timingSafeEqual } from "node:crypto";
import { isTimed, sniffFormat } from "@provenancepath/core";
import { ISCC_ALG, fingerprint } from "./binding.js";
import { DEFAULT_THRESHOLD } from "./iscc.js";
import type { ManifestIndex } from "./manifestIndex.js";

export interface ResolutionServerOptions {
  /** Require "Authorization: Bearer <token>" on every request. */
  token?: string;
  /** Path the API is served under, such as "/v1". Default: the root. */
  basePath?: string;
  /** Largest asset accepted by byContent. Default 16 MiB. */
  maxBodyBytes?: number;
  /** IEP-0020 similarity threshold for io.iscc.v0. Default 80. */
  threshold?: number;
}

const MAX_RESULTS_CAP = 100;

/** Time limit for FFmpeg or fpcalc on one uploaded file. */
const MEDIA_UPLOAD_TIMEOUT_MS = 30_000;

let mediaQueue: Promise<unknown> = Promise.resolve();
/** Runs uploads' fingerprints one after another, so a burst of uploads cannot start many decoders at once. */
function mediaSlot<T>(fn: () => Promise<T>): Promise<T> {
  const next = mediaQueue.then(fn, fn);
  mediaQueue = next.catch(() => undefined);
  return next;
}

export function createResolutionServer(index: ManifestIndex, options: ResolutionServerOptions = {}): Server {
  let base = options.basePath ?? "";
  while (base.endsWith("/")) base = base.slice(0, -1);
  const maxBody = options.maxBodyBytes ?? 16 * 1024 * 1024;
  const threshold = options.threshold ?? DEFAULT_THRESHOLD;
  return createServer((req, res) => {
    handle(req, res).catch((e) => {
      if (!res.headersSent) json(res, 500, { error: "internal error" });
      else res.destroy();
    });
  });

  async function handle(req: IncomingMessage, res: ServerResponse) {
    if (options.token && !bearerMatches(req.headers.authorization, options.token)) {
      req.resume();
      return json(res, 403, { error: "a valid bearer token is required" });
    }
    const url = new URL(req.url ?? "/", "http://localhost");
    if (base && !url.pathname.startsWith(base + "/")) return notFound(req, res);
    const path = url.pathname.slice(base.length);
    const max = maxResults(url.searchParams.get("maxResults"));
    if (max === undefined) {
      req.resume();
      return json(res, 400, { error: "maxResults must be a whole number from 1" });
    }

    if (req.method === "GET" && path === "/services/supportedAlgorithms") return json(res, 200, index.algorithms());

    if (path === "/matches/byBinding" && (req.method === "GET" || req.method === "POST")) {
      let alg: string | null;
      let value: string | null;
      if (req.method === "GET") {
        alg = url.searchParams.get("alg");
        value = url.searchParams.get("value");
      } else {
        let body: { alg?: unknown; value?: unknown } | null;
        try {
          body = JSON.parse(Buffer.from(await readBody(req, 1024 * 1024)).toString("utf8"));
        } catch {
          return json(res, 400, { error: "the body must be JSON with alg and value" });
        }
        if (typeof body !== "object" || body === null || Array.isArray(body)) return json(res, 400, { error: "the body must be JSON with alg and value" });
        alg = typeof body.alg === "string" ? body.alg : null;
        value = typeof body.value === "string" ? body.value : null;
      }
      if (!alg || value === null) return json(res, 400, { error: "alg and value are required" });
      // The API sends a binding value as base64. A watermark payload that is text (TrustMark) is
      // matched as the text itself when it is not valid base64 of a stored byte value.
      const bytes = isBase64(value) ? Uint8Array.from(Buffer.from(value, "base64")) : undefined;
      try {
        const byBytes = bytes ? index.matchBinding(alg, { bytes }, threshold, max) : [];
        const matches = byBytes.length || alg === ISCC_ALG ? byBytes : index.matchBinding(alg, { text: value }, threshold, max);
        return json(res, 200, { matches: matches.map(apiMatch) });
      } catch (e) {
        return json(res, 400, { error: `the value could not be read: ${(e as Error).message}` });
      }
    }

    if (path === "/matches/byContent" && req.method === "POST") {
      const alg = url.searchParams.get("alg") ?? ISCC_ALG;
      const type = (req.headers["content-type"] ?? "").split(";")[0]!.trim().toLowerCase();
      if (!/^(image|audio|video|application|model|text)\//.test(type)) {
        req.resume();
        return json(res, 415, { error: "send the asset with its media type" });
      }
      if (alg !== ISCC_ALG) {
        req.resume();
        return json(res, 400, { error: `this server computes only ${ISCC_ALG} from content` });
      }
      let body: Uint8Array;
      try {
        body = await readBody(req, maxBody);
      } catch (e) {
        return json(res, 413, { error: (e as Error).message });
      }
      // Images are tried whatever their bytes; audio and video by the format their bytes show.
      const sniffed = sniffFormat(body);
      const format = type.startsWith("image/") ? "unknown" : (type.startsWith("audio/") || type.startsWith("video/")) && isTimed(sniffed) ? sniffed : "other";
      // Uploads are untrusted: audio and video run FFmpeg or fpcalc, so one at a time and briefly.
      const fp = format !== "other" && isTimed(format) ? await mediaSlot(() => fingerprint(body, format, { timeoutMs: MEDIA_UPLOAD_TIMEOUT_MS })) : await fingerprint(body, format);
      return json(res, 200, { matches: index.matchFingerprint(fp, threshold, max).map(apiMatch) });
    }

    const m = /^\/manifests\/([^/]+)$/.exec(path);
    if (m && req.method === "GET") {
      let id: string;
      try {
        id = decodeURIComponent(m[1]!);
      } catch {
        return json(res, 400, { error: "the manifest id is not valid" });
      }
      const store = await index.manifest(id);
      if (!store) return json(res, 404, { error: "no manifest with that id" });
      res.writeHead(200, { "content-type": "application/c2pa", "content-length": String(store.byteLength) });
      return void res.end(store);
    }
    return notFound(req, res);
  }
}

function apiMatch(m: { manifestId: string; similarityScore: number }) {
  return { manifestId: m.manifestId, similarityScore: m.similarityScore };
}

function notFound(req: IncomingMessage, res: ServerResponse) {
  req.resume();
  json(res, 404, { error: "not found" });
}

function json(res: ServerResponse, status: number, body: unknown) {
  const text = JSON.stringify(body);
  res.writeHead(status, { "content-type": "application/json", "content-length": String(Buffer.byteLength(text)) });
  res.end(text);
}

function maxResults(raw: string | null): number | undefined {
  if (raw === null) return 10;
  if (!/^\d+$/.test(raw) || Number(raw) < 1) return undefined;
  return Math.min(Number(raw), MAX_RESULTS_CAP);
}

function isBase64(s: string): boolean {
  return s.length > 0 && s.length % 4 === 0 && /^[A-Za-z0-9+/]*={0,2}$/.test(s);
}

function bearerMatches(header: string | undefined, token: string): boolean {
  const m = /^Bearer (.+)$/.exec(header ?? "");
  if (!m) return false;
  const a = Buffer.from(m[1]!);
  const b = Buffer.from(token);
  return a.length === b.length && timingSafeEqual(a, b);
}

function readBody(req: IncomingMessage, max: number): Promise<Uint8Array> {
  return new Promise((resolve, reject) => {
    const declared = Number(req.headers["content-length"] ?? "0");
    if (declared > max) {
      req.resume();
      return reject(new Error(`the body is larger than ${max} bytes`));
    }
    const chunks: Buffer[] = [];
    let total = 0;
    req.on("data", (c: Buffer) => {
      total += c.length;
      if (total > max) {
        req.destroy();
        reject(new Error(`the body is larger than ${max} bytes`));
        return;
      }
      chunks.push(c);
    });
    req.on("end", () => resolve(new Uint8Array(Buffer.concat(chunks))));
    req.on("error", reject);
  });
}
