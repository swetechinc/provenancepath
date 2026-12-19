/**
 * Soft binding lookup: finding a manifest again for a file that lost it.
 *
 * A pipeline that re-encodes or strips a file drops its C2PA manifest. If the
 * manifest carried a soft binding (a fingerprint or watermark of the content),
 * or a repository kept one for it, the manifest can be found again by looking
 * the file up. This module builds a local manifest index from signed files,
 * asks Soft Binding Resolution API services, and checks each manifest it finds
 * against the file.
 */
import type { MediaFormat, RecoveredManifest, RecoveryResult, VerificationResult, WatermarkReading } from "@provenancepath/core";
import { sniffFormat } from "@provenancepath/core";
import { extractStore, stripC2pa } from "@provenancepath/forensics";
import {
  DEFAULT_THRESHOLD,
  ISCC_ALG,
  type Fingerprint,
  type IndexEntry,
  type IndexMatch,
  type ManifestIndex,
  fingerprint,
} from "@provenancepath/softbinding";
import { C2PA_MEDIA_TYPE, guardedRequest, type RemoteFetchOptions } from "./remote.js";
import type { C2paVerifier } from "./index.js";

export interface IndexAssetOptions {
  /** A name for the file, kept in the index for people reading it. */
  name?: string;
  /**
   * Also index an ISCC fingerprint computed from the file, so a manifest
   * without a soft binding of its own can still be found. This is what a
   * repository does when it registers a manifest. Default true.
   */
  compute?: boolean;
  /** A manifest kept outside the file (sidecar), when the file has none of its own. */
  manifest?: Uint8Array;
}

export type IndexAssetResult = { added: IndexEntry[] } | { added: []; skipped: string };

/**
 * Adds a signed file's manifest to an index under each soft binding its
 * active manifest declares, and under a fingerprint computed from the file.
 */
export async function indexAsset(
  verifier: C2paVerifier,
  index: ManifestIndex,
  bytes: Uint8Array,
  options: IndexAssetOptions = {},
): Promise<IndexAssetResult> {
  const format = sniffFormat(bytes);
  const result = await verifier.verify(bytes, format, options.manifest ? { manifest: { bytes: options.manifest, source: "sidecar" } } : {});
  const active = result.activeManifest;
  if (!active) return { added: [], skipped: result.presence === "none" ? "the file has no manifest" : "the manifest could not be read" };
  const store = result.presence === "embedded" ? extractStore(bytes) : (options.manifest ?? (await verifier.detachedManifest(bytes, format)));
  if (!store) return { added: [], skipped: "the manifest store could not be extracted" };
  const asset = options.name ? { asset: options.name } : {};
  const added: IndexEntry[] = [];
  for (const b of active.softBindings ?? []) {
    if (b.problem || !b.alg) continue;
    added.push(index.add({ manifestId: active.label, alg: b.alg, value: b.value, valueKind: b.valueKind, source: "assertion", ...asset }, store));
  }
  if (options.compute !== false && !added.some((e) => e.alg === ISCC_ALG)) {
    // Fingerprint the file without its manifest: that is what a pipeline that strips it hands on.
    const fp = await fingerprint(result.presence === "embedded" ? stripC2pa(bytes) : bytes, format);
    added.push(index.add({ manifestId: active.label, alg: ISCC_ALG, value: fp.base64, valueKind: "bytes", source: "computed", ...asset }, store));
  }
  return { added };
}

export interface ResolverOptions extends RemoteFetchOptions {
  /** Sent as a bearer token, only to the service's own origin (scheme, host and port). */
  token?: string;
  /** Plain http to a loopback address, for a test server on this machine (needs allowPrivateNetworks too). */
  allowLoopbackHttp?: boolean;
}

export interface RecoverOptions {
  /** A local manifest index to look in. */
  index?: ManifestIndex;
  /** Soft Binding Resolution API base URLs to ask, such as "https://resolver.example.com/v1". */
  resolvers?: string[];
  resolverOptions?: ResolverOptions;
  /** IEP-0020 threshold for the local index. Default 80. */
  threshold?: number;
  /** Most manifests checked per source. Default 3. */
  maxResults?: number;
  /**
   * What a watermark decoder read from the file. When it found one, the
   * manifest is also looked up by that binding (alg and value), and each
   * manifest found that way must record the same watermark.
   */
  watermark?: WatermarkReading;
}

/**
 * Looks a file up by its ISCC fingerprint (and by its decoded watermark, when
 * given) in a local index and in resolution services, fetches each manifest
 * found and checks it against the file. Only the fingerprint and the
 * watermark's value leave the machine, never the file.
 */
export async function recoverManifest(
  verifier: C2paVerifier,
  bytes: Uint8Array,
  options: RecoverOptions,
  format: MediaFormat = sniffFormat(bytes),
): Promise<RecoveryResult> {
  const fp = await fingerprint(bytes, format);
  const max = Math.max(1, options.maxResults ?? 3);
  const candidates: RecoveredManifest[] = [];
  const problems: RecoveryResult["problems"] = [];
  const threshold = options.threshold ?? DEFAULT_THRESHOLD;
  const seen = new Set<string>();
  const lowScore = (score: number) => `its own fingerprint scores ${score} against this file, below the threshold of ${threshold}`;
  const wm = options.watermark?.found && options.watermark.value ? { alg: options.watermark.alg, value: options.watermark.value } : undefined;
  const check = async (m: Pick<IndexMatch, "manifestId" | "similarityScore">, from: string, store: Uint8Array | string, via: "fingerprint" | "watermark" = "fingerprint") => {
    if (seen.has(m.manifestId)) {
      // Found again another way: say so on the candidate already checked, once that way checks out too.
      const prior = candidates.find((c) => c.manifestId === m.manifestId);
      if (!prior?.foundBy || prior.foundBy.includes(via)) return;
      if (via === "fingerprint") {
        if (m.similarityScore >= threshold) prior.foundBy.push(via);
      }
      else if (wm && prior.result && recordsWatermark(prior.result, wm)) {
        prior.foundBy.push(via);
        // The watermark confirms what a low fingerprint score did not (a crop, say).
        if (prior.problem === lowScore(prior.similarityScore)) {
          delete prior.problem;
          Object.assign(prior, { similarityScore: 100, scoreFrom: "watermark" as const });
        }
      }
      return;
    }
    seen.add(m.manifestId);
    const local = from === "index";
    const scored = { similarityScore: m.similarityScore, scoreFrom: local ? ("index" as const) : ("service" as const), foundBy: [via] };
    if (typeof store === "string") {
      candidates.push({ manifestId: m.manifestId, ...scored, from, problem: store });
      return;
    }
    const result = await verifier.verifyWithManifest(bytes, store, format, "lookup");
    const judged = judgeRecovered(result);
    const label = result.activeManifest?.label;
    if (label && label !== m.manifestId) {
      // A service can name one manifest and send another; what was sent is what counts.
      if (seen.has(label)) return;
      seen.add(label);
      candidates.push({ manifestId: m.manifestId, ...scored, from, result, problem: `asked for ${m.manifestId} but was sent ${label}` });
      return;
    }
    if (via === "watermark" && wm) {
      // A decoded watermark is a lead: it counts only when the manifest itself records the same one.
      if (!recordsWatermark(result, wm)) {
        candidates.push({ manifestId: m.manifestId, ...scored, from, result, ...judged, problem: judged.problem ?? `the manifest records no ${wm.alg} watermark with the value this file decodes to` });
        return;
      }
      candidates.push({ manifestId: m.manifestId, similarityScore: 100, scoreFrom: "watermark", foundBy: [via], from, result, ...judged });
      return;
    }
    const sbc = result.softBindingCheck;
    if (sbc && !local) {
      // The manifest's own fingerprint, scored here, outranks what the service claims.
      const own = { similarityScore: Math.max(0, sbc.score), scoreFrom: "binding" as const, foundBy: [via] };
      if (sbc.score < threshold && sbc.imageNote !== "undecodable" && sbc.contentNote !== "undecodable") {
        candidates.push({ manifestId: m.manifestId, ...own, from, result, ...judged, problem: judged.problem ?? lowScore(Math.max(0, sbc.score)) });
        return;
      }
      candidates.push({ manifestId: m.manifestId, ...own, from, result, ...judged });
      return;
    }
    candidates.push({ manifestId: m.manifestId, ...scored, from, result, ...judged });
  };

  if (options.index) {
    for (const m of options.index.matchFingerprint(fp, threshold, max)) {
      const store = await options.index.manifest(m.manifestId);
      await check(m, "index", store ?? "the index lists this manifest but its store is missing");
    }
    if (wm) {
      let byWm = options.index.matchBinding(wm.alg, { text: wm.value }, threshold, max);
      if (!byWm.length && isBase64(wm.value)) byWm = options.index.matchBinding(wm.alg, { bytes: Uint8Array.from(Buffer.from(wm.value, "base64")) }, threshold, max);
      for (const m of byWm) {
        const store = await options.index.manifest(m.manifestId);
        await check(m, "index", store ?? "the index lists this manifest but its store is missing", "watermark");
      }
    }
  }
  for (const url of options.resolvers ?? []) {
    const found = await queryResolver(url, fp, max, options.resolverOptions ?? {});
    if (!found.ok) problems.push({ source: url, detail: found.detail });
    else {
      for (const m of found.matches) {
        const store = await fetchResolverManifest(m.endpoint ?? url, url, m.manifestId, options.resolverOptions ?? {});
        await check(m, url, store);
      }
    }
    if (!wm) continue;
    const byWm = await queryResolverByBinding(url, wm.alg, wm.value, max, options.resolverOptions ?? {});
    if (!byWm.ok) {
      problems.push({ source: url, detail: `by watermark: ${byWm.detail}` });
      continue;
    }
    for (const m of byWm.matches) {
      const store = await fetchResolverManifest(m.endpoint ?? url, url, m.manifestId, options.resolverOptions ?? {});
      await check(m, url, store, "watermark");
    }
  }
  const rank = (c: RecoveredManifest) => (c.problem ? 0 : c.scoreFrom === "service" ? 1 : 2 + Number(c.signatureValid ?? false) + 2 * Number(c.bindingMatches ?? false));
  const scoreRank = (c: RecoveredManifest) => (c.scoreFrom === "service" ? -1 : c.similarityScore);
  candidates.sort((a, b) => rank(b) - rank(a) || scoreRank(b) - scoreRank(a) || b.similarityScore - a.similarityScore);
  return { alg: ISCC_ALG, codes: fp.codes, candidates, problems, ...(options.watermark ? { watermark: options.watermark } : {}) };
}

/** Whether a recovered manifest's signature held, and whether its hard binding still matches the file. */
export function judgeRecovered(result: VerificationResult): Pick<RecoveredManifest, "signatureValid" | "bindingMatches" | "signerTrust" | "problem"> {
  if (!result.activeManifest) return { problem: result.error ?? "what was sent is not a C2PA manifest that could be read" };
  if (result.remote && result.remote.status !== "verified") return { problem: `what was sent could not be checked (${result.remote.status})` };
  const failures = result.codes.failure;
  const success = result.codes.success;
  const isHardBinding = (c: string) => HARD_BINDING.test(c) || c === "assertion.hardBinding.missing";
  // Fail closed: the signature must be shown to validate, and any failure other than the
  // file's own hash and the signer's trust means the manifest itself is not sound.
  const other = failures.filter((c) => !isHardBinding(c) && !SIGNER_TRUST_ONLY.has(c));
  const signatureValid = success.includes("claimSignature.validated") && other.length === 0;
  const bindingMatches = !failures.some(isHardBinding) && success.some((c) => HARD_BINDING_MATCH.test(c));
  const signerTrust = success.includes("signingCredential.trusted")
    ? "trusted"
    : failures.includes("signingCredential.untrusted")
      ? "untrusted"
      : "unknown";
  return {
    signatureValid,
    bindingMatches,
    signerTrust,
    ...(other.length ? { problem: `the manifest itself does not check out: ${other.join(", ")}` } : {}),
  };
}

const HARD_BINDING = /^assertion\.(dataHash|bmffHash|boxesHash|collectionHash)\./;
const HARD_BINDING_MATCH = /^assertion\.(dataHash|bmffHash|boxesHash|collectionHash)\.match$/;
/** Failures about the signer's trust, which signerTrust reports apart from the signature. */
const SIGNER_TRUST_ONLY = new Set(["signingCredential.untrusted"]);

type ResolverMatch = { manifestId: string; similarityScore: number; endpoint?: string };

/** Asks one service for manifests by the file's fingerprint (GET /matches/byBinding). */
export async function queryResolver(
  baseUrl: string,
  fp: Fingerprint,
  maxResults: number,
  options: ResolverOptions,
): Promise<{ ok: true; matches: ResolverMatch[] } | { ok: false; detail: string }> {
  return queryResolverByBinding(baseUrl, ISCC_ALG, fp.base64, maxResults, options);
}

/** The URL without trailing slashes (a loop: a regular expression here is slow on a long run of them). */
function trimTrailingSlashes(url: string): string {
  let end = url.length;
  while (end > 0 && url.charCodeAt(end - 1) === 47) end--;
  return url.slice(0, end);
}

/**
 * Asks one service for manifests by a soft binding (GET /matches/byBinding):
 * a fingerprint in base64, or a watermark's value as its manifest records it.
 */
export async function queryResolverByBinding(
  baseUrl: string,
  alg: string,
  value: string,
  maxResults: number,
  options: ResolverOptions,
): Promise<{ ok: true; matches: ResolverMatch[] } | { ok: false; detail: string }> {
  const base = trimTrailingSlashes(baseUrl);
  const q = new URLSearchParams({ alg, value, maxResults: String(maxResults) });
  const res = await guardedRequest(`${base}/matches/byBinding?${q}`, { ...options, maxBytes: Math.min(options.maxBytes ?? 1 << 20, 1 << 20) }, {
    accept: "application/json",
    ...(options.token ? { bearer: options.token } : {}),
    ...(options.allowLoopbackHttp ? { allowLoopbackHttp: true } : {}),
  });
  if (!res.ok) return { ok: false, detail: res.detail };
  if (res.status !== 200) return { ok: false, detail: `${res.host} answered HTTP ${res.status}` };
  let doc: unknown;
  try {
    doc = JSON.parse(Buffer.from(res.body).toString("utf8"));
  } catch {
    return { ok: false, detail: "the service did not answer with JSON" };
  }
  if (!doc || typeof doc !== "object") return { ok: false, detail: "the answer is not a JSON object" };
  const raw = (doc as { matches?: unknown }).matches;
  if (!Array.isArray(raw)) return { ok: false, detail: "the answer has no matches list" };
  const matches: ResolverMatch[] = [];
  for (const m of raw as Array<Record<string, unknown>>) {
    if (typeof m?.manifestId !== "string" || !m.manifestId) continue;
    const score = typeof m.similarityScore === "number" ? m.similarityScore : 0;
    matches.push({ manifestId: m.manifestId, similarityScore: score, ...(typeof m.endpoint === "string" && m.endpoint ? { endpoint: m.endpoint } : {}) });
    if (matches.length >= maxResults) break;
  }
  return { ok: true, matches };
}

/**
 * Fetches a manifest store (GET /manifests/{id}) from the endpoint a match
 * names, or the service itself. The bearer token goes only to the service's
 * own origin (scheme, host and port).
 */
async function fetchResolverManifest(endpoint: string, service: string, manifestId: string, options: ResolverOptions): Promise<Uint8Array | string> {
  let sameOrigin = false;
  try {
    sameOrigin = new URL(endpoint).origin === new URL(service).origin;
  } catch {
    return "the match names an endpoint that is not a valid URL";
  }
  const url = `${trimTrailingSlashes(endpoint)}/manifests/${encodeURIComponent(manifestId)}?returnActiveManifest=false`;
  // An endpoint the service names elsewhere is the service's choice, not the user's: it gets
  // no token, and no leave to reach private addresses.
  const res = await guardedRequest(url, sameOrigin ? options : { ...options, allowPrivateNetworks: false }, {
    accept: `${C2PA_MEDIA_TYPE}, application/octet-stream`,
    ...(options.token && sameOrigin ? { bearer: options.token } : {}),
    ...(options.allowLoopbackHttp && sameOrigin ? { allowLoopbackHttp: true } : {}),
  });
  if (!res.ok) return `the manifest could not be fetched: ${res.detail}`;
  if (res.status !== 200) return `the manifest could not be fetched: ${res.host} answered HTTP ${res.status}`;
  return res.body;
}

function isBase64(s: string): boolean {
  return s.length > 0 && s.length % 4 === 0 && /^[A-Za-z0-9+/]*={0,2}$/.test(s);
}

/** Whether a manifest's own soft bindings record this watermark. */
function recordsWatermark(result: VerificationResult, wm: { alg: string; value: string }): boolean {
  return !!result.activeManifest?.softBindings?.some((b) => b.alg === wm.alg && b.value === wm.value && !b.problem);
}
