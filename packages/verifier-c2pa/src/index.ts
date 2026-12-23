import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, join } from "node:path";
import { X509Certificate } from "node:crypto";
import { Context, Reader } from "@contentauth/c2pa-node";
import type {
  ActionSummary,
  EngineInfo,
  IngredientSummary,
  ManifestSummary,
  MediaFormat,
  RemoteSource,
  SoftBindingSummary,
  RemoteManifestCheck,
  StreamParts,
  ValidationCodes,
  VerificationResult,
  Verifier,
  VerifyOptions,
} from "@provenancepath/core";
import { mimeTypeOf, sha256Hex, sniffFormat } from "@provenancepath/core";
import { extractBmffStore, inspectStore, verifySegmentProofs } from "@provenancepath/forensics";
import { ISCC_ALG, fingerprint, softBindingCheck, softBindingsOf } from "@provenancepath/softbinding";
import { type RemoteManifestOptions, resolveRemoteManifest } from "./remote.js";

export * from "./remote.js";
export * from "./softbinding.js";

export interface C2paVerifierOptions {
  /**
   * PEM trust anchors: one string with several certificates, or a list of PEM
   * texts (joined before use). Must be PEM text; URLs are refused.
   * When omitted, trust is reported as "unknown" rather than "untrusted":
   * without a trust policy there is no basis to call a signer untrusted.
   */
  trustAnchors?: string | string[];
  /** PEM end-entity certificates to accept directly (C2PA "allowed list"). */
  allowedList?: string | string[];
  /**
   * PEM trust anchors for time-stamp authorities, such as the C2PA TSA trust
   * list. A credential whose timestamp chains to one of these stays valid
   * after its signing certificate expires. Used only together with
   * trustAnchors or allowedList.
   */
  timestampAnchors?: string | string[];
  /**
   * Where to find manifests kept outside the file: mapped local folders, and
   * guarded HTTPS fetching. Off by default.
   */
  remoteManifests?: RemoteManifestOptions;
  /**
   * Let the engine fetch remote manifests itself, with no address checks.
   * Off by default: following URLs found inside untrusted media is a
   * server-side request forgery risk. Prefer remoteManifests.fetch, which
   * refuses private addresses and limits size, time and redirects.
   */
  remoteManifestFetch?: boolean;
  /** Check certificate revocation over the network. Off by default for reproducibility. */
  ocspFetch?: boolean;
}

/**
 * Failure codes about the signing certificate or its timestamp, not about the
 * asset's bytes. An expired or revoked certificate makes a credential
 * unacceptable, but it is not evidence that a pipeline changed the file, so
 * these are reported on the trust axis, never as broken integrity.
 */
const CREDENTIAL_CODES = new Set([
  "signingCredential.untrusted",
  "signingCredential.trusted",
  "signingCredential.expired",
  "signingCredential.revoked",
  "signingCredential.invalid",
  "signingCredential.ocsp.revoked",
  "signingCredential.ocsp.unknown",
  "claimSignature.outsideValidity",
  "timeStamp.outsideValidity",
  "timeStamp.untrusted",
  "algorithm.deprecated",
]);
const PROBLEM_NAME: Record<string, string> = {
  "signingCredential.expired": "expired",
  "claimSignature.outsideValidity": "signed outside the certificate's validity",
  "signingCredential.revoked": "revoked",
  "signingCredential.ocsp.revoked": "revoked",
  "signingCredential.invalid": "certificate not valid for C2PA signing",
  "timeStamp.untrusted": "timestamp authority not trusted",
  "timeStamp.outsideValidity": "timestamp outside its validity",
  "algorithm.deprecated": "deprecated signing algorithm",
};

function engineVersion(): string {
  try {
    const require = createRequire(import.meta.url);
    const entry = require.resolve("@contentauth/c2pa-node");
    // dist/index.js -> package root
    const pkg = JSON.parse(readFileSync(join(dirname(entry), "..", "package.json"), "utf8")) as { version?: string };
    return pkg.version ?? "unknown";
  } catch {
    return "unknown";
  }
}

type Json = Record<string, unknown>;
const isObj = (v: unknown): v is Json => typeof v === "object" && v !== null && !Array.isArray(v);
const str = (v: unknown): string | undefined => (typeof v === "string" ? v : undefined);
const codesOf = (v: unknown): string[] =>
  Array.isArray(v) ? v.map((x) => (isObj(x) ? str(x.code) : undefined)).filter((x): x is string => !!x) : [];

function summarizeManifest(label: string, m: Json): ManifestSummary {
  const actions: ActionSummary[] = [];
  const assertions = Array.isArray(m.assertions) ? m.assertions : [];
  for (const a of assertions) {
    if (!isObj(a)) continue;
    const l = str(a.label) ?? "";
    if (!/^c2pa\.actions(\.v\d+)?$/.test(l)) continue;
    const data = isObj(a.data) ? a.data : {};
    for (const act of Array.isArray(data.actions) ? data.actions : []) {
      if (!isObj(act)) continue;
      const agent = isObj(act.softwareAgent) ? str(act.softwareAgent.name) : str(act.softwareAgent);
      actions.push({
        action: str(act.action) ?? "unknown",
        ...(str(act.digitalSourceType) ? { digitalSourceType: str(act.digitalSourceType)! } : {}),
        ...(agent ? { softwareAgent: agent } : {}),
        ...(str(act.description) ? { description: str(act.description)!.slice(0, 200) } : {}),
      });
    }
  }
  const ingredients: IngredientSummary[] = [];
  for (const ing of Array.isArray(m.ingredients) ? m.ingredients : []) {
    if (!isObj(ing)) continue;
    const vr = isObj(ing.validation_results) ? ing.validation_results : undefined;
    const active = vr && isObj(vr.activeManifest) ? vr.activeManifest : undefined;
    // Engines report an ingredient's results either as validation_results or as a flat validation_status list.
    const failures = [...new Set([...(active ? codesOf(active.failure) : []), ...codesOf(ing.validation_status)])];
    const state = failures.length > 0 ? "Invalid" : active ? "Valid" : undefined;
    ingredients.push({
      ...(str(ing.title) ? { title: str(ing.title)! } : {}),
      ...(str(ing.relationship) ? { relationship: str(ing.relationship)! } : {}),
      ...(str(ing.active_manifest) ? { activeManifest: str(ing.active_manifest)! } : {}),
      ...(str(ing.instance_id) ? { instanceId: str(ing.instance_id)! } : {}),
      ...(str(ing.hash) ? { hash: str(ing.hash)! } : {}),
      ...(state ? { validationState: state } : {}),
      ...(failures.length ? { failures } : {}),
    });
  }
  const softBindings: SoftBindingSummary[] = softBindingsOf(assertions.filter(isObj) as Array<{ label?: string; data?: unknown }>).map((b) => ({
    alg: b.alg,
    kind: b.kind,
    value: b.bytes ? Buffer.from(b.bytes).toString("base64") : (b.text ?? ""),
    valueKind: b.bytes ? "bytes" : "text",
    ...(b.problem ? { problem: b.problem } : {}),
  }));
  const si = isObj(m.signature_info) ? m.signature_info : {};
  const gen = Array.isArray(m.claim_generator_info) && isObj(m.claim_generator_info[0]) ? m.claim_generator_info[0] : undefined;
  const claimGenerator = str(m.claim_generator) ?? (gen ? [str(gen.name), str(gen.version)].filter(Boolean).join("/") : undefined);
  const signer = {
    ...(str(si.common_name) ? { commonName: str(si.common_name)! } : {}),
    ...(str(si.issuer) ? { issuer: str(si.issuer)! } : {}),
    ...(str(si.alg) ? { alg: str(si.alg)! } : {}),
    ...(str(si.cert_serial_number) ? { serial: str(si.cert_serial_number)! } : {}),
    ...(str(si.time) ? { time: str(si.time)! } : {}),
  };
  return {
    label,
    ...(str(m.title) ? { title: str(m.title)! } : {}),
    ...(claimGenerator ? { claimGenerator } : {}),
    ...(typeof m.claim_version === "number" ? { claimVersion: m.claim_version } : {}),
    ...(Object.keys(signer).length ? { signer } : {}),
    actions,
    ingredients,
    ...(softBindings.length ? { softBindings } : {}),
  };
}

/**
 * Adds whether the asset still matches its active manifest's ISCC soft
 * binding. Only the first usable io.iscc.v0 block counts (IEP-0020: a manifest
 * should carry at most one).
 */
async function withSoftBindingCheck(bytes: Uint8Array, result: VerificationResult): Promise<VerificationResult> {
  const sb = result.activeManifest?.softBindings?.find((b) => b.alg === ISCC_ALG && b.valueKind === "bytes" && !b.problem);
  if (!sb) return result;
  try {
    return { ...result, softBindingCheck: softBindingCheck(Uint8Array.from(Buffer.from(sb.value, "base64")), await fingerprint(bytes, result.format)) };
  } catch {
    // An optional check never costs the verification.
    return result;
  }
}

/**
 * Whether the bytes contain a C2PA JUMBF store at all: a "jumb" superbox whose
 * description box carries the C2PA store UUID. Used only to decide how to
 * report an asset the engine could not parse.
 */
export function hasJumbfStore(bytes: Uint8Array): boolean {
  const C2PA_UUID = [0x63, 0x32, 0x70, 0x61, 0x00, 0x11, 0x00, 0x10, 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71];
  outer: for (let i = 0; i + C2PA_UUID.length <= bytes.length; i++) {
    for (let j = 0; j < C2PA_UUID.length; j++) if (bytes[i + j] !== C2PA_UUID[j]) continue outer;
    return true;
  }
  return false;
}

/**
 * The PEM blocks in a text, in order: each from "-----BEGIN <LABEL>-----" to the
 * next "-----END <LABEL>-----". A scan rather than one regular expression, so a
 * long text of BEGIN lines with no END can't make it slow.
 */
function pemBlocks(text: string): string[] {
  const blocks: string[] = [];
  // The label after BEGIN or END, if a valid one ("CERTIFICATE") follows at `at`; it ends at the next "-----".
  const labelEnd = (at: number): number => {
    const head = text.slice(at, at + 80);
    const k = head.indexOf("-----");
    return k > 0 && /^[A-Z0-9 ]+$/.test(head.slice(0, k)) ? at + k : -1;
  };
  let from = 0;
  for (;;) {
    const begin = text.indexOf("-----BEGIN ", from);
    if (begin < 0) break;
    const afterBegin = labelEnd(begin + 11);
    if (afterBegin < 0) {
      from = begin + 11;
      continue;
    }
    let search = afterBegin + 5;
    let block = "";
    for (;;) {
      const end = text.indexOf("-----END ", search);
      if (end < 0) break;
      const afterEnd = labelEnd(end + 9);
      if (afterEnd >= 0) {
        block = text.slice(begin, afterEnd + 5);
        break;
      }
      search = end + 9;
    }
    if (!block) break; // no END after this BEGIN, so none after any later one either
    blocks.push(block);
    from = begin + block.length;
  }
  return blocks;
}

/**
 * Join PEM texts into one string. Refuses anything that is not PEM, because the
 * engine treats a string that looks like a URL as an address to fetch, and
 * trust settings should never cause network access by accident.
 */
export function pemText(value: string | string[], what = "trust anchors and allowed lists"): string {
  const parts = Array.isArray(value) ? value : [value];
  const blocks: string[] = [];
  for (const p of parts) {
    // Keep only the PEM blocks. The engine fetches any value that starts with
    // "http", so text before the first block (a comment, a URL) never reaches it.
    const found = pemBlocks(p);
    if (!found.length) throw new Error(`${what} must be PEM text (-----BEGIN CERTIFICATE-----), not paths or URLs`);
    for (const b of found) {
      // A certificate block that does not parse would be dropped by the engine without a word.
      if (b.startsWith("-----BEGIN CERTIFICATE-----")) {
        try {
          new X509Certificate(b);
        } catch {
          throw new Error(`${what} hold a certificate block that does not parse: ${b.slice(28, 60).replace(/\s+/g, "")}...`);
        }
      }
    }
    blocks.push(...found);
  }
  const text = blocks.join("\n");
  if (!text.startsWith("-----BEGIN ")) throw new Error(`${what} must start with a PEM block`);
  return text;
}

const TIMESTAMP_OK = new Set(["timeStamp.validated", "timeStamp.trusted", "timeStamp.untrusted"]);

/**
 * The active manifest's timestamp. The engine reports timeStamp.trusted for
 * every claim version 1 manifest whatever the trust settings, and
 * timeStamp.untrusted for a version 2 manifest when no trust policy is set,
 * so its authority counts as checked only for a version 2 manifest under a
 * trust policy.
 */
export function classifyTimestamp(codes: ValidationCodes, trustPolicy: boolean, claimVersion: unknown): VerificationResult["timestamp"] {
  const all = [...codes.success, ...codes.informational, ...codes.failure].filter((c) => c.startsWith("timeStamp."));
  if (all.length === 0) return undefined;
  if (all.some((c) => !TIMESTAMP_OK.has(c))) return "invalid";
  if (!trustPolicy || typeof claimVersion !== "number" || claimVersion < 2) return "unchecked";
  if (all.includes("timeStamp.untrusted")) return "untrusted";
  return codes.success.includes("timeStamp.trusted") ? "trusted" : "unchecked";
}

/** Verifier backed by the official C2PA Rust engine, loaded in process via @contentauth/c2pa-node. */
export class C2paVerifier implements Verifier {
  readonly engine: EngineInfo;
  private readonly context: InstanceType<typeof Context>;
  private readonly hasTrustPolicy: boolean;

  constructor(private readonly options: C2paVerifierOptions = {}) {
    this.engine = { name: "c2pa-rs via @contentauth/c2pa-node", version: engineVersion() };
    this.hasTrustPolicy = !!(options.trustAnchors || options.allowedList);
    if (options.timestampAnchors && !this.hasTrustPolicy) throw new Error("timestampAnchors needs trustAnchors or allowedList: the engine checks timestamps only under a trust policy");
    this.context = new Context({
      verify: {
        verifyTrust: this.hasTrustPolicy,
        remoteManifestFetch: options.remoteManifestFetch ?? false,
        ocspFetch: options.ocspFetch ?? false,
      },
      ...(this.hasTrustPolicy
        ? {
            trust: {
              // The engine reads an array as a list of URLs to download, so several PEM texts are joined into one.
              ...(options.trustAnchors ? { trustAnchors: pemText(options.trustAnchors, "trustAnchors") } : {}),
              ...(options.allowedList ? { allowedList: pemText(options.allowedList, "allowedList") } : {}),
            },
            ...(options.timestampAnchors ? { tsaTrust: { trustAnchors: pemText(options.timestampAnchors, "timestampAnchors") } } : {}),
          }
        : {}),
    });
  }

  /** Integrity and trust from the validation codes. */
  private judge(codes: ValidationCodes, engineState: string | undefined): Pick<VerificationResult, "integrity" | "trust"> & { credentialProblems: string[] } {
    const integrityFailures = codes.failure.filter((c) => !CREDENTIAL_CODES.has(c));
    const credentialFailures = codes.failure.filter((c) => CREDENTIAL_CODES.has(c) && c !== "signingCredential.untrusted" && c !== "signingCredential.trusted");
    // "Invalid" with only certificate problems is not a broken binding; with no codes at all, trust the engine.
    const integrity: VerificationResult["integrity"] =
      integrityFailures.length > 0 || (engineState === "Invalid" && codes.failure.length === 0) ? "invalid" : "valid";
    let trust: VerificationResult["trust"] = "unknown";
    if (integrity === "invalid") trust = "not-applicable";
    else if (credentialFailures.length > 0) trust = "untrusted";
    else if (this.hasTrustPolicy) trust = engineState === "Trusted" || codes.success.includes("signingCredential.trusted") ? "trusted" : "untrusted";
    return { integrity, trust, credentialProblems: [...new Set(credentialFailures.map((c) => PROBLEM_NAME[c] ?? c))] };
  }

  /**
   * Verify a stream signed segment by segment. The engine verifies files, not
   * streams: given the init segment it checks the signature, the certificate
   * and every assertion's hash, but it can only report the BMFF hash as a
   * mismatch, because the media the hash covers is in the segments.
   * ProvenancePath then checks the init segment's hash and each segment's
   * proof against the signed Merkle tree, and that the playlist holds every
   * signed segment once, in order. A stream whose manifest binds it in another
   * way (one hash over a whole file) is verified as the joined file.
   */
  async verifyStream(stream: StreamParts): Promise<VerificationResult> {
    const proofs = verifySegmentProofs(extractBmffStore(stream.init), stream.init, stream.segments);
    if (proofs.status === "no-manifest" || proofs.status === "not-segmented") return this.verify(stream.bytes, sniffFormat(stream.bytes));
    // The init segment alone is not the content: no fingerprint check for a segmented stream.
    const r = await this.verifyAsset(stream.init, sniffFormat(stream.init), {});
    // The engine's verdict on the init segment alone: everything but the BMFF hash, which only the segments can settle.
    if (r.presence !== "embedded" || r.error || r.unsupported) return { ...r, assetSha256: sha256Hex(stream.bytes) };
    const codes: ValidationCodes = {
      success: [...r.codes.success],
      informational: [...r.codes.informational],
      failure: r.codes.failure.filter((c) => c !== "assertion.bmffHash.mismatch"),
    };
    if (proofs.status === "valid") codes.success.push("assertion.bmffHash.match");
    else for (const p of proofs.problems) if (!codes.failure.includes(p.code)) codes.failure.push(p.code);
    // The engine called the init segment Invalid for want of its media; the codes now hold both checks.
    const judged = this.judge(codes, undefined);
    const engineState = judged.integrity === "invalid" ? "Invalid" : judged.trust === "trusted" ? "Trusted" : "Valid";
    return {
      ...r,
      engineState,
      format: sniffFormat(stream.bytes),
      assetSha256: sha256Hex(stream.bytes),
      codes,
      integrity: judged.integrity,
      trust: judged.trust,
      ...(judged.credentialProblems.length ? { credentialProblems: judged.credentialProblems } : {}),
      segmentProofs: {
        status: proofs.status,
        ...(proofs.assertion ? { assertion: proofs.assertion } : {}),
        segments: proofs.segments,
        withProof: proofs.withProof,
        problems: proofs.problems,
      },
    };
  }

  async verify(bytes: Uint8Array, format: MediaFormat = sniffFormat(bytes), options: VerifyOptions = {}): Promise<VerificationResult> {
    return withSoftBindingCheck(bytes, await this.verifyAsset(bytes, format, options));
  }

  private async verifyAsset(bytes: Uint8Array, format: MediaFormat, options: VerifyOptions): Promise<VerificationResult> {
    const base = {
      engine: this.engine,
      format,
      assetSha256: sha256Hex(bytes),
      manifestLabels: [] as string[],
      codes: { success: [], informational: [], failure: [] } as ValidationCodes,
    };
    const mimeType = mimeTypeOf(format);
    if (!mimeType) {
      return { ...base, presence: "none", integrity: "not-applicable", trust: "not-applicable", unsupported: true, error: "unsupported media format" };
    }
    const asset = { buffer: Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength), mimeType };
    let reader: Awaited<ReturnType<typeof Reader.fromAsset>>;
    try {
      reader = await Reader.fromAsset(asset, this.context);
    } catch (e) {
      const message = e instanceof Error ? e.message : String(e);
      const first = message.split("\n")[0]!.slice(0, 300);
      // Only a remote reference (XMP dcterms:provenance): look for the manifest it names.
      const remote = /remote manifests? from url (\S+)/i.exec(message);
      if (remote) return this.verifyDetached(asset, base, remote[1]!, options);
      // The container itself could not be parsed and holds no C2PA store: there is no credential to call broken.
      if (!hasJumbfStore(bytes)) {
        if (options.manifest || options.linkUrl) return this.verifyDetached(asset, base, undefined, options);
        return { ...base, presence: "none", integrity: "not-applicable", trust: "not-applicable", error: first };
      }
      // The engine found a C2PA store it could not read: a damaged or foreign store.
      return {
        ...base,
        presence: "embedded",
        integrity: "invalid",
        trust: "not-applicable",
        error: first,
      };
    }
    if (!reader) {
      if (options.manifest || options.linkUrl) return this.verifyDetached(asset, base, undefined, options);
      return { ...base, presence: "none", integrity: "not-applicable", trust: "not-applicable" };
    }
    const embedded = reader.isEmbedded();
    let remoteUrl: string | undefined;
    if (!embedded) {
      try {
        remoteUrl = reader.remoteUrl() || undefined;
      } catch {
        remoteUrl = undefined;
      }
    }
    return {
      ...base,
      ...this.summarize(reader),
      presence: embedded ? "embedded" : "remote",
      ...(remoteUrl ? { remoteUrl } : {}),
      // The engine fetched the manifest itself (remoteManifestFetch).
      ...(!embedded ? { remote: { ...(remoteUrl ? { url: remoteUrl } : {}), status: "verified" as const, source: "https" as const, detail: "fetched by the engine, without address checks" } } : {}),
    };
  }

  /**
   * Check a file against a manifest store supplied from outside it, whatever
   * the file itself carries: for a manifest found again by a soft binding
   * lookup.
   */
  async verifyWithManifest(bytes: Uint8Array, store: Uint8Array, format: MediaFormat = sniffFormat(bytes), source: RemoteSource = "lookup"): Promise<VerificationResult> {
    const base = {
      engine: this.engine,
      format,
      assetSha256: sha256Hex(bytes),
      manifestLabels: [] as string[],
      codes: { success: [], informational: [], failure: [] } as ValidationCodes,
    };
    const mimeType = mimeTypeOf(format);
    if (!mimeType) return { ...base, presence: "none", integrity: "not-applicable", trust: "not-applicable", unsupported: true, error: "unsupported media format" };
    const asset = { buffer: Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength), mimeType };
    return withSoftBindingCheck(bytes, await this.verifyDetached(asset, base, undefined, { manifest: { bytes: store, source } }));
  }

  async detachedManifest(bytes: Uint8Array, format: MediaFormat = sniffFormat(bytes), options: VerifyOptions = {}): Promise<Uint8Array | undefined> {
    const mimeType = mimeTypeOf(format);
    if (!mimeType) return undefined;
    let url = options.linkUrl;
    try {
      const reader = await Reader.fromAsset({ buffer: Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength), mimeType }, this.context);
      if (reader) return undefined; // embedded (or fetched by the engine itself)
    } catch (e) {
      const remote = /remote manifests? from url (\S+)/i.exec(e instanceof Error ? e.message : String(e));
      if (remote) url = remote[1]!;
      else if (hasJumbfStore(bytes)) return undefined; // a damaged embedded store
    }
    if (options.manifest) return hasJumbfStore(options.manifest.bytes) ? options.manifest.bytes : undefined;
    if (!url) return undefined;
    try {
      const found = await resolveRemoteManifest(url, this.options.remoteManifests);
      return found.found && hasJumbfStore(found.bytes) ? found.bytes : undefined;
    } catch {
      return undefined;
    }
  }

  /**
   * Verify against a manifest kept outside the file: a supplied sidecar, or
   * the manifest the file's link (or an HTTP Link header) names, looked up in
   * mapped folders or fetched over HTTPS when that is turned on.
   */
  private async verifyDetached(
    asset: { buffer: Buffer; mimeType: string },
    base: Pick<VerificationResult, "engine" | "format" | "assetSha256" | "manifestLabels" | "codes">,
    ownUrl: string | undefined,
    options: VerifyOptions,
  ): Promise<VerificationResult> {
    const url = ownUrl ?? options.linkUrl;
    const linkFrom: RemoteManifestCheck["linkFrom"] = ownUrl ? "xmp" : "link-header";
    // Not checked: the remote field says why.
    const unverified = (remote: RemoteManifestCheck): VerificationResult => ({
      ...base,
      presence: "remote",
      integrity: "not-applicable",
      trust: "not-applicable",
      ...(ownUrl ? { remoteUrl: ownUrl } : {}),
      remote,
    });
    let store: Uint8Array;
    let source: RemoteManifestCheck["source"];
    let detail: string | undefined;
    if (options.manifest) {
      store = options.manifest.bytes;
      source = options.manifest.source;
    } else {
      let found: Awaited<ReturnType<typeof resolveRemoteManifest>>;
      try {
        found = await resolveRemoteManifest(url!, this.options.remoteManifests);
      } catch (e) {
        found = { found: false, status: "unreachable", detail: (e as Error).message };
      }
      if (!found.found) return unverified({ ...(url ? { url, linkFrom } : {}), status: found.status, detail: found.detail });
      store = found.bytes;
      source = found.source;
      detail = found.detail;
    }
    const remote = { ...(url ? { url, linkFrom } : {}), source, storeSha256: sha256Hex(store), ...(detail ? { detail } : {}) };
    if (!hasJumbfStore(store)) return unverified({ ...remote, status: "not-c2pa", detail: "what was found is not a C2PA manifest store" });
    let reader: InstanceType<typeof Reader>;
    try {
      reader = await Reader.fromManifestDataAndAsset(Buffer.from(store.buffer, store.byteOffset, store.byteLength), asset, this.context);
    } catch (e) {
      // A C2PA store that the engine can't read: a damaged store.
      return {
        ...base,
        presence: "remote",
        integrity: "invalid",
        trust: "not-applicable",
        ...(ownUrl ? { remoteUrl: ownUrl } : {}),
        remote: { ...remote, status: "verified" },
        error: (e instanceof Error ? e.message : String(e)).split("\n")[0]!.slice(0, 300),
      };
    }
    const manifestSha256 = inspectStore(store).manifestSha256;
    return {
      ...base,
      ...this.summarize(reader),
      presence: "remote",
      ...(ownUrl ? { remoteUrl: ownUrl } : {}),
      remote: { ...remote, status: "verified", ...(Object.keys(manifestSha256).length ? { manifestSha256 } : {}) },
    };
  }

  /** Everything the engine's report says, apart from where the manifest is. */
  private summarize(reader: InstanceType<typeof Reader>): Omit<VerificationResult, "engine" | "format" | "assetSha256" | "presence"> {
    const store = reader.json() as unknown as Json;
    const activeLabel = str(store.active_manifest) ?? reader.activeLabel();
    const manifests = isObj(store.manifests) ? store.manifests : {};
    const vr = isObj(store.validation_results) ? store.validation_results : {};
    const am = isObj(vr.activeManifest) ? vr.activeManifest : {};
    const codes: ValidationCodes = {
      success: codesOf(am.success),
      informational: codesOf(am.informational),
      failure: codesOf(am.failure),
    };
    const legacy = codesOf(store.validation_status);
    if (codes.failure.length === 0 && legacy.length > 0) codes.failure.push(...legacy);

    const engineState = str(store.validation_state);
    const { integrity, trust, credentialProblems } = this.judge(codes, engineState);

    const active = activeLabel && isObj(manifests[activeLabel]) ? (manifests[activeLabel] as Json) : undefined;
    const timestamp = classifyTimestamp(codes, this.hasTrustPolicy, active?.claim_version);
    const activeSummary = active && activeLabel ? summarizeManifest(activeLabel, active) : undefined;
    const ingredientProblems = (activeSummary?.ingredients ?? [])
      .filter((i) => i.failures?.length)
      .map((i) => ({ ...(i.title ? { title: i.title } : {}), ...(i.activeManifest ? { manifest: i.activeManifest } : {}), failures: i.failures! }));
    return {
      integrity,
      trust,
      ...(engineState ? { engineState } : {}),
      ...(activeSummary ? { activeManifest: activeSummary } : {}),
      manifestLabels: Object.keys(manifests),
      manifests: Object.entries(manifests)
        .filter((e): e is [string, Json] => isObj(e[1]))
        .map(([label, m]) => summarizeManifest(label, m)),
      codes,
      ...(credentialProblems.length ? { credentialProblems } : {}),
      ...(timestamp ? { timestamp } : {}),
      ...(ingredientProblems.length ? { ingredientProblems } : {}),
    };
  }
}
