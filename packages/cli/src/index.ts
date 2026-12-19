import { access, mkdir, readFile, writeFile } from "node:fs/promises";
import { dirname, relative, resolve, sep } from "node:path";
import { parseArgs } from "node:util";
import { ACCEPT_PROFILES, type FetchedUrl, UrlError, fetchUrl, formatBytes, isUrl, profilesFrom } from "./url.js";
import { type Observation, type RecoveryResult, sniffFormat, type RemoteManifestCheck, type SoftBindingCheck, type VerifyOptions, classifyDisclosure, credentialHistory, deriveVerdict, deriveVerdicts, diagnose, essenceNoun, formatHistory, formatTrackChanges, sampleUnit } from "@provenancepath/core";
import { KNOWN_CASES, KNOWN_FORMATS, type FixtureCase, type FixtureFormat, generateFixtures } from "@provenancepath/fixtures";
import { type ReporterName, REPORTERS, render } from "@provenancepath/reporters";
import { COMPAT_TOOLS, ConfigError, TOOL, compareBaseline, strictDifferences, renderCompatMarkdown, renderCompatTerminal, runCompat, loadConfig, observe, readAsset, readBaseline, run, sidecarOf, StreamError, writeBaseline } from "@provenancepath/runner";
import { C2paVerifier, indexAsset, pemText, recoverManifest, type RemoteManifestOptions } from "@provenancepath/verifier-c2pa";
import { ManifestIndex, WatermarkError, WatermarkTool, createResolutionServer, fingerprint, splitCommand } from "@provenancepath/softbinding";
import { DEFAULT_TEMPLATE, TEMPLATES, template } from "./templates.js";
import { TRUST_LISTS, TrustListError, c2paTrustLists } from "./trustlists.js";

export interface Io {
  stdout: (s: string) => void;
  stderr: (s: string) => void;
  cwd: string;
  color: boolean;
}

export const EXIT = { ok: 0, failed: 1, usage: 2 } as const;

const HELP = `provenancepath ${TOOL.version}
Test what your image, video and audio pipeline does to C2PA Content Credentials.

Usage:
  provenancepath test [--config provenancepath.yml] [--report <kind>=<file>]...
                      [--reporter <kind>] [--artifacts <dir>] [--pipeline <name>]...
                      [--concurrency <n>] [--baseline <file> [--update-baseline | --strict-baseline]] [--no-color]
                      [--watermark-decoder <cmd>]
  provenancepath inspect <file-or-url>... [--as <profiles>] [--require-credential] [--allow-private] [--trust <anchors.pem>]... [--allowed <certs.pem>]... [--tsa <tsa-anchors.pem>]... [--json]
  provenancepath diff <before> <after> [--trust <anchors.pem>]... [--allowed <certs.pem>]... [--tsa <tsa-anchors.pem>]... [--json]
      --c2pa-trust checks signers against the C2PA trust list, the Content Authenticity Initiative's
      interim lists and the C2PA time-stamp authority list, downloaded once and refreshed weekly.
      It works with inspect, diff, index and lookup, beside or instead of --trust, --allowed and --tsa.
      A file may be an https URL: it is read the way a browser asks for it (--as any, chrome, firefox or safari;
      inspect reads it as each of them unless --as says otherwise, diff as chrome). Image services pick the format
      from that request (the profiles send each browser's Accept header, not its user agent), so one browser can
      get the credential and another not; inspect then exits 1, and with --require-credential also when any gets none.
      HTTPS and public addresses only (64 MiB, 30 s); --allow-private also reads a server on this machine or network.
      A file may be an HLS playlist (.m3u8) or DASH manifest (.mpd): the stream is read from its folder,
      and a stream signed segment by segment is checked segment by segment.
      A sidecar manifest next to a file (photo.c2pa or photo.jpg.c2pa) is used when the file has none embedded.
      Remote manifests: --remote-dir <url-prefix>=<folder> reads the manifests a file links to from a folder;
      --fetch-remote fetches them over HTTPS (public addresses only, 16 MiB, 10 s).
  provenancepath fixtures [<dir>] [--formats jpeg,png,webp,avif,mp4,mov,mp3,wav,flac,m4a] [--cases <list>] [--seed <n>]
                         [--watermark-encoder <cmd>]
      --cases watermark marks images with the encoder before signing and records the mark as a soft binding.
  provenancepath init [<file>] [--template <name>] [--list]
      Write a starter provenancepath.yml. Templates: ${TEMPLATES.map((t) => t.name).join(", ")} (default ${DEFAULT_TEMPLATE}).
  provenancepath fingerprint <file>... [--json]
      The file's ISCC (io.iscc.v0, IEP-0020): the soft binding a lookup service is asked with.
      Audio and video get an Audio-Code or Video-Code when fpcalc and FFmpeg are installed
      (or PROVENANCEPATH_FPCALC and PROVENANCEPATH_FFMPEG name them).
  provenancepath index <dir> <file>... [--no-compute] [--trust <anchors.pem>]...
      Add signed files' manifests to a manifest index in <dir>, under each soft binding they carry
      and an ISCC computed from the file (leave that out with --no-compute).
  provenancepath lookup <file>... [--index <dir>] [--resolver <url>]... [--token <token>] [--allow-private]
                        [--trust <anchors.pem>]... [--watermark-decoder <cmd>] [--json]
      Find a file's manifest again by fingerprint, in a manifest index or from Soft Binding Resolution
      API services, and check each manifest found against the file. Only the fingerprint is sent, and
      with --watermark-decoder, the watermark decoded from the file, which is looked up too.
      Exits 0 only when every file led to a manifest checked here. The token can also come from
      PROVENANCEPATH_RESOLVER_TOKEN, which keeps it off the command line.
  provenancepath resolver <dir> [--port <n>] [--host 127.0.0.1] [--token <token>]
      Serve a manifest index with the Soft Binding Resolution API, for testing lookup code
      (a test server; token also from PROVENANCEPATH_RESOLVER_TOKEN).
  provenancepath trust-lists [<dir>] [--update]
      Download the trust lists that --c2pa-trust uses (--update to refresh them now). With <dir>,
      also copy them there and print the trust: lines for provenancepath.yml.
  provenancepath compat [--tools <ids>] [--formats jpeg,png,webp,avif,mp4,mov,mp3,wav,flac,m4a] [--json <file>] [--markdown <file>]
      Measure what each image, video and audio tool installed here does to a credential.

Watermarks: <cmd> is a command run without a shell (quotes group words); see the README for what it
gets and prints. A decoder gets the image's path; an encoder gets the input and output paths.
--watermark-timeout <ms> changes the time each call may take (default 120000).

Report kinds: ${REPORTERS.join(", ")}.
Exit codes: 0 all passed, 1 a check failed or a step errored, 2 bad usage or config.
With --baseline, only regressions (cases that newly fail, or fail differently) give exit code 1.
--update-baseline writes the current results to the baseline file instead; it refuses when a step errored.
--strict-baseline gives exit code 1 on any difference: regressions, fixed cases, cases that
ended with another verdict, and cases added to or missing from the run.
`;

function fail(io: Io, msg: string): number {
  io.stderr(`provenancepath: ${msg}\n`);
  return EXIT.usage;
}

const WATERMARK_OPTIONS = {
  "watermark-decoder": { type: "string" },
  "watermark-encoder": { type: "string" },
  "watermark-timeout": { type: "string" },
} as const;

/** --watermark-decoder, --watermark-encoder and --watermark-timeout, as a plug-in. */
function watermarkToolFrom(values: { "watermark-decoder"?: string; "watermark-encoder"?: string; "watermark-timeout"?: string }): WatermarkTool | undefined {
  const timeout = values["watermark-timeout"];
  if (timeout !== undefined && !/^[1-9]\d*$/.test(timeout)) throw new ConfigError("--watermark-timeout must be a number of milliseconds");
  const argv = (flag: "watermark-decoder" | "watermark-encoder") => {
    const line = values[flag];
    if (line === undefined) return undefined;
    const a = splitCommand(line);
    if (!a.length) throw new ConfigError(`--${flag} is empty`);
    return a;
  };
  const decode = argv("watermark-decoder");
  const encode = argv("watermark-encoder");
  if (!decode && !encode) {
    if (timeout !== undefined) throw new ConfigError("--watermark-timeout needs --watermark-decoder or --watermark-encoder");
    return undefined;
  }
  return new WatermarkTool({ ...(decode ? { decode } : {}), ...(encode ? { encode } : {}), ...(timeout ? { timeoutMs: Number(timeout) } : {}) });
}

/** --remote-dir and --fetch-remote, as verifier options. */
function remoteOptions(values: { "remote-dir"?: string[]; "fetch-remote"?: boolean }, io: Io): RemoteManifestOptions | undefined {
  const directories: Record<string, string> = {};
  for (const d of values["remote-dir"] ?? []) {
    const at = d.lastIndexOf("=");
    const prefix = at > 0 ? d.slice(0, at) : "";
    if (!/^https?:\/\/[^/]+\/(.*\/)?$/.test(prefix) || at === d.length - 1) throw new ConfigError(`--remote-dir needs <url-prefix>=<folder>, with a prefix that ends in "/": ${d}`);
    directories[prefix] = resolve(io.cwd, d.slice(at + 1));
  }
  if (!Object.keys(directories).length && !values["fetch-remote"]) return undefined;
  return { ...(Object.keys(directories).length ? { directories } : {}), ...(values["fetch-remote"] ? { fetch: true } : {}) };
}

async function verifierFor(
  values: { trust?: string[]; allowed?: string[]; tsa?: string[]; "remote-dir"?: string[]; "fetch-remote"?: boolean; "c2pa-trust"?: boolean },
  io: Io,
): Promise<{ verifier: C2paVerifier; trustPolicy: boolean; tsa: boolean }> {
  const remote = remoteOptions(values, io);
  const remoteManifests = remote ? { remoteManifests: remote } : {};
  // A missing file or a folder is a mistake in the command, so say which option and path, not a stack trace.
  const read = (paths: string[] | undefined, flag: string) =>
    Promise.all(
      (paths ?? []).map(async (p) => {
        try {
          return await readFile(resolve(io.cwd, p), "utf8");
        } catch (e) {
          const code = (e as NodeJS.ErrnoException).code;
          const why = code === "EISDIR" ? "is a folder, not a PEM file" : code === "ENOENT" ? "does not exist" : `cannot be read (${code ?? String(e)})`;
          throw new ConfigError(`${flag} ${p} ${why}`);
        }
      }),
    );
  const anchors = await read(values.trust, "--trust");
  const allowedList = await read(values.allowed, "--allowed");
  const timestampAnchors = await read(values.tsa, "--tsa");
  if (values["c2pa-trust"]) {
    // The official lists come first, already checked as PEM when they were downloaded.
    const lists = await c2paTrustLists();
    if (lists.downloaded && !lists.notSaved) io.stderr(`Downloaded the C2PA trust lists to ${lists.dir}\n`);
    if (lists.notSaved) io.stderr(`Downloaded the C2PA trust lists, but could not save them, so the next run downloads them again: ${lists.notSaved}\n`);
    if (lists.stale) io.stderr(`Using the C2PA trust lists from ${lists.fetchedAt.toISOString().slice(0, 10)}, because a refresh failed: ${lists.stale}\n`);
    anchors.unshift(...lists.anchors);
    allowedList.unshift(...lists.allowed);
    timestampAnchors.unshift(...lists.tsa);
  }
  if (timestampAnchors.length && !anchors.length && !allowedList.length) throw new ConfigError("--tsa needs --trust or --allowed: a timestamp only matters once the signer is trusted");
  if (!anchors.length && !allowedList.length) return { verifier: new C2paVerifier(remoteManifests), trustPolicy: false, tsa: false };
  // Check each option on its own, so an error names the option that holds the bad file.
  for (const [flag, texts] of [["--trust", anchors], ["--allowed", allowedList], ["--tsa", timestampAnchors]] as const) {
    try {
      if (texts.length) pemText(texts, flag);
    } catch (e) {
      throw new ConfigError(e instanceof Error ? e.message : String(e));
    }
  }
  const verifier = new C2paVerifier({
    ...(anchors.length ? { trustAnchors: anchors } : {}),
    ...(allowedList.length ? { allowedList } : {}),
    ...(timestampAnchors.length ? { timestampAnchors } : {}),
    ...remoteManifests,
  });
  return { verifier, trustPolicy: true, tsa: timestampAnchors.length > 0 };
}

const TRUST_OPTIONS = {
  trust: { type: "string", multiple: true },
  allowed: { type: "string", multiple: true },
  tsa: { type: "string", multiple: true },
  "remote-dir": { type: "string", multiple: true },
  "fetch-remote": { type: "boolean" },
  "c2pa-trust": { type: "boolean" },
  json: { type: "boolean" },
  as: { type: "string" },
  "allow-private": { type: "boolean" },
} as const;

const SOURCE_TEXT: Record<NonNullable<RemoteManifestCheck["source"]>, string> = {
  sidecar: "the sidecar file",
  directory: "a local folder (--remote-dir)",
  https: "its URL",
  lookup: "a soft binding lookup",
};

/** One line on how a file scores against an ISCC soft binding. */
function softBindingLine(c: SoftBindingCheck): string {
  const note =
    c.imageNote === "undecodable"
      ? "; the image could not be decoded here, so only its bytes were compared"
      : c.imageNote === "featureless"
        ? "; the image is too flat to fingerprint"
        : c.contentNote === "undecodable"
          ? "; the audio or video could not be decoded here (it needs fpcalc and FFmpeg), so only its bytes were compared"
          : c.contentNote === "featureless"
            ? "; the audio or video is too short to fingerprint"
            : "";
  return `${c.score} of 100 against the manifest's ISCC (threshold ${c.threshold}): a lookup ${c.matches ? "would" : "would not"} find this manifest${note}`;
}

/** One line on a manifest kept outside the file. */
function remoteLine(r: RemoteManifestCheck): string {
  const where = r.url ? `${r.url}${r.linkFrom === "link-header" ? " (from an HTTP Link header)" : ""}` : "(no link in the file)";
  switch (r.status) {
    case "verified":
      return `${where}, checked with the manifest from ${SOURCE_TEXT[r.source ?? "https"]}${r.detail ? ` (${r.detail})` : ""}`;
    case "not-fetched":
      return `${where}, not looked up (read it from a folder with --remote-dir <url-prefix>=<folder>, or fetch it with --fetch-remote)`;
    case "not-c2pa":
      return `${where}, which is not a C2PA manifest`;
    default:
      return `${where}, ${r.status}: ${r.detail ?? "no detail"}`;
  }
}

function describeObservation(o: Observation, verdict: string, policy: { trustPolicy: boolean; tsa: boolean }): string {
  const v = o.verification;
  const c = o.carrier;
  const m = v.activeManifest;
  const lines = [
    `${o.step}`,
    `  verdict      ${verdict}`,
    `  format       ${c.format}, ${c.size} bytes${c.wellFormed ? "" : `, malformed (${c.problems.join("; ")})`}`,
    `  credential   presence ${v.presence}, integrity ${v.integrity}, trust ${v.trust}`,
  ];
  if (m) {
    lines.push(`  manifest     ${m.label}`);
    if (m.signer?.commonName) lines.push(`  signer       ${m.signer.commonName}${m.signer.issuer ? ` (issued by ${m.signer.issuer})` : ""}`);
    if (m.claimGenerator) lines.push(`  generator    ${m.claimGenerator}`);
    for (const a of m.actions) lines.push(`  action       ${a.action}${a.digitalSourceType ? ` [${a.digitalSourceType.slice(a.digitalSourceType.lastIndexOf("/") + 1)}]` : ""}`);
    for (const i of m.ingredients) lines.push(`  ingredient   ${i.title ?? "(untitled)"} ${i.relationship ?? ""}${i.activeManifest ? ` → ${i.activeManifest}` : ""}`);
    for (const b of m.softBindings ?? []) lines.push(`  soft binding ${b.alg || "(no algorithm)"} (${b.kind})${b.problem ? `: ${b.problem}` : ""}`);
    if (v.softBindingCheck) lines.push(`  fingerprint  ${softBindingLine(v.softBindingCheck)}`);
    // Where the credential came from, when it builds on earlier manifests: the original's maker and each step since.
    const history = credentialHistory(v);
    if (history.length > 1) {
      lines.push(`  history`);
      lines.push(...formatHistory(history, "    "));
    }
  }
  if (c.c2pa.present) lines.push(`  carrier      ${c.c2pa.ranges.length} segment(s), ${c.c2pa.storeLength} bytes, ${c.c2pa.manifestLabels.length} manifest(s)`);
  if (c.tracks?.length) lines.push(`  tracks       ${c.tracks.map((t) => `${t.kind} ${t.codec}, ${t.samples} ${sampleUnit(t.kind, t.codec)}`).join("; ")}`);
  const sp = v.segmentProofs;
  if (sp) {
    lines.push(`  segments     ${sp.segments} media segments, ${sp.withProof} with a proof; ${sp.status === "valid" ? `each matches the signed Merkle tree (${sp.assertion ?? "BMFF hash"}), once and in order` : "the stream does not match its manifest"}`);
    for (const p of sp.problems.slice(0, 10)) lines.push(`  segment !    ${p.message}`);
    if (sp.problems.length > 10) lines.push(`  segment !    and ${sp.problems.length - 10} more`);
  }
  if (v.remote) lines.push(`  remote       ${remoteLine(v.remote)}`);
  else if (c.xmp.provenanceUrl) lines.push(`  remote ref   ${c.xmp.provenanceUrl}`);
  if (v.codes.failure.length) lines.push(`  failures     ${v.codes.failure.join(", ")}`);
  if (v.timestamp) {
    const ts = v.codes.informational.concat(v.codes.failure).filter((c) => c.startsWith("timeStamp.") && c !== "timeStamp.untrusted");
    const text = {
      trusted: "from a trusted time-stamp authority",
      untrusted: "from an untrusted time-stamp authority",
      invalid: `does not validate (${ts.join(", ") || "see failures"})`,
      unchecked: !policy.trustPolicy
        ? "authority not checked (no trust policy)"
        : (m?.claimVersion ?? 1) < 2
          ? "authority not checked (the engine accepts claim version 1 timestamps without checking)"
          : "authority not checked",
    }[v.timestamp];
    lines.push(`  timestamp    ${text}`);
  }
  if (v.credentialProblems?.length) lines.push(`  certificate  ${v.credentialProblems.join(", ")} (the file's bytes still match; the signer cannot be relied on)`);
  for (const p of v.ingredientProblems ?? []) lines.push(`  ingredient ! ${p.title ?? p.manifest ?? "(untitled)"}: ${p.failures.join(", ")}`);
  const d = classifyDisclosure(v);
  if (v.presence !== "none") {
    const basis = d.basis === "ingredient-chain" ? ", from an ingredient only" : d.basis === "free-text" ? ", free text only (no machine-readable label)" : "";
    lines.push(`  disclosure   ${d.class}${d.sourceTypes.length ? ` [${d.sourceTypes.join(", ")}]` : ""}${basis}`);
  }
  if (c.limited) lines.push(`  limited      ${c.limited}`);
  if (v.error) lines.push(`  error        ${v.error}`);
  if (v.trust === "unknown") lines.push(`  note         no trust anchors given (--trust), so the signer cannot be judged`);
  if (v.trust === "trusted" && v.timestamp !== "trusted" && v.timestamp !== "unchecked") {
    const why = v.timestamp === "untrusted" ? "the timestamp authority is not trusted" : v.timestamp === "invalid" ? "the timestamp does not validate" : "there is no timestamp";
    lines.push(`  note         ${why}, so this credential will read as untrusted once the signing certificate expires${v.timestamp === "untrusted" && !policy.tsa ? " (add the C2PA TSA trust list with --tsa)" : ""}`);
  }
  return lines.join("\n");
}

/** A sidecar manifest next to a file, offered to the verifier. */
async function sidecarOptions(path: string, asset: { stream?: unknown }): Promise<VerifyOptions> {
  const manifest = asset.stream ? undefined : await sidecarOf(path);
  return manifest ? { manifest: { bytes: new Uint8Array(await readFile(manifest)), source: "sidecar" } } : {};
}

/** What a URL served to one profile; the bytes are dropped once checked, so four profiles of a large video don't stay in memory. */
type Served = Omit<FetchedUrl, "bytes"> & { size: number };

/** A file read from disk, or from a URL with one Accept profile. */
async function readInput(p: string, io: Io, verifier: C2paVerifier, profile: string, allowPrivate: boolean, label = p): Promise<{ obs: Observation; stream: boolean; served?: Served }> {
  if (isUrl(p)) {
    const { bytes, ...fetched } = await fetchUrl(p, profile, { allowPrivate });
    if (sniffFormat(bytes) === "unknown") throw new UrlError(`${p} answered ${profile} with ${fetched.contentType ?? "a body with no content type"}, not an image, video or audio file ProvenancePath reads`);
    const obs = await observe(label, bytes, verifier, undefined, fetched.linkUrl ? { linkUrl: fetched.linkUrl } : {});
    return { obs, stream: false, served: { ...fetched, size: bytes.byteLength } };
  }
  const asset = await readAsset(resolve(io.cwd, p));
  return { obs: await observe(label, asset.bytes, verifier, asset.stream, await sidecarOptions(resolve(io.cwd, p), asset)), stream: Boolean(asset.stream) };
}

const redirected = (f: Served) => f.finalUrl !== new URL(f.url).href;

function servedLine(f: Served): string {
  return `  served       ${f.contentType ?? "no content type"}, ${formatBytes(f.size)}${redirected(f) ? `, from ${f.finalUrl}` : ""}`;
}

/** Whether a copy still carries a credential that matches it. */
const keeps = (o: Observation) => o.verification.presence !== "none" && o.verification.integrity !== "invalid";

const listOf = (names: string[]) => (names.length > 1 ? `${names.slice(0, -1).join(", ")} and ${names.at(-1)}` : (names[0] ?? ""));

type ProfileRow = { profile: string; served: Served; obs: Observation; sameAs?: string } | { profile: string; error: string };

/**
 * inspect of a URL: read once per profile, check each distinct file once,
 * and compare a copy that lost the credential with one that kept it. Returns
 * whether the URL failed: profiles disagree, a profile could not be read,
 * or (with requireCredential) any profile's copy has no intact credential.
 */
async function inspectUrl(
  p: string,
  profiles: string[],
  values: { json?: boolean; "allow-private"?: boolean; "require-credential"?: boolean },
  io: Io,
  verifier: C2paVerifier,
  policy: { trustPolicy: boolean; tsa: boolean },
  results: unknown[],
): Promise<boolean> {
  const seen = new Map<string, { profile: string; obs: Observation }>();
  const rows: ProfileRow[] = [];
  for (const profile of profiles) {
    try {
      const { obs, served } = await readInput(p, io, verifier, profile, values["allow-private"] === true, profiles.length > 1 ? `${p} (as ${profile})` : p);
      const earlier = seen.get(served!.sha256);
      rows.push({ profile, served: served!, obs: earlier?.obs ?? obs, ...(earlier ? { sameAs: earlier.profile } : {}) });
      if (!earlier) seen.set(served!.sha256, { profile, obs });
    } catch (e) {
      if (!(e instanceof UrlError)) throw e;
      rows.push({ profile, error: e.message });
    }
  }
  const ok = rows.filter((r): r is Extract<ProfileRow, { served: Served }> => "served" in r);
  const errors = rows.filter((r): r is Extract<ProfileRow, { error: string }> => "error" in r);
  // Nothing was read: a bad URL, a refused address or a 404 is a usage error, as before.
  if (!ok.length) throw new UrlError(errors[0]!.error);
  const reference = ok.find((r) => keeps(r.obs));
  const kept = ok.filter((r) => keeps(r.obs)).map((r) => r.profile);
  const lost = ok.filter((r) => !keeps(r.obs)).map((r) => r.profile);
  for (const r of rows) {
    if ("error" in r) {
      results.push({ url: p, profile: r.profile, accept: ACCEPT_PROFILES[r.profile], error: r.error });
      if (!values.json) io.stdout(`${p} (as ${r.profile})\n  error        ${r.error}\n\n`);
      continue;
    }
    const verdict = deriveVerdict(r.obs.verification);
    // Named by the host in the diagnosis: "cdn.example.com re-encoded the image and ...".
    const diagnosis = reference && !keeps(r.obs) ? diagnose(reference.obs, { ...r.obs, step: new URL(r.served.finalUrl).host }, [], {}) : undefined;
    const { size, ...served } = r.served;
    results.push({
      ...served,
      bytes: size,
      contentType: served.contentType ?? null,
      ...(r.sameAs ? { sameAs: r.sameAs } : {}),
      verdict,
      ...(diagnosis ? { comparedWith: reference!.profile, cause: diagnosis.cause } : {}),
      disclosure: classifyDisclosure(r.obs.verification),
      carrier: r.obs.carrier,
      verification: r.obs.verification,
    });
    if (values.json) continue;
    if (r.sameAs) {
      io.stdout(`${p} (as ${r.profile})\n  same file as ${r.sameAs}\n\n`);
      continue;
    }
    const [head, ...rest] = describeObservation(r.obs, verdict, policy).split("\n");
    const lines = [head, servedLine(r.served), ...rest];
    if (diagnosis) lines.push(`  compared     with what ${reference!.profile} gets: ${diagnosis.cause}, ${diagnosis.summary}`);
    io.stdout(lines.join("\n") + "\n\n");
  }
  if (!values.json && rows.length > 1) {
    const w = Math.max(...rows.map((r) => r.profile.length));
    io.stdout(`What each profile gets from ${p} (by Accept header)\n`);
    for (const r of rows) {
      if ("error" in r) {
        io.stdout(`  ${r.profile.padEnd(w)}  could not be checked\n`);
        continue;
      }
      const type = (r.served.contentType ?? "?").split(";")[0]!.trim();
      io.stdout(`  ${r.profile.padEnd(w)}  ${type.padEnd(11)} ${formatBytes(r.served.size).padStart(9)}  ${deriveVerdict(r.obs.verification)}${r.sameAs ? ` (same file as ${r.sameAs})` : ""}\n`);
    }
    if (kept.length && lost.length) io.stdout(`  The credential depends on the request: ${listOf(kept)} ${kept.length > 1 ? "get" : "gets"} it, ${listOf(lost)} ${lost.length > 1 ? "do" : "does"} not.\n`);
    if (errors.length) io.stdout(`  ${listOf(errors.map((r) => r.profile))} could not be checked; see above.\n`);
    io.stdout("\n");
  }
  return (kept.length > 0 && lost.length > 0) || errors.length > 0 || (values["require-credential"] === true && lost.length > 0);
}

async function cmdInspect(args: string[], io: Io): Promise<number> {
  const { values, positionals } = parseArgs({ args, allowPositionals: true, options: { ...TRUST_OPTIONS, "require-credential": { type: "boolean" } } });
  if (positionals.length === 0) return fail(io, "inspect needs at least one file or URL");
  const profiles = profilesFrom(values.as, Object.keys(ACCEPT_PROFILES));
  const { verifier, ...policy } = await verifierFor(values, io);
  const results: unknown[] = [];
  let failed = false;
  for (const p of positionals) {
    if (isUrl(p)) {
      if (await inspectUrl(p, profiles, values, io, verifier, policy, results)) failed = true;
      continue;
    }
    const { obs } = await readInput(p, io, verifier, "any", false);
    const verdict = deriveVerdict(obs.verification);
    const history = credentialHistory(obs.verification);
    results.push({ file: p, verdict, disclosure: classifyDisclosure(obs.verification), ...(history.length ? { history } : {}), ...(obs.pixels ? { pixels: obs.pixels } : {}), carrier: obs.carrier, verification: obs.verification });
    if (!values.json) io.stdout(describeObservation(obs, verdict, policy) + "\n\n");
  }
  if (values.json) io.stdout(JSON.stringify(results, null, 2) + "\n");
  return failed ? EXIT.failed : EXIT.ok;
}

async function cmdDiff(args: string[], io: Io): Promise<number> {
  const { values, positionals } = parseArgs({ args, allowPositionals: true, options: TRUST_OPTIONS });
  if (positionals.length !== 2) return fail(io, "diff needs exactly two files or URLs: <before> <after>");
  const profiles = profilesFrom(values.as, ["chrome"]);
  if (profiles.length !== 1) return fail(io, "diff reads a URL with one profile: --as any, chrome, firefox or safari");
  const { verifier } = await verifierFor(values, io);
  const [a, b] = positionals as [string, string];
  const read = (p: string) => readInput(p, io, verifier, profiles[0]!, values["allow-private"] === true);
  const { obs: before } = await read(a);
  const { obs: after, stream: afterStream, served: fetched } = await read(b);
  const verdicts = deriveVerdicts([before, after]);
  const d = diagnose(before, after, [], afterStream ? { stream: {} } : {});
  if (fetched && !values.json) io.stdout(`${b} as ${fetched.profile}: ${fetched.contentType ?? "no content type"}, ${formatBytes(fetched.size)}${redirected(fetched) ? `, from ${fetched.finalUrl}` : ""}\n`);
  if (values.json) {
    io.stdout(JSON.stringify({ before: { file: a, verdict: verdicts[0] }, after: { file: b, verdict: verdicts[1] }, diagnosis: d }, null, 2) + "\n");
  } else {
    io.stdout(`${a} (${verdicts[0]}) → ${b} (${verdicts[1]})\n`);
    io.stdout(`cause      ${d.cause} [${d.severity}]\n`);
    io.stdout(`what       ${d.summary}\n`);
    if (d.remediation) io.stdout(`fix        ${d.remediation}\n`);
    const facts = [
      d.essenceChanged === null ? null : `${essenceNoun(d)} ${d.essenceChanged ? "changed" : "unchanged"}`,
      d.trackChanges?.length ? `tracks: ${formatTrackChanges(d.trackChanges)}` : null,
      d.pixelsChanged == null ? null : `decoded pixels ${d.pixelsChanged ? "changed" : "identical"}`,
      d.profileChanged ? "colour profile changed" : null,
      d.storeChanged === null ? null : `manifest bytes ${d.storeChanged ? "changed" : "unchanged"}`,
      d.formatChanged ? `format ${d.formatChanged.from} → ${d.formatChanged.to}` : null,
    ].filter(Boolean);
    if (facts.length) io.stdout(`evidence   ${facts.join(", ")}\n`);
    if (d.structuralChanges.length) {
      io.stdout(
        `container  ${d.structuralChanges.map((c) => `${c.kind === "added" ? "+" : "-"}${c.id}${c.beforeCarrier ? " (before manifest)" : ""}`).join(", ")}\n`,
      );
    }
  }
  return d.severity === "error" ? EXIT.failed : EXIT.ok;
}

async function cmdFixtures(args: string[], io: Io): Promise<number> {
  const { values, positionals } = parseArgs({
    args,
    allowPositionals: true,
    options: { formats: { type: "string" }, cases: { type: "string" }, seed: { type: "string" }, "watermark-encoder": WATERMARK_OPTIONS["watermark-encoder"], "watermark-timeout": WATERMARK_OPTIONS["watermark-timeout"] },
  });
  const outDir = resolve(io.cwd, positionals[0] ?? "fixtures");
  const watermark = watermarkToolFrom(values);
  const formats = values.formats?.split(",").map((s) => s.trim()) as FixtureFormat[] | undefined;
  const cases = values.cases?.split(",").map((s) => s.trim()) as FixtureCase[] | undefined;
  const badF = formats?.filter((f) => !KNOWN_FORMATS.includes(f)) ?? [];
  const badC = cases?.filter((c) => !KNOWN_CASES.includes(c)) ?? [];
  if (badF.length) return fail(io, `unknown format: ${badF.join(", ")} (use ${KNOWN_FORMATS.join(", ")})`);
  if (badC.length) return fail(io, `unknown case: ${badC.join(", ")} (use ${KNOWN_CASES.join(", ")})`);
  const seed = values.seed ? Number(values.seed) : undefined;
  if (seed !== undefined && !Number.isInteger(seed)) return fail(io, "--seed must be an integer");
  const index = await generateFixtures({ outDir, ...(formats ? { formats } : {}), ...(cases ? { cases } : {}), ...(seed !== undefined ? { seed } : {}), ...(watermark ? { watermark } : {}) });
  io.stdout(`Wrote ${index.fixtures.length} fixtures to ${outDir}\n${index.warning}\n`);
  for (const s of index.skipped ?? []) io.stderr(`skipped the ${s.case} case${s.format ? ` for ${s.format}` : ""}: ${s.reason}\n`);
  return EXIT.ok;
}

async function cmdFingerprint(args: string[], io: Io): Promise<number> {
  const { values, positionals } = parseArgs({ args, allowPositionals: true, options: { json: { type: "boolean" } } });
  if (positionals.length === 0) return fail(io, "fingerprint needs at least one file");
  const out = [];
  for (const p of positionals) {
    const bytes = new Uint8Array(await readFile(resolve(io.cwd, p)));
    const fp = await fingerprint(bytes, sniffFormat(bytes));
    out.push({
      file: p,
      alg: "io.iscc.v0",
      codes: fp.codes,
      value: fp.base64,
      ...(fp.imageNote ? { imageNote: fp.imageNote } : {}),
      ...(fp.contentNote ? { contentNote: fp.contentNote, contentDetail: fp.contentDetail } : {}),
    });
    if (!values.json) {
      io.stdout(`${p}\n`);
      for (const c of fp.codes) io.stdout(`  ${c}\n`);
      if (fp.imageNote) io.stdout(`  note  no Image-Code: the image ${fp.imageNote === "undecodable" ? "could not be decoded here" : "is too flat to fingerprint"}\n`);
      if (fp.contentNote)
        io.stdout(`  note  no Audio-Code or Video-Code: ${fp.contentNote === "undecodable" ? "it could not be decoded here" : "nothing to fingerprint"} (${fp.contentDetail})\n`);
      io.stdout(`  value ${fp.base64}\n\n`);
    }
  }
  if (values.json) io.stdout(JSON.stringify(out, null, 2) + "\n");
  return EXIT.ok;
}

/** Loads a manifest index, as a usage error when the folder holds none. */
async function loadIndex(dir: string, io: Io): Promise<ManifestIndex> {
  let index: ManifestIndex;
  try {
    index = await ManifestIndex.load(dir);
  } catch (e) {
    throw new ConfigError((e as Error).message);
  }
  if (index.dropped) io.stderr(`${dir}: left out ${index.dropped} entr${index.dropped === 1 ? "y" : "ies"} that ${index.dropped === 1 ? "is" : "are"} not valid\n`);
  return index;
}

async function cmdIndex(args: string[], io: Io): Promise<number> {
  const { values, positionals } = parseArgs({ args, allowPositionals: true, options: { ...TRUST_OPTIONS, "no-compute": { type: "boolean" } } });
  if (positionals.length < 2) return fail(io, "index needs a folder and at least one file: index <dir> <file>...");
  const [dirArg, ...files] = positionals as [string, ...string[]];
  const dir = resolve(io.cwd, dirArg);
  const index = (await access(resolve(dir, "index.json")).then(() => true, () => false)) ? await loadIndex(dir, io) : ManifestIndex.create(dir);
  const { verifier } = await verifierFor(values, io);
  const before = index.entries.length;
  let failed = 0;
  for (const f of files) {
    const path = resolve(io.cwd, f);
    let r: Awaited<ReturnType<typeof indexAsset>>;
    try {
      const bytes = new Uint8Array(await readFile(path));
      const sidecar = await sidecarOf(path);
      r = await indexAsset(verifier, index, bytes, { name: f, compute: !values["no-compute"], ...(sidecar ? { manifest: new Uint8Array(await readFile(sidecar)) } : {}) });
    } catch (e) {
      // One unreadable file does not lose the others.
      failed++;
      io.stderr(`${f}: ${(e as Error).message}\n`);
      continue;
    }
    if ("skipped" in r) io.stderr(`${f}: skipped, ${r.skipped}\n`);
    else io.stdout(`${f}: ${r.added.map((e) => `${e.alg} (${e.source === "computed" ? "computed" : "from the manifest"})`).join(", ") || "no soft binding to index"}\n`);
  }
  await index.save();
  io.stdout(`${dir}: ${index.entries.length} entries (${index.entries.length - before} new)\n`);
  return failed ? EXIT.failed : EXIT.ok;
}

async function cmdLookup(args: string[], io: Io): Promise<number> {
  const { values, positionals } = parseArgs({
    args,
    allowPositionals: true,
    options: {
      ...TRUST_OPTIONS,
      index: { type: "string" },
      resolver: { type: "string", multiple: true },
      token: { type: "string" },
      "allow-private": { type: "boolean" },
      "watermark-decoder": WATERMARK_OPTIONS["watermark-decoder"],
      "watermark-timeout": WATERMARK_OPTIONS["watermark-timeout"],
    },
  });
  if (positionals.length === 0) return fail(io, "lookup needs at least one file");
  const decoder = watermarkToolFrom(values);
  if (!values.index && !values.resolver?.length) return fail(io, "lookup needs --index <dir> or --resolver <url>");
  for (const u of values.resolver ?? []) {
    let url: URL;
    try {
      url = new URL(u);
    } catch {
      return fail(io, `--resolver is not a URL: ${u}`);
    }
    if (url.protocol !== "https:" && !(url.protocol === "http:" && values["allow-private"])) return fail(io, `--resolver must be https (plain http only for a local test server, with --allow-private): ${u}`);
  }
  const { verifier } = await verifierFor(values, io);
  const index = values.index ? await loadIndex(resolve(io.cwd, values.index), io) : undefined;
  const token = values.token ?? process.env.PROVENANCEPATH_RESOLVER_TOKEN;
  const results: Array<{ file: string } & RecoveryResult> = [];
  let found = 0;
  for (const p of positionals) {
    const bytes = new Uint8Array(await readFile(resolve(io.cwd, p)));
    // A decoder that fails is reported with the file, and the lookup goes on by fingerprint.
    let watermark: Awaited<ReturnType<WatermarkTool["decodeFile"]>> | undefined;
    let watermarkError: string | undefined;
    if (decoder) {
      try {
        watermark = await decoder.decodeFile(resolve(io.cwd, p));
      } catch (e) {
        if (!(e instanceof WatermarkError)) throw e;
        watermarkError = e.message;
      }
    }
    const r = await recoverManifest(verifier, bytes, {
      ...(watermark ? { watermark } : {}),
      ...(index ? { index } : {}),
      ...(values.resolver?.length ? { resolvers: values.resolver } : {}),
      resolverOptions: { ...(token ? { token } : {}), ...(values["allow-private"] ? { allowPrivateNetworks: true, allowLoopbackHttp: true } : {}) },
    });
    if (watermarkError) r.problems.unshift({ source: "watermark decoder", detail: watermarkError });
    // Found means checked here: a score that only the service vouches for does not count.
    if (r.candidates.some((c) => c.signatureValid && !c.problem && c.scoreFrom !== "service")) found++;
    results.push({ file: p, ...r });
    if (!values.json) io.stdout(describeRecovery(p, r) + "\n\n");
  }
  if (values.json) io.stdout(JSON.stringify(results, null, 2) + "\n");
  return found === positionals.length ? EXIT.ok : EXIT.failed;
}

/** What a lookup found, for people. */
function describeRecovery(file: string, r: RecoveryResult): string {
  const ways = r.watermark?.found ? "by fingerprint or watermark" : "by fingerprint";
  const lines = [`${file}: ${r.candidates.length ? `${r.candidates.length} manifest${r.candidates.length === 1 ? "" : "s"} found ${ways}` : `no manifest found ${ways}`}`];
  if (r.watermark) {
    lines.push(
      `  watermark  ${r.watermark.found ? `${r.watermark.alg} ${r.watermark.value}${r.watermark.confidence !== undefined ? ` (confidence ${r.watermark.confidence})` : ""}` : `none found (${r.watermark.alg})`}`,
    );
  }
  for (const c of r.candidates) {
    const by = c.foundBy?.length ? ` by ${c.foundBy.join(" and ")}` : "";
    lines.push(
      `  ${c.manifestId}  score ${c.similarityScore}${c.scoreFrom === "service" ? " (as the service claims; the manifest has no fingerprint to check it against)" : c.scoreFrom === "watermark" ? " (the manifest records the watermark this file decodes to)" : ""}, from ${c.from}${by}`,
    );
    if (c.problem) {
      lines.push(`    ${c.problem}`);
      continue;
    }
    const m = c.result?.activeManifest;
    if (m?.signer?.commonName) lines.push(`    signer     ${m.signer.commonName} (${c.signerTrust === "trusted" ? "trusted" : c.signerTrust === "untrusted" ? "not trusted" : "trust not checked; add --trust"})`);
    lines.push(`    signature  ${c.signatureValid ? "valid" : "does not validate"}`);
    lines.push(
      `    binding    ${
        c.bindingMatches
          ? "matches this exact file"
          : c.scoreFrom === "service"
            ? "does not match this file, and the manifest has no fingerprint, so whether this file came from it can't be checked here"
            : "does not match this file: it describes the file as it was signed, and this copy has changed since"
      }`,
    );
    const src = (m?.actions ?? []).map((a) => a.digitalSourceType?.slice(a.digitalSourceType.lastIndexOf("/") + 1)).filter(Boolean);
    if (src.length) lines.push(`    source     ${[...new Set(src)].join(", ")}`);
  }
  for (const p of r.problems) lines.push(`  ! ${p.source}: ${p.detail}`);
  if (r.candidates.length) {
    lines.push(
      r.candidates.some((c) => c.foundBy?.includes("watermark"))
        ? "  A match means the content looks the same or carries the same watermark (decoders have false positives), not that this file came from it: read each manifest as a lead."
        : "  A match means the content looks the same, not that this file came from it: read each manifest as a lead.",
    );
  }
  return lines.join("\n");
}

async function cmdResolver(args: string[], io: Io): Promise<number> {
  const { values, positionals } = parseArgs({
    args,
    allowPositionals: true,
    options: { port: { type: "string" }, host: { type: "string" }, token: { type: "string" } },
  });
  if (positionals.length !== 1) return fail(io, "resolver needs one manifest index folder");
  const port = values.port === undefined ? 8787 : /^\d+$/.test(values.port) ? Number(values.port) : NaN;
  if (!Number.isInteger(port) || port < 0 || port > 65535) return fail(io, "--port must be a port number");
  const index = await loadIndex(resolve(io.cwd, positionals[0]!), io);
  const token = values.token ?? process.env.PROVENANCEPATH_RESOLVER_TOKEN;
  const loopback = ["127.0.0.1", "::1", "localhost"].includes(values.host ?? "127.0.0.1");
  if (!loopback && !token) io.stderr("provenancepath: warning: serving beyond this machine with no token; anyone who can reach it can read the manifests (set --token or PROVENANCEPATH_RESOLVER_TOKEN)\n");
  const server = createResolutionServer(index, token ? { token } : {});
  const host = values.host ?? "127.0.0.1";
  await new Promise<void>((ok, err) => {
    server.once("error", err);
    server.listen(port, host, () => ok());
  });
  const addr = server.address();
  const at = typeof addr === "object" && addr ? `http://${host.includes(":") ? `[${host}]` : host}:${addr.port}` : String(addr);
  io.stdout(`Soft Binding Resolution API for ${index.entries.length} entries at ${at}${token ? " (bearer token required)" : ""}. Ctrl-C stops it.\n`);
  await new Promise<void>((done) => {
    const stop = () => {
      server.close(() => done());
      server.closeAllConnections();
    };
    process.once("SIGINT", stop);
    process.once("SIGTERM", stop);
  });
  return EXIT.ok;
}

async function cmdCompat(args: string[], io: Io): Promise<number> {
  const { values } = parseArgs({
    args,
    options: { tools: { type: "string" }, formats: { type: "string" }, json: { type: "string" }, markdown: { type: "string" } },
  });
  const ids = COMPAT_TOOLS.map((t) => t.id);
  const tools = values.tools?.split(",").map((s) => s.trim());
  const badT = tools?.filter((t) => !ids.includes(t)) ?? [];
  if (badT.length) return fail(io, `unknown tool: ${badT.join(", ")} (use ${ids.join(", ")})`);
  const formats = values.formats?.split(",").map((s) => s.trim()) as FixtureFormat[] | undefined;
  const badF = formats?.filter((f) => !KNOWN_FORMATS.includes(f)) ?? [];
  if (badF.length) return fail(io, `unknown format: ${badF.join(", ")} (use ${KNOWN_FORMATS.join(", ")})`);
  const report = await runCompat({ ...(tools ? { tools } : {}), ...(formats ? { formats } : {}) });
  io.stdout(renderCompatTerminal(report));
  for (const [file, body] of [
    [values.json, JSON.stringify(report, null, 2) + "\n"],
    [values.markdown, renderCompatMarkdown(report)],
  ] as const) {
    if (!file) continue;
    const target = resolve(io.cwd, file);
    await mkdir(dirname(target), { recursive: true });
    await writeFile(target, body);
  }
  return EXIT.ok;
}

async function cmdTrustLists(args: string[], io: Io): Promise<number> {
  const { values, positionals } = parseArgs({ args, allowPositionals: true, options: { update: { type: "boolean" } } });
  if (positionals.length > 1) return fail(io, "trust-lists takes at most one folder");
  const lists = await c2paTrustLists({ refresh: values.update === true });
  if (lists.stale) io.stderr(`Could not refresh the lists, so these are from ${lists.fetchedAt.toISOString().slice(0, 10)}: ${lists.stale}\n`);
  if (lists.notSaved) io.stderr(`Downloaded the lists, but could not save them in the cache: ${lists.notSaved}\n`);
  const when = lists.fetchedAt.toISOString().slice(0, 10);
  io.stdout(`${lists.downloaded ? "Downloaded" : "Using"} the C2PA trust lists from ${when}, cached in ${lists.dir}:\n`);
  for (const l of TRUST_LISTS) io.stdout(`  ${l.file.padEnd(24)} ${l.source}\n`);
  if (!positionals[0]) {
    io.stdout(`Use them with --c2pa-trust, for example: provenancepath inspect photo.jpg --c2pa-trust\n`);
    return EXIT.ok;
  }
  const target = resolve(io.cwd, positionals[0]);
  await mkdir(target, { recursive: true });
  for (const l of TRUST_LISTS) await writeFile(resolve(target, l.file), lists.texts[l.file]!);
  // Paths in a config are relative to the config file; these assume it sits in this folder.
  // JSON quoting is valid YAML, so a folder name with spaces, "#" or ": " stays one value.
  const rel = relative(io.cwd, target).split(sep).join("/") || ".";
  const path = (f: string) => JSON.stringify(`${rel}/${f}`);
  io.stdout(
    `Copied them to ${target}. A provenancepath.yml in ${io.cwd} uses them with:\n` +
      `trust:\n` +
      `  anchors: [${path("C2PA-TRUST-LIST.pem")}, ${path("verify-anchors.pem")}]\n` +
      `  allowedList: ${path("verify-allowed.pem")}\n` +
      `  timestampAnchors: ${path("C2PA-TSA-TRUST-LIST.pem")}\n` +
      `Paths in a config are relative to the config file. Run this again now and then: the lists change as the C2PA adds members.\n`,
  );
  return EXIT.ok;
}

async function cmdInit(args: string[], io: Io): Promise<number> {
  const { values, positionals } = parseArgs({
    args,
    allowPositionals: true,
    options: { template: { type: "string", short: "t", default: DEFAULT_TEMPLATE }, list: { type: "boolean" } },
  });
  if (values.list) {
    const width = Math.max(...TEMPLATES.map((t) => t.name.length));
    io.stdout(TEMPLATES.map((t) => `${t.name.padEnd(width)}  ${t.summary}\n`).join(""));
    return EXIT.ok;
  }
  if (positionals.length > 1) return fail(io, "init takes at most one file");
  const chosen = template(values.template);
  if (!chosen) return fail(io, `unknown template "${values.template}"; choose one of: ${TEMPLATES.map((t) => t.name).join(", ")}`);
  const target = resolve(io.cwd, positionals[0] ?? "provenancepath.yml");
  const exists = await access(target).then(() => true, () => false);
  if (exists) return fail(io, `${target} already exists`);
  await writeFile(target, chosen.body);
  const edits = chosen.body.includes("# CHANGE:") ? ` Edit the lines marked CHANGE first.` : "";
  // Run through npx, the bare command is not on PATH, so the next step says npx too.
  const next = process.env.npm_command === "exec" ? chosen.next.replace(/\bprovenancepath\b/g, `npx provenancepath@${TOOL.version}`) : chosen.next;
  io.stdout(`Wrote ${target} (${chosen.name} template).${edits}\nNext: ${next}\n`);
  return EXIT.ok;
}

async function cmdTest(args: string[], io: Io): Promise<number> {
  const { values } = parseArgs({
    args,
    options: {
      config: { type: "string", short: "c", default: "provenancepath.yml" },
      report: { type: "string", multiple: true },
      reporter: { type: "string", default: "terminal" },
      artifacts: { type: "string" },
      pipeline: { type: "string", multiple: true },
      concurrency: { type: "string" },
      "no-color": { type: "boolean" },
      baseline: { type: "string" },
      "update-baseline": { type: "boolean" },
      "strict-baseline": { type: "boolean" },
      "watermark-decoder": WATERMARK_OPTIONS["watermark-decoder"],
      "watermark-timeout": WATERMARK_OPTIONS["watermark-timeout"],
    },
  });
  const watermarkFlag = watermarkToolFrom(values);
  if (values["update-baseline"] && !values.baseline) return fail(io, "--update-baseline needs --baseline <file>");
  if (values["strict-baseline"] && !values.baseline) return fail(io, "--strict-baseline needs --baseline <file>");
  if (values["strict-baseline"] && values["update-baseline"]) return fail(io, "use --update-baseline or --strict-baseline, not both");
  if (!REPORTERS.includes(values.reporter as ReporterName)) return fail(io, `unknown reporter "${values.reporter}" (use ${REPORTERS.join(", ")})`);
  const outputs: Array<{ kind: ReporterName; file: string }> = [];
  for (const r of values.report ?? []) {
    const eq = r.indexOf("=");
    const kind = r.slice(0, eq) as ReporterName;
    const file = r.slice(eq + 1);
    if (eq < 1 || !file || !REPORTERS.includes(kind)) return fail(io, `--report wants <kind>=<file> with kind one of ${REPORTERS.join(", ")}; got "${r}"`);
    outputs.push({ kind, file: resolve(io.cwd, file) });
  }
  const concurrency = values.concurrency ? Number(values.concurrency) : undefined;
  if (concurrency !== undefined && !(Number.isInteger(concurrency) && concurrency > 0)) return fail(io, "--concurrency must be a positive integer");

  let loaded;
  try {
    loaded = await loadConfig(resolve(io.cwd, values.config));
  } catch (e) {
    if (e instanceof ConfigError) return fail(io, e.message);
    if (e instanceof StreamError) return fail(io, `cannot read the stream: ${e.message}`);
    throw e;
  }
  let report: import("@provenancepath/runner").RunReport;
  try {
    report = await run(loaded, {
      ...(values.artifacts ? { artifactsDir: resolve(io.cwd, values.artifacts) } : {}),
      ...(values.pipeline ? { pipelines: values.pipeline } : {}),
      ...(concurrency ? { concurrency } : {}),
      ...(watermarkFlag ? { watermark: watermarkFlag } : {}),
    });
  } catch (e) {
    return fail(io, (e as Error).message);
  }
  let exit: number = report.summary.failed || report.summary.errored ? EXIT.failed : EXIT.ok;
  if (values.baseline) {
    const path = resolve(io.cwd, values.baseline);
    if (values["update-baseline"]) {
      if (report.summary.errored) {
        // An errored step (a service that was down, a tool that crashed) must not become the expected result.
        io.stdout(render(values.reporter as ReporterName, report, { color: io.color && !values["no-color"] }));
        io.stderr(`provenancepath: ${report.summary.errored} case(s) errored, so the baseline was not written. Fix the errors and run again.\n`);
        return EXIT.failed;
      }
      await mkdir(dirname(path), { recursive: true });
      await writeBaseline(path, report);
      io.stderr(`provenancepath: wrote baseline with ${report.cases.length} cases to ${path}\n`);
      exit = EXIT.ok;
    } else {
      let baseline;
      try {
        baseline = await readBaseline(path);
      } catch (e) {
        return fail(io, `cannot read baseline ${path}: ${(e as Error).message}. Create it with --update-baseline.`);
      }
      report = { ...report, baseline: { path: values.baseline, ...compareBaseline(report, baseline) } };
      const b = report.baseline!;
      exit = (values["strict-baseline"] ? strictDifferences(b) : b.regressions.length) ? EXIT.failed : EXIT.ok;
    }
  }
  io.stdout(render(values.reporter as ReporterName, report, { color: io.color && !values["no-color"] }));
  for (const o of outputs) {
    await mkdir(dirname(o.file), { recursive: true });
    await writeFile(o.file, render(o.kind, report));
  }
  return exit;
}

export async function main(argv: string[], io: Io): Promise<number> {
  const [cmd, ...rest] = argv;
  try {
    switch (cmd) {
      case "test":
        return await cmdTest(rest, io);
      case "inspect":
        return await cmdInspect(rest, io);
      case "diff":
        return await cmdDiff(rest, io);
      case "fixtures":
        return await cmdFixtures(rest, io);
      case "init":
        return await cmdInit(rest, io);
      case "compat":
        return await cmdCompat(rest, io);
      case "trust-lists":
        return await cmdTrustLists(rest, io);
      case "fingerprint":
        return await cmdFingerprint(rest, io);
      case "index":
        return await cmdIndex(rest, io);
      case "lookup":
        return await cmdLookup(rest, io);
      case "resolver":
        return await cmdResolver(rest, io);
      case "--version":
      case "-v":
        io.stdout(`${TOOL.version}\n`);
        return EXIT.ok;
      case undefined:
      case "--help":
      case "-h":
      case "help":
        io.stdout(HELP);
        return cmd === undefined ? EXIT.usage : EXIT.ok;
      default:
        return fail(io, `unknown command "${cmd}"\n\n${HELP}`);
    }
  } catch (e) {
    const err = e as NodeJS.ErrnoException;
    if (err.code === "ERR_PARSE_ARGS_UNKNOWN_OPTION" || err.code === "ERR_PARSE_ARGS_INVALID_OPTION_VALUE" || err.code === "ERR_PARSE_ARGS_UNEXPECTED_POSITIONAL") {
      return fail(io, err.message);
    }
    if (err.code === "ENOENT") return fail(io, err.message);
    if (e instanceof ConfigError) return fail(io, e.message);
    if (e instanceof StreamError) return fail(io, `cannot read the stream: ${e.message}`);
    if (e instanceof UrlError) return fail(io, e.message);
    if (e instanceof TrustListError) return fail(io, e.message);
    if (e instanceof WatermarkError) return fail(io, e.message);
    throw e;
  }
}
