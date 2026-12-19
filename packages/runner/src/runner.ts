import { createHash } from "node:crypto";
import { mkdir, readdir, readFile, stat, writeFile } from "node:fs/promises";
import { glob } from "node:fs/promises";
import { availableParallelism } from "node:os";
import { basename, dirname, isAbsolute, join, relative, resolve } from "node:path";
import {
  type Diagnosis,
  type EngineInfo,
  type MediaFormat,
  type Observation,
  type Verdict,
  type Verifier,
  type VerifyOptions,
  checkLineage,
  classifyDisclosure,
  deriveVerdicts,
  diagnose,
  sniffFormat,
} from "@provenancepath/core";
import { inspect } from "@provenancepath/forensics";
import { createRequire } from "node:module";
import { C2paVerifier, type RemoteManifestOptions } from "@provenancepath/verifier-c2pa";
import type { PemSigner } from "@provenancepath/fixtures";
import { type Adapter, type AdapterContext, MAX_OUTPUT_BYTES, StepError, createAdapter } from "./adapters.js";
import { reassemble } from "./stream.js";
import { ConfigError, type Expectation, type LoadedConfig, type PipelineConfig } from "./config.js";
import { evaluateExpectations } from "./expect.js";
import { pixelFingerprint } from "./pixels.js";
import { ISCC_ALG, type WatermarkTool, fingerprint, softBindingCheck } from "@provenancepath/softbinding";
import { checkWatermark, recordedWatermarks, watermarkToolFor } from "./watermark.js";
import type { CaseResult, ExpectationResult, RunReport, StepRecord, TrustSource } from "./report.js";

/** The version comes from this package's own package.json, so it can't drift from what was published. */
export const TOOL = { name: "provenancepath", version: (createRequire(import.meta.url)("../package.json") as { version: string }).version } as const;

/** Verdicts that mean "a valid credential is attached". */
export const CREDENTIALED: Verdict[] = ["verified", "untrusted", "re-signed"];

export interface ResolvedInput {
  /** Stable id used in reports, e.g. "jpeg-captured" or "photos/cat.jpg". */
  id: string;
  path: string;
  /** A detached manifest for the input: a sidecar .c2pa file next to it. */
  manifest?: string;
  /** Fixture metadata when the input came from a fixture index. */
  fixture?: { case: string; expectedVerdict: Verdict };
}

export interface RunOptions {
  /** Credentials for resign steps. Defaults to the config's, then the fixtures' test signer. */
  signer?: PemSigner;
  /** Write every step's output here, as <pipeline>/<input>/<n>-<step>.<ext>. */
  artifactsDir?: string;
  concurrency?: number;
  /** Override the verifier (tests, other engines). */
  verifier?: Verifier;
  /** Only run pipelines with these names. */
  pipelines?: string[];
  onCase?: (result: CaseResult) => void;
  signal?: AbortSignal;
  /** The watermark decoder for `watermark` checks. Defaults to the config's `watermark`. */
  watermark?: WatermarkTool;
}

interface FixtureIndexFile {
  schema: string;
  trustAnchors?: string;
  testSigner?: { chain: string; key: string };
  /** URL prefixes of the fixtures' remote manifests, mapped to folders relative to the index. */
  remoteManifests?: Record<string, string>;
  fixtures: Array<{ id: string; format: string; case: string; file: string; manifest?: string; expected: { verdict: Verdict } }>;
}

async function readFixtureIndex(dir: string): Promise<FixtureIndexFile> {
  const path = join(dir, "index.json");
  let index: FixtureIndexFile;
  try {
    index = JSON.parse(await readFile(path, "utf8")) as FixtureIndexFile;
  } catch (e) {
    throw new Error(`Cannot read fixture index ${path}: ${(e as Error).message}. Run \`provenancepath fixtures ${relative(process.cwd(), dir) || "."}\` first.`);
  }
  if (index.schema !== "provenancepath.fixtures/v1" || !Array.isArray(index.fixtures)) {
    throw new Error(`${path} is not a ProvenancePath fixture index`);
  }
  return index;
}

/** Turns the config's inputs into a de-duplicated list of files. */
export async function resolveInputs(loaded: LoadedConfig): Promise<ResolvedInput[]> {
  const out: ResolvedInput[] = [];
  const seen = new Set<string>();
  const add = (input: ResolvedInput) => {
    if (seen.has(input.path)) return;
    seen.add(input.path);
    out.push(input);
  };
  for (const input of loaded.config.inputs) {
    if ("fixtures" in input) {
      const dir = resolve(loaded.baseDir, input.fixtures);
      const index = await readFixtureIndex(dir);
      for (const f of index.fixtures) {
        if (input.cases && !input.cases.includes(f.case)) continue;
        if (input.formats && !input.formats.includes(f.format as "jpeg")) continue;
        add({ id: f.id, path: join(dir, f.file), ...(f.manifest && f.case === "sidecar" ? { manifest: join(dir, f.manifest) } : {}), fixture: { case: f.case, expectedVerdict: f.expected.verdict } });
      }
    } else {
      for (const pattern of input.files) {
        const abs = resolve(loaded.baseDir, pattern);
        const literal = await stat(abs).then((s) => s.isFile(), () => false);
        const matches: string[] = [];
        if (literal) matches.push(abs);
        // A .c2pa file a pattern matches is a manifest, read as the sidecar of the file it sits next to.
        else for await (const m of glob(pattern, { cwd: loaded.baseDir })) if (!/\.c2pa$/i.test(m)) matches.push(resolve(loaded.baseDir, m));
        if (matches.length === 0) throw new Error(`No files match "${pattern}"`);
        for (const m of matches.sort()) {
          if (!(await stat(m)).isFile()) continue;
          // Files outside the config's folder are named by file name, not by a ../ path.
          const rel = relative(loaded.baseDir, m).split("\\").join("/");
          const manifest = await sidecarOf(m);
          add({ id: rel, path: m, ...(manifest ? { manifest } : {}) });
        }
      }
    }
  }
  if (out.length === 0) throw new Error("The config's inputs matched no files");
  // Files outside the config's folder are named by file name instead of a ../ path,
  // when no other input has, or would get, that name.
  const outside = (id: string) => id.startsWith("../") || isAbsolute(id);
  const count = new Map<string, number>();
  for (const i of out) {
    const name = outside(i.id) ? basename(i.path) : i.id;
    count.set(name, (count.get(name) ?? 0) + 1);
  }
  for (const i of out) if (outside(i.id) && count.get(basename(i.path)) === 1) i.id = basename(i.path);
  return out;
}

/**
 * A sidecar manifest next to a file: photo.jpg.c2pa, or photo.c2pa (as
 * c2patool writes it) when photo.jpg is the only file named photo.* there, so
 * a converted photo.png is never checked against the JPEG's manifest. A .c2pa
 * file is not itself an input.
 */
export async function sidecarOf(path: string): Promise<string | undefined> {
  if (/\.c2pa$/i.test(path) || isPlaylist(path)) return undefined;
  const isFile = (p: string) => stat(p).then((s) => s.isFile(), () => false);
  if (await isFile(`${path}.c2pa`)) return `${path}.c2pa`;
  const dir = dirname(path);
  const name = basename(path);
  const dot = name.lastIndexOf(".");
  if (dot <= 0) return undefined;
  const stem = name.slice(0, dot);
  const sidecar = join(dir, `${stem}.c2pa`);
  if (!(await isFile(sidecar))) return undefined;
  const siblings = (await readdir(dir).catch(() => [] as string[])).filter(
    (f) => f !== `${stem}.c2pa` && !/\.c2pa$/i.test(f) && f.startsWith(`${stem}.`) && !f.slice(stem.length + 1).includes("."),
  );
  return siblings.length === 1 && siblings[0] === name ? sidecar : undefined;
}

/**
 * Where remote manifests are found: the config's folders and fetching, and
 * every fixture folder's own remote manifests.
 */
export async function resolveRemoteManifests(loaded: LoadedConfig): Promise<RemoteManifestOptions | undefined> {
  const r = loaded.config.remoteManifests;
  const directories: Record<string, string> = {};
  for (const [prefix, folder] of Object.entries(r?.directories ?? {})) directories[prefix] = resolve(loaded.baseDir, folder);
  for (const input of loaded.config.inputs) {
    if (!("fixtures" in input)) continue;
    const dir = resolve(loaded.baseDir, input.fixtures);
    const index = await readFixtureIndex(dir);
    for (const [prefix, folder] of Object.entries(index.remoteManifests ?? {})) {
      const path = resolve(dir, folder);
      if (directories[prefix] && directories[prefix] !== path) {
        throw new Error(`Two folders hold the remote manifests for ${prefix}: ${directories[prefix]} and ${path}. Make the fixtures again so each folder has its own address.`);
      }
      directories[prefix] = path;
    }
  }
  const fetch = r?.fetch;
  if (!Object.keys(directories).length && !fetch) return undefined;
  return { ...(Object.keys(directories).length ? { directories } : {}), ...(fetch ? { fetch } : {}) };
}

/** Signer for resign steps: the step's own, else the fixtures' test signer. Read once per run. */
async function resolveSigner(loaded: LoadedConfig, step: Extract<PipelineConfig["steps"][number], { use: "resign" }>): Promise<PemSigner | undefined> {
  if (step.with.signer) {
    return {
      certChainPem: await readFile(resolve(loaded.baseDir, step.with.signer.chain), "utf8"),
      privateKeyPem: await readFile(resolve(loaded.baseDir, step.with.signer.key), "utf8"),
    };
  }
  const fx = loaded.config.inputs.find((i): i is Extract<typeof i, { fixtures: string }> => "fixtures" in i);
  if (!fx) return undefined;
  const dir = resolve(loaded.baseDir, fx.fixtures);
  const index = await readFixtureIndex(dir);
  if (!index.testSigner) return undefined;
  return {
    certChainPem: await readFile(join(dir, index.testSigner.chain), "utf8"),
    privateKeyPem: await readFile(join(dir, index.testSigner.key), "utf8"),
  };
}

const list = (v: string | string[] | undefined): string[] => (v === undefined ? [] : Array.isArray(v) ? v : [v]);

/**
 * Trust anchors come from the config and from the fixture index. Both are used
 * when both exist, so one run can check real files against the C2PA trust list
 * and generated fixtures against their throwaway test CA.
 */
export async function resolveTrust(loaded: LoadedConfig): Promise<{ anchors?: string; allowedList?: string; timestampAnchors?: string; source: TrustSource }> {
  const t = loaded.config.trust;
  const read = async (paths: string[]) => Promise.all(paths.map((p) => readFile(resolve(loaded.baseDir, p), "utf8")));
  const anchorPaths = list(t?.anchors);
  const allowedPaths = list(t?.allowedList);
  const tsaPaths = list(t?.timestampAnchors);
  const anchors = await read(anchorPaths);
  const allowed = await read(allowedPaths);
  const tsa = await read(tsaPaths);
  let fixtureAnchors: string | undefined;
  const fx = loaded.config.inputs.find((i): i is Extract<typeof i, { fixtures: string }> => "fixtures" in i);
  if (fx) {
    const dir = resolve(loaded.baseDir, fx.fixtures);
    const index = await readFixtureIndex(dir);
    if (index.trustAnchors) {
      anchors.push(await readFile(join(dir, index.trustAnchors), "utf8"));
      fixtureAnchors = join(fx.fixtures, index.trustAnchors);
    }
  }
  const joined = {
    ...(anchors.length ? { anchors: anchors.join("\n") } : {}),
    ...(allowed.length ? { allowedList: allowed.join("\n") } : {}),
    ...(tsa.length ? { timestampAnchors: tsa.join("\n") } : {}),
  };
  if (anchorPaths.length || allowedPaths.length) {
    return {
      ...joined,
      source: {
        kind: "config",
        ...(anchorPaths.length ? { anchors: anchorPaths } : {}),
        ...(allowedPaths.length ? { allowedList: allowedPaths } : {}),
        ...(tsaPaths.length ? { timestampAnchors: tsaPaths } : {}),
        ...(fixtureAnchors ? { fixtureAnchors } : {}),
      },
    };
  }
  if (fixtureAnchors) return { ...joined, source: { kind: "fixtures-test-ca", anchors: fixtureAnchors } };
  return { source: { kind: "none" } };
}

/** Whether a path names an HLS playlist (.m3u8) or a DASH manifest (.mpd). */
export const isPlaylist = (path: string): boolean => /\.(m3u8|mpd)$/i.test(path);

/**
 * Read an input. A file is read as is. An HLS playlist or DASH manifest is read
 * as the stream a player would fetch: its init segment and media segments,
 * joined as one fragmented MP4 and also kept apart, so a stream signed segment
 * by segment can be verified segment by segment. Only the playlist's own
 * folder is read, and only complete (VOD) playlists.
 */
export async function readAsset(path: string, options: { rendition?: string | number; signal?: AbortSignal } = {}): Promise<{ bytes: Uint8Array; stream?: { init: Uint8Array; segments: Uint8Array[] }; details?: Record<string, string | number> }> {
  if (!isPlaylist(path)) return { bytes: new Uint8Array(await readFile(path)) };
  const r = await reassemble(dirname(path), basename(path), { maxBytes: MAX_OUTPUT_BYTES, ...options });
  return { bytes: r.bytes, stream: { init: r.init, segments: r.segments }, details: r.details };
}

/**
 * Inspect and verify one asset. A stream read back from a packager also passes
 * its init and media segments, so a stream signed segment by segment is
 * checked segment by segment.
 */
export async function observe(
  step: string,
  bytes: Uint8Array,
  verifier: Verifier,
  stream?: { init: Uint8Array; segments: Uint8Array[] },
  options: VerifyOptions = {},
): Promise<Observation> {
  const format: MediaFormat = sniffFormat(bytes);
  const carrier = inspect(bytes);
  const verifying = stream && verifier.verifyStream ? verifier.verifyStream({ bytes, ...stream }) : verifier.verify(bytes, format, options);
  const [verification, pixels] = await Promise.all([verifying, pixelFingerprint(bytes, format)]);
  return { step, carrier, verification, ...(pixels ? { pixels } : {}) };
}

const EXT: Record<MediaFormat, string> = { jpeg: "jpg", png: "png", webp: "webp", avif: "avif", heic: "heic", gif: "gif", tiff: "tif", svg: "svg", mp4: "mp4", mov: "mov", m4a: "m4a", mp3: "mp3", wav: "wav", flac: "flac", unknown: "bin" };
const safe = (s: string) => s.replace(/[^\w.-]+/g, "_").replace(/^\.+/, "_");
/** A folder name for an input: readable, and unique even when two ids sanitize to the same string. */
const folderFor = (id: string) => (safe(id) === id ? id : `${safe(id)}-${createHash("sha256").update(id).digest("hex").slice(0, 8)}`);

/** Runs one input through one pipeline and checks the pipeline's expectations. */
export async function runCase(
  input: ResolvedInput,
  pipeline: PipelineConfig,
  verifier: Verifier,
  options: Pick<RunOptions, "artifactsDir" | "signal" | "watermark"> & { adapterContexts?: ReadonlyMap<string, AdapterContext> } = {},
): Promise<CaseResult> {
  const started = performance.now();
  const id = `${pipeline.name}/${input.id}`;
  const asset = await readAsset(input.path, options.signal ? { signal: options.signal } : {});
  const bytes = asset.bytes;
  // A sidecar belongs to the file next to it: it is offered for the original, and for any later output that is the very same file.
  const sidecar = input.manifest && !asset.stream ? { bytes: new Uint8Array(await readFile(input.manifest)), source: "sidecar" as const } : undefined;
  const sidecarFor = (b: Uint8Array): VerifyOptions => (sidecar && Buffer.from(b).equals(Buffer.from(bytes)) ? { manifest: sidecar } : {});
  const original = await observe("original", bytes, verifier, asset.stream, sidecarFor(bytes));
  const observations: Observation[] = [original];
  const steps: StepRecord[] = [];
  // The input's ISCC soft binding, if its manifest has one: each output is scored against it.
  const binding = original.verification.activeManifest?.softBindings?.find((b) => b.alg === ISCC_ALG && b.valueKind === "bytes" && !b.problem);
  const bindingBytes = binding ? Uint8Array.from(Buffer.from(binding.value, "base64")) : undefined;
  // The input's watermarks, decoded only when an expectation asks about them (a decoder can be slow).
  const watermarks = pipeline.expect.some((e) => e.watermark !== undefined) ? recordedWatermarks(original) : [];
  const originalWatermark = watermarks.length && !asset.stream ? await checkWatermark(options.watermark, bytes, original.carrier.format, watermarks, options.signal) : undefined;
  let current: Uint8Array = bytes;
  let currentStream = asset.stream;
  const history = new Map<string, Uint8Array>([["original", bytes]]);
  // How each earlier asset was verified, so a resign step can find a parent's detached manifest.
  const verifyOptionsOf = new Map<string, VerifyOptions>([["original", sidecarFor(bytes)]]);
  const detachedManifest = async (name: string): Promise<Uint8Array | undefined> => {
    const b = history.get(name);
    return b && verifier.detachedManifest ? verifier.detachedManifest(b, sniffFormat(b), verifyOptionsOf.get(name)) : undefined;
  };
  let error: string | undefined;
  const artifactDir = options.artifactsDir ? join(options.artifactsDir, safe(pipeline.name), folderFor(input.id)) : undefined;
  if (artifactDir) {
    await mkdir(artifactDir, { recursive: true });
    await writeFile(join(artifactDir, `0-original.${EXT[original.carrier.format]}`), bytes);
  }

  for (const [i, stepConfig] of pipeline.steps.entries()) {
    const adapter: Adapter = createAdapter(stepConfig, options.adapterContexts?.get(stepConfig.name));
    const t0 = performance.now();
    const record: StepRecord = { step: stepConfig.name, adapter: adapter.kind, durationMs: 0 };
    try {
      options.signal?.throwIfAborted();
      const out = await adapter.run({ bytes: current, format: sniffFormat(current), history, detachedManifest }, options.signal);
      record.durationMs = Math.round(performance.now() - t0);
      if (out.details) record.details = out.details;
      // The copy step hands on a stream as a stream. Any other step that writes one file, even
      // the joined segments byte for byte, makes a file, which is verified as a file.
      const stream = out.stream ?? (adapter.kind === "copy" && currentStream && Buffer.from(out.bytes).equals(Buffer.from(current)) ? currentStream : undefined);
      const linkUrl = typeof out.details?.c2paManifest === "string" ? out.details.c2paManifest : undefined;
      const stepOptions: VerifyOptions = { ...sidecarFor(out.bytes), ...(linkUrl ? { linkUrl } : {}) };
      const obs = await observe(stepConfig.name, out.bytes, verifier, stream, stepOptions);
      observations.push(obs);
      record.observation = obs;
      const prev = observations[observations.length - 2]!;
      const kinds = typeof out.details?.kinds === "string" ? (out.details.kinds.split("+") as Array<"video" | "audio">) : undefined;
      const context = out.details?.stream !== undefined ? { stream: kinds ? { kinds } : {} } : {};
      record.diagnosis = diagnose(prev, obs, observations.slice(0, -2), context);
      record.disclosure = classifyDisclosure(obs.verification);
      const lineage = checkLineage(observations.slice(0, -1), obs);
      if (lineage.lineage !== "none") record.lineage = lineage;
      if (bindingBytes && !stream) {
        record.softBinding = softBindingCheck(bindingBytes, await fingerprint(out.bytes, obs.carrier.format));
      } else if (bindingBytes) record.softBindingSkipped = "the step's output is a stream, and streams are not fingerprinted";
      if (watermarks.length) {
        record.watermark = stream
          ? { status: "not-checked", alg: watermarks[0]!.alg, expected: watermarks[0]!.value, detail: "the step's output is a stream, and streams are not decoded" }
          : await checkWatermark(options.watermark, out.bytes, obs.carrier.format, watermarks, options.signal);
      }
      if (artifactDir) {
        const name = `${i + 1}-${safe(stepConfig.name)}.${EXT[obs.carrier.format]}`;
        await writeFile(join(artifactDir, name), out.bytes);
        record.artifact = join(artifactDir, name);
      }
      current = out.bytes;
      currentStream = stream;
      history.set(stepConfig.name, out.bytes);
      verifyOptionsOf.set(stepConfig.name, stepOptions);
      steps.push(record);
    } catch (e) {
      record.durationMs = Math.round(performance.now() - t0);
      record.error = e instanceof StepError || e instanceof Error ? e.message : String(e);
      if (e instanceof StepError && Object.keys(e.details).length) record.details = e.details;
      steps.push(record);
      error = `step "${stepConfig.name}" failed: ${record.error}`;
      break;
    }
  }

  const verdicts = deriveVerdicts(observations);
  verdicts.slice(1).forEach((v, i) => {
    steps[i]!.verdict = v;
  });
  const originalVerdict = verdicts[0]!;
  const firstBreakStep = steps.find((s) => s.diagnosis?.severity === "error");
  let firstBreak = firstBreakStep?.diagnosis ? toBreak(firstBreakStep.diagnosis) : undefined;
  if (firstBreak && firstBreakStep) {
    // A later step that re-signs with a verified link back to an earlier asset repairs the break.
    const later = steps.slice(steps.indexOf(firstBreakStep) + 1);
    const repair = later.find((s) => s.lineage?.lineage === "verified");
    const finalOk = steps.at(-1)?.verdict && CREDENTIALED.includes(steps.at(-1)!.verdict!);
    if (repair && finalOk && error === undefined) firstBreak = { ...firstBreak, repairedAt: repair.step };
  }
  const expectations: ExpectationResult[] = evaluateExpectations(pipeline.expect as Expectation[], {
    original,
    originalDisclosure: classifyDisclosure(original.verification),
    originalVerdict,
    steps,
    finished: error === undefined,
    stepNames: pipeline.steps.map((s) => s.name),
    ...(originalWatermark ? { originalWatermark } : {}),
  });

  const failed = expectations.some((e) => e.status === "fail");
  const fixtureMismatch = input.fixture && input.fixture.expectedVerdict !== originalVerdict;
  return {
    id,
    pipeline: pipeline.name,
    input: {
      id: input.id,
      path: input.path,
      format: original.carrier.format,
      ...(input.fixture ? { fixtureCase: input.fixture.case, expectedVerdict: input.fixture.expectedVerdict } : {}),
    },
    original: { verdict: originalVerdict, observation: original, disclosure: classifyDisclosure(original.verification), ...(originalWatermark ? { watermark: originalWatermark } : {}) },
    steps,
    finalVerdict: verdicts[verdicts.length - 1]!,
    ...(firstBreak ? { firstBreak } : {}),
    expectations,
    status: error ? "error" : failed ? "fail" : "pass",
    ...(error ? { error } : {}),
    ...(fixtureMismatch
      ? { warnings: [`fixture ${input.id} was expected to verify as "${input.fixture!.expectedVerdict}" but read as "${originalVerdict}"; is the trust policy right?`] }
      : {}),
    durationMs: Math.round(performance.now() - started),
  };
}

function toBreak(d: Diagnosis): NonNullable<CaseResult["firstBreak"]> {
  return { step: d.to, cause: d.cause, summary: d.summary, ...(d.remediation ? { remediation: d.remediation } : {}) };
}

async function pool<T, R>(items: T[], limit: number, fn: (item: T) => Promise<R>): Promise<R[]> {
  const results: R[] = new Array(items.length);
  let next = 0;
  const workers = Array.from({ length: Math.max(1, Math.min(limit, items.length)) }, async () => {
    while (next < items.length) {
      const i = next++;
      results[i] = await fn(items[i]!);
    }
  });
  await Promise.all(workers);
  return results;
}

/** Runs every pipeline in a loaded config against every input. */
export async function run(loaded: LoadedConfig, options: RunOptions = {}): Promise<RunReport> {
  const startedAt = new Date();
  const inputs = await resolveInputs(loaded);
  const trust = await resolveTrust(loaded);
  const remoteManifests = await resolveRemoteManifests(loaded);
  let verifier: Verifier;
  try {
    verifier =
      options.verifier ??
      new C2paVerifier({
        ...(trust.anchors ? { trustAnchors: trust.anchors } : {}),
        ...(trust.allowedList ? { allowedList: trust.allowedList } : {}),
        ...(trust.timestampAnchors ? { timestampAnchors: trust.timestampAnchors } : {}),
        ...(remoteManifests ? { remoteManifests } : {}),
      });
  } catch (e) {
    throw new ConfigError(`trust: ${e instanceof Error ? e.message : String(e)}`);
  }
  let pipelines = loaded.config.pipelines;
  if (options.pipelines?.length) {
    const unknown = options.pipelines.filter((p) => !pipelines.some((q) => q.name === p));
    if (unknown.length) throw new Error(`Unknown pipeline: ${unknown.join(", ")}`);
    pipelines = pipelines.filter((p) => options.pipelines!.includes(p.name));
  }
  const contexts = new Map<string, Map<string, AdapterContext>>();
  for (const p of pipelines) {
    const perStep = new Map<string, AdapterContext>();
    for (const s of p.steps) {
      if (s.use !== "resign") continue;
      const signer = s.with.signer ? await resolveSigner(loaded, s) : (options.signer ?? (await resolveSigner(loaded, s)));
      if (signer) perStep.set(s.name, { signer });
    }
    contexts.set(p.name, perStep);
  }
  const watermark = options.watermark ?? watermarkToolFor(loaded);
  const jobs = pipelines.flatMap((p) => inputs.map((i) => ({ p, i })));
  const cases = await pool(jobs, options.concurrency ?? Math.min(4, availableParallelism()), async ({ p, i }) => {
    let result: CaseResult;
    try {
      result = await runCase(i, p, verifier, { ...options, ...(watermark ? { watermark } : {}), adapterContexts: contexts.get(p.name)! });
    } catch (e) {
      result = {
        id: `${p.name}/${i.id}`,
        pipeline: p.name,
        input: { id: i.id, path: i.path, format: "unknown" },
        steps: [],
        expectations: [],
        status: "error",
        error: (e as Error).message,
        durationMs: 0,
      };
    }
    options.onCase?.(result);
    return result;
  });
  const finishedAt = new Date();
  return {
    schema: "provenancepath.report/v1",
    tool: { ...TOOL },
    engine: verifier.engine as EngineInfo,
    startedAt: startedAt.toISOString(),
    finishedAt: finishedAt.toISOString(),
    durationMs: finishedAt.getTime() - startedAt.getTime(),
    ...(loaded.path ? { config: relative(process.cwd(), loaded.path) || loaded.path } : {}),
    trust: trust.source,
    pipelines: pipelines.map((p) => ({ name: p.name, steps: p.steps.map((s) => ({ name: s.name, use: s.use })) })),
    cases,
    summary: summarize(cases),
  };
}

export function summarize(cases: CaseResult[]): RunReport["summary"] {
  const byCause: Record<string, number> = {};
  const byFinalVerdict: Record<string, number> = {};
  for (const c of cases) {
    if (c.firstBreak && !c.firstBreak.repairedAt) byCause[c.firstBreak.cause] = (byCause[c.firstBreak.cause] ?? 0) + 1;
    if (c.finalVerdict) byFinalVerdict[c.finalVerdict] = (byFinalVerdict[c.finalVerdict] ?? 0) + 1;
  }
  return {
    total: cases.length,
    passed: cases.filter((c) => c.status === "pass").length,
    failed: cases.filter((c) => c.status === "fail").length,
    errored: cases.filter((c) => c.status === "error").length,
    expectationsFailed: cases.reduce((n, c) => n + c.expectations.filter((e) => e.status === "fail").length, 0),
    byFinalVerdict,
    byBreakCause: byCause,
  };
}
