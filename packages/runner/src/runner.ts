import { mkdir, readFile, stat, writeFile } from "node:fs/promises";
import { glob } from "node:fs/promises";
import { availableParallelism } from "node:os";
import { join, relative, resolve } from "node:path";
import {
  type Diagnosis,
  type EngineInfo,
  type MediaFormat,
  type Observation,
  type Verdict,
  type Verifier,
  deriveVerdicts,
  diagnose,
  sniffFormat,
} from "@provenancepath/core";
import { inspect } from "@provenancepath/forensics";
import { C2paVerifier } from "@provenancepath/verifier-c2pa";
import { type Adapter, StepError, createAdapter } from "./adapters.js";
import type { Expectation, LoadedConfig, PipelineConfig } from "./config.js";
import { evaluateExpectations } from "./expect.js";
import type { CaseResult, ExpectationResult, RunReport, StepRecord, TrustSource } from "./report.js";

export const TOOL = { name: "provenancepath", version: "0.1.0-alpha.0" } as const;

/** Verdicts that mean "a valid credential is attached". */
export const CREDENTIALED: Verdict[] = ["verified", "untrusted", "re-signed"];

export interface ResolvedInput {
  /** Stable id used in reports, e.g. "jpeg-captured" or "photos/cat.jpg". */
  id: string;
  path: string;
  /** Fixture metadata when the input came from a fixture index. */
  fixture?: { case: string; expectedVerdict: Verdict };
}

export interface RunOptions {
  /** Write every step's output here, as <pipeline>/<input>/<n>-<step>.<ext>. */
  artifactsDir?: string;
  concurrency?: number;
  /** Override the verifier (tests, other engines). */
  verifier?: Verifier;
  /** Only run pipelines with these names. */
  pipelines?: string[];
  onCase?: (result: CaseResult) => void;
  signal?: AbortSignal;
}

interface FixtureIndexFile {
  schema: string;
  trustAnchors?: string;
  fixtures: Array<{ id: string; format: string; case: string; file: string; expected: { verdict: Verdict } }>;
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
        add({ id: f.id, path: join(dir, f.file), fixture: { case: f.case, expectedVerdict: f.expected.verdict } });
      }
    } else {
      for (const pattern of input.files) {
        const abs = resolve(loaded.baseDir, pattern);
        const literal = await stat(abs).then((s) => s.isFile(), () => false);
        const matches: string[] = [];
        if (literal) matches.push(abs);
        else for await (const m of glob(pattern, { cwd: loaded.baseDir })) matches.push(resolve(loaded.baseDir, m));
        if (matches.length === 0) throw new Error(`No files match "${pattern}"`);
        for (const m of matches.sort()) {
          if (!(await stat(m)).isFile()) continue;
          add({ id: relative(loaded.baseDir, m).split("\\").join("/"), path: m });
        }
      }
    }
  }
  if (out.length === 0) throw new Error("The config's inputs matched no files");
  return out;
}

/** Trust anchors come from the config, or from the fixture index when the config names none. */
export async function resolveTrust(loaded: LoadedConfig): Promise<{ anchors?: string; allowedList?: string; source: TrustSource }> {
  const t = loaded.config.trust;
  if (t?.anchors || t?.allowedList) {
    return {
      ...(t.anchors ? { anchors: await readFile(resolve(loaded.baseDir, t.anchors), "utf8") } : {}),
      ...(t.allowedList ? { allowedList: await readFile(resolve(loaded.baseDir, t.allowedList), "utf8") } : {}),
      source: { kind: "config", ...(t.anchors ? { anchors: t.anchors } : {}), ...(t.allowedList ? { allowedList: t.allowedList } : {}) },
    };
  }
  const fx = loaded.config.inputs.find((i): i is Extract<typeof i, { fixtures: string }> => "fixtures" in i);
  if (fx) {
    const dir = resolve(loaded.baseDir, fx.fixtures);
    const index = await readFixtureIndex(dir);
    if (index.trustAnchors) {
      return {
        anchors: await readFile(join(dir, index.trustAnchors), "utf8"),
        source: { kind: "fixtures-test-ca", anchors: join(fx.fixtures, index.trustAnchors) },
      };
    }
  }
  return { source: { kind: "none" } };
}

export async function observe(step: string, bytes: Uint8Array, verifier: Verifier): Promise<Observation> {
  const format: MediaFormat = sniffFormat(bytes);
  const carrier = inspect(bytes);
  const verification = await verifier.verify(bytes, format);
  return { step, carrier, verification };
}

const EXT: Record<MediaFormat, string> = { jpeg: "jpg", png: "png", webp: "webp", unknown: "bin" };
const safe = (s: string) => s.replace(/[^\w.-]+/g, "_").replace(/^\.+/, "_");

/** Runs one input through one pipeline and checks the pipeline's expectations. */
export async function runCase(
  input: ResolvedInput,
  pipeline: PipelineConfig,
  verifier: Verifier,
  options: Pick<RunOptions, "artifactsDir" | "signal"> = {},
): Promise<CaseResult> {
  const started = performance.now();
  const id = `${pipeline.name}/${input.id}`;
  const bytes = new Uint8Array(await readFile(input.path));
  const original = await observe("original", bytes, verifier);
  const observations: Observation[] = [original];
  const steps: StepRecord[] = [];
  let current: Uint8Array = bytes;
  let error: string | undefined;
  const artifactDir = options.artifactsDir ? join(options.artifactsDir, safe(pipeline.name), safe(input.id)) : undefined;
  if (artifactDir) {
    await mkdir(artifactDir, { recursive: true });
    await writeFile(join(artifactDir, `0-original.${EXT[original.carrier.format]}`), bytes);
  }

  for (const [i, stepConfig] of pipeline.steps.entries()) {
    const adapter: Adapter = createAdapter(stepConfig);
    const t0 = performance.now();
    const record: StepRecord = { step: stepConfig.name, adapter: adapter.kind, durationMs: 0 };
    try {
      options.signal?.throwIfAborted();
      const out = await adapter.run({ bytes: current, format: sniffFormat(current) }, options.signal);
      record.durationMs = Math.round(performance.now() - t0);
      if (out.details) record.details = out.details;
      const obs = await observe(stepConfig.name, out.bytes, verifier);
      observations.push(obs);
      record.observation = obs;
      record.diagnosis = diagnose(observations[observations.length - 2]!, obs);
      if (artifactDir) {
        const name = `${i + 1}-${safe(stepConfig.name)}.${EXT[obs.carrier.format]}`;
        await writeFile(join(artifactDir, name), out.bytes);
        record.artifact = join(artifactDir, name);
      }
      current = out.bytes;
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
  const firstBreak = firstBreakStep?.diagnosis ? toBreak(firstBreakStep.diagnosis) : undefined;
  const expectations: ExpectationResult[] = evaluateExpectations(pipeline.expect as Expectation[], {
    original,
    originalVerdict,
    steps,
    finished: error === undefined,
    stepNames: pipeline.steps.map((s) => s.name),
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
    original: { verdict: originalVerdict, observation: original },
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
  const verifier =
    options.verifier ??
    new C2paVerifier({
      ...(trust.anchors ? { trustAnchors: trust.anchors } : {}),
      ...(trust.allowedList ? { allowedList: trust.allowedList } : {}),
    });
  let pipelines = loaded.config.pipelines;
  if (options.pipelines?.length) {
    const unknown = options.pipelines.filter((p) => !pipelines.some((q) => q.name === p));
    if (unknown.length) throw new Error(`Unknown pipeline: ${unknown.join(", ")}`);
    pipelines = pipelines.filter((p) => options.pipelines!.includes(p.name));
  }
  const jobs = pipelines.flatMap((p) => inputs.map((i) => ({ p, i })));
  const cases = await pool(jobs, options.concurrency ?? Math.min(4, availableParallelism()), async ({ p, i }) => {
    let result: CaseResult;
    try {
      result = await runCase(i, p, verifier, options);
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
    if (c.firstBreak) byCause[c.firstBreak.cause] = (byCause[c.firstBreak.cause] ?? 0) + 1;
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
