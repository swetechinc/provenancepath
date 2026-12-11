import { readFile } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import { parse as parseYaml } from "yaml";
import { z } from "zod";

/**
 * provenancepath.yml
 *
 * A config names the images to test (inputs), the pipelines to push them
 * through (each a list of steps run by adapters), and what must hold at the
 * end (expectations). Paths are resolved against the config file's folder.
 */

const VERDICTS = ["verified", "untrusted", "missing", "stripped", "broken", "re-signed", "unsupported"] as const;
const CAUSES = [
  "unchanged",
  "preserved",
  "no-credential",
  "credential-added",
  "stripped-container-only",
  "stripped-and-reencoded",
  "carried-container-rewritten",
  "carried-reencoded",
  "carried-modified",
  "re-signed",
  "replaced",
  "converted-to-remote",
  "already-broken",
  "unsupported",
] as const;

const verdict = z.enum(VERDICTS);
const cause = z.enum(CAUSES);

const fixturesInput = z
  .object({
    fixtures: z.string().describe("Folder made by `provenancepath fixtures`; must hold index.json."),
    cases: z.array(z.string()).optional(),
    formats: z.array(z.enum(["jpeg", "png", "webp"])).optional(),
  })
  .strict();

const filesInput = z
  .object({
    files: z.array(z.string()).min(1).describe("Paths or glob patterns, relative to the config."),
  })
  .strict();

const sharpStep = z
  .object({
    resize: z
      .object({
        width: z.number().int().positive().optional(),
        height: z.number().int().positive().optional(),
        fit: z.enum(["cover", "contain", "fill", "inside", "outside"]).optional(),
      })
      .strict()
      .optional(),
    rotate: z.number().optional(),
    format: z.enum(["jpeg", "png", "webp"]).optional(),
    quality: z.number().int().min(1).max(100).optional(),
    keepMetadata: z.boolean().optional(),
  })
  .strict();

const commandStep = z
  .object({
    run: z.array(z.string()).min(1).describe("argv; {input} and {output} are replaced with temp file paths. No shell is used."),
    outputExt: z.string().regex(/^[a-z0-9]+$/i).optional(),
    timeoutMs: z.number().int().positive().optional(),
  })
  .strict();

const imagemagickStep = z
  .object({
    args: z.array(z.string()).describe("Arguments placed between the input and output paths, e.g. [-resize, 50%]."),
    outputExt: z.string().regex(/^[a-z0-9]+$/i).optional(),
    timeoutMs: z.number().int().positive().optional(),
  })
  .strict();

const httpStep = z
  .object({
    url: z.url(),
    method: z.enum(["POST", "PUT"]).default("POST"),
    headers: z.record(z.string(), z.string()).optional(),
    field: z.string().optional().describe("Send as multipart/form-data with the file in this field; raw body when unset."),
    timeoutMs: z.number().int().positive().optional(),
  })
  .strict();

const simulateStep = z
  .object({
    action: z.enum(["strip", "tamper-essence"]),
  })
  .strict();

const stepBase = { name: z.string().min(1).regex(/^[\w.-]+$/, "use letters, digits, '.', '-' or '_'") };

const step = z.discriminatedUnion("use", [
  z.object({ ...stepBase, use: z.literal("copy") }).strict(),
  z.object({ ...stepBase, use: z.literal("sharp"), with: sharpStep.default({}) }).strict(),
  z.object({ ...stepBase, use: z.literal("imagemagick"), with: imagemagickStep }).strict(),
  z.object({ ...stepBase, use: z.literal("command"), with: commandStep }).strict(),
  z.object({ ...stepBase, use: z.literal("http"), with: httpStep }).strict(),
  z.object({ ...stepBase, use: z.literal("simulate"), with: simulateStep }).strict(),
]);

const expectation = z
  .object({
    id: z.string().optional(),
    /** Which observation the check reads: the last step (default), every step, or one step by name. */
    at: z.string().default("final"),
    /** Only inputs whose original verdict is in this list are checked. Default: inputs that carry a valid credential. */
    for: z.array(verdict).optional(),
    verdict: z.array(verdict).min(1).optional(),
    cause: z.array(cause).min(1).optional(),
    causeNot: z.array(cause).min(1).optional(),
    digitalSourceTypeKept: z.boolean().optional(),
  })
  .strict()
  .refine((e) => e.verdict || e.cause || e.causeNot || e.digitalSourceTypeKept !== undefined, {
    message: "an expectation needs at least one of verdict, cause, causeNot or digitalSourceTypeKept",
  });

const pipeline = z
  .object({
    name: z.string().min(1),
    steps: z.array(step).min(1),
    expect: z.array(expectation).default([]),
  })
  .strict()
  .refine((p) => new Set(p.steps.map((s) => s.name)).size === p.steps.length, { message: "step names must be unique" })
  .refine((p) => p.steps.every((s) => !["original", "final", "each"].includes(s.name)), {
    message: "'original', 'final' and 'each' are reserved step names",
  })
  .refine((p) => p.expect.every((e) => e.at === "final" || e.at === "each" || p.steps.some((s) => s.name === e.at)), {
    message: "an expectation's 'at' must be final, each or the name of a step in this pipeline",
  });

export const configSchema = z
  .object({
    version: z.literal(1),
    trust: z
      .object({
        anchors: z.string().optional(),
        allowedList: z.string().optional(),
      })
      .strict()
      .optional(),
    /** Steps that reach the network (http) run only when this is true. */
    allowNetwork: z.boolean().default(false),
    inputs: z.array(z.union([fixturesInput, filesInput])).min(1),
    pipelines: z.array(pipeline).min(1),
  })
  .strict()
  .refine((c) => c.allowNetwork || c.pipelines.every((p) => p.steps.every((s) => s.use !== "http")), {
    message: "http steps send your images over the network; set allowNetwork: true to run them",
  })
  .refine((c) => new Set(c.pipelines.map((p) => p.name)).size === c.pipelines.length, { message: "pipeline names must be unique" });

export type Config = z.infer<typeof configSchema>;
export type StepConfig = z.infer<typeof step>;
export type PipelineConfig = z.infer<typeof pipeline>;
export type Expectation = z.infer<typeof expectation>;
export type InputConfig = Config["inputs"][number];

export interface LoadedConfig {
  config: Config;
  /** Folder the config's relative paths are resolved against. */
  baseDir: string;
  path?: string;
}

export class ConfigError extends Error {
  constructor(
    message: string,
    readonly issues: string[] = [],
  ) {
    super(issues.length ? `${message}\n${issues.map((i) => `  - ${i}`).join("\n")}` : message);
    this.name = "ConfigError";
  }
}

export function parseConfig(source: unknown, baseDir: string, path?: string): LoadedConfig {
  const parsed = configSchema.safeParse(source);
  if (!parsed.success) {
    const issues = parsed.error.issues.map((i) => `${i.path.length ? i.path.join(".") : "(root)"}: ${i.message}`);
    throw new ConfigError(`Invalid config${path ? ` in ${path}` : ""}`, issues);
  }
  return { config: parsed.data, baseDir, ...(path ? { path } : {}) };
}

export async function loadConfig(path: string): Promise<LoadedConfig> {
  const abs = resolve(path);
  let text: string;
  try {
    text = await readFile(abs, "utf8");
  } catch (e) {
    throw new ConfigError(`Cannot read config ${abs}: ${(e as Error).message}`);
  }
  let doc: unknown;
  try {
    doc = parseYaml(text, { maxAliasCount: 50 });
  } catch (e) {
    throw new ConfigError(`Cannot parse YAML in ${abs}: ${(e as Error).message}`);
  }
  return parseConfig(doc, dirname(abs), abs);
}
