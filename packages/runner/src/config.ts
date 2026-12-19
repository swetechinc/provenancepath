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
  "stripped-lossless",
  "stripped-and-reencoded",
  "stripped-and-edited",
  "carried-container-rewritten",
  "carried-lossless",
  "carried-reencoded",
  "carried-edited",
  "carried-modified",
  "re-signed",
  "replaced",
  "converted-to-remote",
  "remote-unverified",
  "detached-unlinked",
  "already-broken",
  "unsupported",
] as const;

const verdict = z.enum(VERDICTS);
const WATERMARK_STATUSES = ["kept", "lost", "changed", "not-checked"] as const;
const watermarkStatus = z.enum(WATERMARK_STATUSES);
const cause = z.enum(CAUSES);

const fixturesInput = z
  .object({
    fixtures: z.string().describe("Folder made by `provenancepath fixtures`; must hold index.json."),
    cases: z.array(z.string()).optional(),
    formats: z.array(z.enum(["jpeg", "png", "webp", "avif", "mp4", "mov", "mp3", "wav", "flac", "m4a"])).optional(),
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
    format: z.enum(["jpeg", "png", "webp", "avif"]).optional(),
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

const packageStep = z
  .object({
    /**
     * ffmpeg-hls: FFmpeg's HLS muxer with fragmented MP4 segments. mp4box-dash:
     * GPAC's DASH segmenter. command: your own packager, run with {input} and
     * {outdir}; it must write `playlist` into {outdir}.
     */
    packager: z.enum(["ffmpeg-hls", "mp4box-dash", "command"]),
    segmentSeconds: z.number().positive().max(60).default(2),
    run: z.array(z.string()).min(1).optional().describe("argv for packager: command; {input} and {outdir} are replaced. No shell is used."),
    playlist: z.string().min(1).optional().describe("The HLS playlist or DASH manifest the command writes, relative to {outdir}."),
    /** Which variant (HLS) or Representation (DASH) to read: its index, or its id. Defaults to a muxed one, else the first. */
    rendition: z.union([z.string(), z.number().int().min(0)]).optional(),
    timeoutMs: z.number().int().positive().optional(),
  })
  .strict()
  .refine((p) => p.packager !== "command" || (p.run && p.playlist), { message: "packager: command needs run and playlist" })
  .refine((p) => p.packager === "command" || (!p.run && !p.playlist), { message: "run and playlist are only for packager: command" });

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
    method: z.enum(["POST", "PUT", "GET"]).default("POST"),
    headers: z.record(z.string(), z.string()).optional(),
    field: z.string().optional().describe("Send as multipart/form-data with the file in this field; raw body when unset."),
    /**
     * Serve the input from a short-lived local server instead of uploading it,
     * for services that fetch images by URL (Next.js Image, imgproxy, Thumbor).
     * {input_url} in `url` is replaced with the input's address, URL-encoded;
     * {input_url_raw} with the address as is, for services that take it as the rest of the path.
     */
    serveInput: z.boolean().default(false),
    timeoutMs: z.number().int().positive().optional(),
  })
  .strict()
  .refine((h) => !h.serveInput || /\{input_url(_raw)?\}|%7Binput_url(_raw)?%7D/.test(h.url), {
    message: "serveInput needs {input_url} (or {input_url_raw}) in the url, where the service should fetch the image from",
  })
  .refine((h) => h.serveInput || h.method !== "GET", { message: "a GET request sends no image; set serveInput: true so the service can fetch it" })
  .refine((h) => !(h.serveInput && h.field), { message: "serveInput and field cannot be used together" });

const simulateStep = z
  .object({
    action: z.enum(["strip", "tamper-essence"]),
  })
  .strict();

const resignStep = z
  .object({
    /** Which earlier asset becomes the parent ingredient: "original" or the name of an earlier step. */
    parent: z.string().default("original"),
    actions: z.array(z.string().regex(/^[a-z0-9_.]+$/i)).default(["c2pa.edited"]),
    /** Repeat the parent's digital source type in the new manifest, so readers of the active manifest still see it. */
    keepSourceType: z.boolean().default(true),
    /** PEM chain and PKCS#8 key. Defaults to the fixtures' TEST signer when the inputs are fixtures. */
    signer: z.object({ chain: z.string(), key: z.string() }).strict().optional(),
  })
  .strict();

const stepBase = { name: z.string().min(1).regex(/^[\w.-]+$/, "use letters, digits, '.', '-' or '_'") };

const step = z.discriminatedUnion("use", [
  z.object({ ...stepBase, use: z.literal("copy") }).strict(),
  z.object({ ...stepBase, use: z.literal("sharp"), with: sharpStep.default({}) }).strict(),
  z.object({ ...stepBase, use: z.literal("imagemagick"), with: imagemagickStep }).strict(),
  z.object({ ...stepBase, use: z.literal("command"), with: commandStep }).strict(),
  z.object({ ...stepBase, use: z.literal("package"), with: packageStep }).strict(),
  z.object({ ...stepBase, use: z.literal("http"), with: httpStep }).strict(),
  z.object({ ...stepBase, use: z.literal("simulate"), with: simulateStep }).strict(),
  z.object({ ...stepBase, use: z.literal("resign"), with: resignStep.default({ parent: "original", actions: ["c2pa.edited"], keepSourceType: true }) }).strict(),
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
    /** The output must allow the same disclosure (ai-generated, captured, ...) as the input. */
    disclosureKept: z.boolean().optional(),
    disclosure: z.array(z.enum(["ai-generated", "ai-modified", "synthetic", "captured", "other", "unknown"])).min(1).optional(),
    /** The active manifest's timestamp: trusted, untrusted, invalid, unchecked, or none when it has no timestamp. Outputs without a valid credential are skipped. */
    timestamp: z.array(z.enum(["trusted", "untrusted", "invalid", "unchecked", "none"])).min(1).optional(),
    lineage: z.array(z.enum(["verified", "unverified", "broken", "none"])).min(1).optional(),
    /** The output still matches the input's ISCC soft binding, so its manifest can be found again by fingerprint. Inputs without one are skipped. */
    findable: z.boolean().optional(),
    /**
     * What the watermark decoder (top-level `watermark.decode`) reads from the
     * output, against the watermark the input's manifest records: kept, lost,
     * changed (another value: another watermark or a false positive) or
     * not-checked. Inputs that record no watermark are skipped.
     */
    watermark: z.union([watermarkStatus, z.array(watermarkStatus).min(1)]).optional(),
  })
  .strict()
  .refine((e) => e.verdict || e.cause || e.causeNot || e.digitalSourceTypeKept !== undefined || e.disclosureKept !== undefined || e.disclosure || e.timestamp || e.lineage || e.findable !== undefined || e.watermark, {
    message: "an expectation needs at least one check: verdict, cause, causeNot, digitalSourceTypeKept, disclosureKept, disclosure, timestamp, lineage, findable or watermark",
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
  .refine(
    (p) =>
      p.steps.every((s, i) => s.use !== "resign" || s.with.parent === "original" || p.steps.slice(0, i).some((q) => q.name === s.with.parent)),
    { message: "a resign step's parent must be original or an earlier step" },
  )
  .refine((p) => p.expect.every((e) => e.at === "final" || e.at === "each" || p.steps.some((s) => s.name === e.at)), {
    message: "an expectation's 'at' must be final, each or the name of a step in this pipeline",
  });

export const configSchema = z
  .object({
    version: z.literal(1),
    trust: z
      .object({
        /** PEM files of trust anchors, e.g. the C2PA trust list. One path or several. */
        anchors: z.union([z.string(), z.array(z.string()).min(1)]).optional(),
        /** PEM files of end-entity certificates to accept directly. */
        allowedList: z.union([z.string(), z.array(z.string()).min(1)]).optional(),
        /** PEM files of time-stamp authority anchors, e.g. the C2PA TSA trust list. Needs anchors or allowedList. */
        timestampAnchors: z.union([z.string(), z.array(z.string()).min(1)]).optional(),
      })
      .strict()
      .refine((t) => !t.timestampAnchors || t.anchors || t.allowedList, { message: "timestampAnchors needs anchors or allowedList: a timestamp only matters for a signer you trust, and the fixtures' test signer adds none" })
      .optional(),
    /**
     * Where to find manifests kept outside the files (remote manifests). A
     * fixture folder's own remote manifests are found without this.
     */
    remoteManifests: z
      .object({
        /** URL prefix (ending in "/") mapped to a folder of manifest files, relative to the config. */
        directories: z
          .record(z.string(), z.string())
          .refine((d) => Object.keys(d).every((k) => /^https?:\/\/[^/?#]+\/([^?#]*\/)?$/.test(k)), {
            message: 'each key must be a URL prefix ending in /, such as "https://cdn.example.com/manifests/"',
          })
          .optional(),
        /** Fetch remote manifests over HTTPS, refusing private addresses. Needs allowNetwork. */
        fetch: z
          .union([
            z.boolean(),
            z
              .object({
                allowHosts: z.array(z.string().min(1)).min(1).optional(),
                timeoutMs: z.number().int().positive().max(120_000).optional(),
                maxBytes: z.number().int().positive().optional(),
              })
              .strict(),
          ])
          .default(false),
      })
      .strict()
      .optional(),
    /**
     * A watermark plug-in: commands that decode (and embed, for fixtures) a
     * watermark such as TrustMark. argv, run without a shell in the config's
     * folder. decode gets {input} and prints {"alg","found","value"} as its
     * last line; encode gets {input}, {output} and prints {"alg","value"}.
     */
    watermark: z
      .object({
        decode: z.array(z.string()).min(1).optional(),
        encode: z.array(z.string()).min(1).optional(),
        timeoutMs: z.number().int().positive().max(3_600_000).optional(),
      })
      .strict()
      .refine((w) => w.decode || w.encode, { message: "watermark needs decode or encode" })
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
  .refine((c) => new Set(c.pipelines.map((p) => p.name)).size === c.pipelines.length, { message: "pipeline names must be unique" })
  .refine((c) => c.allowNetwork || !c.remoteManifests?.fetch, {
    message: "remoteManifests.fetch follows links found inside your files over the network; set allowNetwork: true to use it",
  });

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
    const code = (e as NodeJS.ErrnoException).code;
    if (code === "ENOENT") throw new ConfigError(`Cannot read config ${abs}: there is no such file. Make one with "provenancepath init", or name yours with --config`);
    if (code === "EISDIR") throw new ConfigError(`Cannot read config ${abs}: it is a folder, not a YAML file`);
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
