import { execFile } from "node:child_process";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { promisify } from "node:util";
import sharp from "sharp";
import { type MediaFormat, mimeTypeOf, sniffFormat } from "@provenancepath/core";
import { stripC2pa, tamperEssence } from "@provenancepath/forensics";
import type { StepConfig } from "./config.js";

const execFileAsync = promisify(execFile);

/** Largest output any step may produce. Protects the runner from a misbehaving tool or server. */
export const MAX_OUTPUT_BYTES = 200 * 1024 * 1024;

export interface StepInput {
  bytes: Uint8Array;
  format: MediaFormat;
}

export interface StepOutput {
  bytes: Uint8Array;
  /** Extra facts about how the step ran, kept in the report (e.g. the argv used, the HTTP status). */
  details?: Record<string, string | number>;
}

export interface Adapter {
  readonly kind: string;
  run(input: StepInput, signal?: AbortSignal): Promise<StepOutput>;
}

const EXT: Record<string, string> = { jpeg: "jpg", png: "png", webp: "webp", unknown: "bin" };

export class StepError extends Error {
  constructor(
    message: string,
    readonly details: Record<string, string | number> = {},
  ) {
    super(message);
    this.name = "StepError";
  }
}

export function createAdapter(step: StepConfig): Adapter {
  switch (step.use) {
    case "copy":
      return { kind: "copy", run: async (i) => ({ bytes: new Uint8Array(i.bytes) }) };
    case "simulate":
      return {
        kind: "simulate",
        run: async (i) => ({
          bytes: step.with.action === "strip" ? stripC2pa(i.bytes) : tamperEssence(i.bytes),
          details: { action: step.with.action },
        }),
      };
    case "sharp":
      return sharpAdapter(step.with);
    case "command":
      return commandAdapter(step.with.run, step.with.outputExt, step.with.timeoutMs);
    case "imagemagick":
      return imagemagickAdapter(step.with.args, step.with.outputExt, step.with.timeoutMs);
    case "http":
      return httpAdapter(step.with);
  }
}

function sharpAdapter(opts: Extract<StepConfig, { use: "sharp" }>["with"]): Adapter {
  return {
    kind: "sharp",
    async run(input) {
      let img = sharp(input.bytes, { failOn: "error" });
      if (opts.rotate !== undefined) img = img.rotate(opts.rotate);
      if (opts.resize) img = img.resize(opts.resize);
      if (opts.keepMetadata) img = img.keepMetadata();
      const format = opts.format ?? (input.format === "unknown" ? "png" : input.format);
      const q = opts.quality !== undefined ? { quality: opts.quality } : {};
      img = format === "jpeg" ? img.jpeg(q) : format === "png" ? img.png() : img.webp(q);
      const buf = await img.toBuffer();
      return { bytes: new Uint8Array(buf), details: { library: `sharp ${sharp.versions.sharp ?? ""} (libvips ${sharp.versions.vips})`.trim() } };
    },
  };
}

/**
 * Runs a local tool on temp files. The argv is passed to execFile directly,
 * so no shell ever interprets it; {input} and {output} are the only substitutions.
 */
export function commandAdapter(argv: string[], outputExt?: string, timeoutMs = 60_000): Adapter {
  return {
    kind: "command",
    async run(input, signal) {
      const dir = await mkdtemp(join(tmpdir(), "provenancepath-"));
      try {
        const inPath = join(dir, `input.${EXT[input.format]}`);
        const outPath = join(dir, `output.${outputExt ?? EXT[input.format]}`);
        await writeFile(inPath, input.bytes);
        const args = argv.map((a) => a.replaceAll("{input}", inPath).replaceAll("{output}", outPath));
        const [file, ...rest] = args;
        if (!file) throw new StepError("command is empty");
        try {
          await execFileAsync(file, rest, { timeout: timeoutMs, maxBuffer: 16 * 1024 * 1024, ...(signal ? { signal } : {}) });
        } catch (e) {
          const err = e as NodeJS.ErrnoException & { stderr?: string; code?: string | number; killed?: boolean };
          if (err.code === "ENOENT") throw new StepError(`command not found: ${file}`, { command: file });
          const why = err.killed ? `timed out after ${timeoutMs} ms` : `exited with ${err.code}`;
          throw new StepError(`${file} ${why}${err.stderr ? `: ${String(err.stderr).trim().slice(0, 500)}` : ""}`, { command: file });
        }
        let bytes: Buffer;
        try {
          bytes = await readFile(outPath);
        } catch {
          throw new StepError(`${file} did not write {output}`, { command: file });
        }
        if (bytes.length > MAX_OUTPUT_BYTES) throw new StepError(`output is larger than ${MAX_OUTPUT_BYTES} bytes`);
        return { bytes: new Uint8Array(bytes), details: { command: argv.join(" ") } };
      } finally {
        await rm(dir, { recursive: true, force: true });
      }
    },
  };
}

let magickBinary: Promise<string> | undefined;

/** ImageMagick 7 ships `magick`; 6 ships `convert`. */
export function findImageMagick(): Promise<string> {
  magickBinary ??= (async () => {
    for (const bin of ["magick", "convert"]) {
      try {
        const { stdout } = await execFileAsync(bin, ["-version"], { timeout: 10_000 });
        if (/ImageMagick/i.test(stdout)) return bin;
      } catch {
        /* try the next one */
      }
    }
    throw new StepError("ImageMagick not found (looked for magick and convert)");
  })();
  return magickBinary;
}

function imagemagickAdapter(args: string[], outputExt?: string, timeoutMs?: number): Adapter {
  return {
    kind: "imagemagick",
    async run(input, signal) {
      const bin = await findImageMagick();
      return commandAdapter([bin, "{input}", ...args, "{output}"], outputExt, timeoutMs).run(input, signal);
    },
  };
}

function httpAdapter(opts: Extract<StepConfig, { use: "http" }>["with"]): Adapter {
  return {
    kind: "http",
    async run(input, signal) {
      const timeout = AbortSignal.timeout(opts.timeoutMs ?? 60_000);
      const mime = mimeTypeOf(input.format) ?? "application/octet-stream";
      let body: FormData | Uint8Array<ArrayBuffer>;
      const headers: Record<string, string> = { ...(opts.headers ?? {}) };
      if (opts.field) {
        const form = new FormData();
        form.append(opts.field, new Blob([new Uint8Array(input.bytes)], { type: mime }), `upload.${EXT[input.format]}`);
        body = form;
      } else {
        body = new Uint8Array(input.bytes);
        headers["content-type"] ??= mime;
      }
      let res: Response;
      try {
        res = await fetch(opts.url, {
          method: opts.method,
          headers,
          body,
          redirect: "error",
          signal: signal ? AbortSignal.any([signal, timeout]) : timeout,
        });
      } catch (e) {
        throw new StepError(`request to ${redact(opts.url)} failed: ${(e as Error).message}`);
      }
      if (!res.ok) throw new StepError(`${redact(opts.url)} answered ${res.status}`, { status: res.status });
      const declared = Number(res.headers.get("content-length") ?? "0");
      if (declared > MAX_OUTPUT_BYTES) throw new StepError(`response is larger than ${MAX_OUTPUT_BYTES} bytes`);
      const bytes = new Uint8Array(await res.arrayBuffer());
      if (bytes.length > MAX_OUTPUT_BYTES) throw new StepError(`response is larger than ${MAX_OUTPUT_BYTES} bytes`);
      if (sniffFormat(bytes) === "unknown") {
        throw new StepError(`${redact(opts.url)} returned ${res.headers.get("content-type") ?? "a body"} that is not a JPEG, PNG or WebP image`, {
          status: res.status,
        });
      }
      return { bytes, details: { url: redact(opts.url), status: res.status } };
    },
  };
}

/** Keeps query strings and credentials out of reports, since they often hold tokens. */
export function redact(url: string): string {
  try {
    const u = new URL(url);
    return `${u.protocol}//${u.host}${u.pathname}${u.search ? "?…" : ""}`;
  } catch {
    return "(invalid url)";
  }
}
