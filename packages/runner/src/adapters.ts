import { execFile } from "node:child_process";
import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { promisify } from "node:util";
import sharp from "sharp";
import { type MediaFormat, mimeTypeOf, sniffFormat } from "@provenancepath/core";
import { stripC2pa, tamperEssence } from "@provenancepath/forensics";
import { type PemSigner, signDerived } from "@provenancepath/fixtures";
import { c2paLinkFromHeader } from "@provenancepath/verifier-c2pa";
import type { StepConfig } from "./config.js";
import { reassemble, StreamError } from "./stream.js";

const execFileAsync = promisify(execFile);

/** Largest output any step may produce. Protects the runner from a misbehaving tool or server. */
export const MAX_OUTPUT_BYTES = 200 * 1024 * 1024;

/** Read a response body, stopping as soon as it passes `limit` bytes, even when the server sent no length. */
export async function readCapped(res: Response, limit: number): Promise<Uint8Array> {
  if (!res.body) return new Uint8Array(0);
  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > limit) {
      await reader.cancel().catch(() => undefined);
      throw new StepError(`response is larger than ${limit} bytes`);
    }
    chunks.push(value);
  }
  const out = new Uint8Array(total);
  let at = 0;
  for (const c of chunks) {
    out.set(c, at);
    at += c.byteLength;
  }
  return out;
}

export interface StepInput {
  bytes: Uint8Array;
  format: MediaFormat;
  /** Outputs of earlier steps, by step name ("original" included). */
  history?: ReadonlyMap<string, Uint8Array>;
  /** The manifest store an earlier asset keeps outside its bytes (sidecar or remote), if any. */
  detachedManifest?: (name: string) => Promise<Uint8Array | undefined>;
}

export interface AdapterContext {
  /** Signing credentials for resign steps. */
  signer?: PemSigner;
}

export interface StepOutput {
  bytes: Uint8Array;
  /** Extra facts about how the step ran, kept in the report (e.g. the argv used, the HTTP status). */
  details?: Record<string, string | number>;
  /** For a packager's output: the init segment and media segments that `bytes` joins, so a stream signed segment by segment can be checked. */
  stream?: { init: Uint8Array; segments: Uint8Array[] };
}

export interface Adapter {
  readonly kind: string;
  run(input: StepInput, signal?: AbortSignal): Promise<StepOutput>;
}

const EXT: Record<string, string> = { jpeg: "jpg", png: "png", webp: "webp", avif: "avif", heic: "heic", gif: "gif", tiff: "tif", svg: "svg", mp4: "mp4", mov: "mov", m4a: "m4a", mp3: "mp3", wav: "wav", flac: "flac", unknown: "bin" };

export class StepError extends Error {
  constructor(
    message: string,
    readonly details: Record<string, string | number> = {},
  ) {
    super(message);
    this.name = "StepError";
  }
}

export function createAdapter(step: StepConfig, ctx: AdapterContext = {}): Adapter {
  switch (step.use) {
    case "resign":
      return resignAdapter(step.name, step.with, ctx);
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
    case "package":
      return packageAdapter(step.with);
  }
}

/**
 * Runs a streaming packager, then reads back the rendition a player would
 * fetch (the init segment and every media segment, in playlist order) as one
 * fragmented MP4, so it can be verified and compared like any other file.
 */
function packageAdapter(opts: Extract<StepConfig, { use: "package" }>["with"]): Adapter {
  const seconds = String(opts.segmentSeconds);
  const [argv, playlist] =
    opts.packager === "ffmpeg-hls"
      ? [
          ["ffmpeg", "-nostdin", "-loglevel", "error", "-y", "-i", "{input}", "-map", "0:v", "-map", "0:a?", "-c", "copy", "-f", "hls", "-hls_segment_type", "fmp4",
            "-hls_time", seconds, "-hls_playlist_type", "vod", "-hls_fmp4_init_filename", "init.mp4", "-hls_segment_filename", "{outdir}/seg_%d.m4s", "{outdir}/index.m3u8"],
          "index.m3u8",
        ]
      : opts.packager === "mp4box-dash"
        ? [["MP4Box", "-quiet", "-dash", String(Math.round(opts.segmentSeconds * 1000)), "-rap", "-segment-name", "seg_", "-out", "{outdir}/manifest.mpd", "{input}"], "manifest.mpd"]
        : [opts.run!, opts.playlist!];
  return {
    kind: "package",
    async run(input, signal) {
      const dir = await mkdtemp(join(tmpdir(), "provenancepath-"));
      try {
        const inPath = join(dir, `input.${EXT[input.format]}`);
        const outDir = join(dir, "out");
        await mkdir(outDir);
        await writeFile(inPath, input.bytes);
        const args = argv.map((a) => a.replaceAll("{input}", inPath).replaceAll("{outdir}", outDir));
        await execTool(args, opts.timeoutMs ?? 120_000, signal);
        try {
          const { bytes, init, segments, details } = await reassemble(outDir, playlist, { maxBytes: MAX_OUTPUT_BYTES, ...(signal ? { signal } : {}), ...(opts.rendition !== undefined ? { rendition: opts.rendition } : {}) });
          return { bytes, stream: { init, segments }, details: { packager: opts.packager === "command" ? argv[0]! : opts.packager, ...details } };
        } catch (e) {
          if (e instanceof StreamError) throw new StepError(e.message, { packager: opts.packager });
          throw e;
        }
      } finally {
        await rm(dir, { recursive: true, force: true });
      }
    },
  };
}

function sharpAdapter(opts: Extract<StepConfig, { use: "sharp" }>["with"]): Adapter {
  return {
    kind: "sharp",
    async run(input) {
      let img = sharp(input.bytes, { failOn: "error" });
      if (opts.rotate !== undefined) img = img.rotate(opts.rotate);
      if (opts.resize) img = img.resize(opts.resize);
      if (opts.keepMetadata) img = img.keepMetadata();
      // Keep the input's format where sharp can write it; otherwise PNG, which is lossless.
      const format = opts.format ?? (["jpeg", "png", "webp", "avif"].includes(input.format) ? (input.format as "jpeg" | "png" | "webp" | "avif") : "png");
      const q = opts.quality !== undefined ? { quality: opts.quality } : {};
      img = format === "jpeg" ? img.jpeg(q) : format === "png" ? img.png() : format === "avif" ? img.avif(q) : img.webp(q);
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
        await execTool(args, timeoutMs, signal);
        const file = args[0]!;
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

/** Run a tool with execFile (no shell), turning its failures into StepErrors that say what happened. */
async function execTool(args: string[], timeoutMs: number, signal?: AbortSignal): Promise<void> {
  const [file, ...rest] = args;
  if (!file) throw new StepError("command is empty");
  try {
    await execFileAsync(file, rest, { timeout: timeoutMs, maxBuffer: 16 * 1024 * 1024, ...(signal ? { signal } : {}) });
  } catch (e) {
    const err = e as NodeJS.ErrnoException & { stderr?: string; code?: string | number; killed?: boolean };
    if (err.code === "ENOENT") throw new StepError(`command not found: ${file}`, { command: file });
    const why =
      err.code === "ERR_CHILD_PROCESS_STDIO_MAXBUFFER"
        ? "was stopped after writing more than 16 MB to stdout or stderr"
        : err.name === "AbortError"
          ? "was cancelled"
          : err.killed
            ? `timed out after ${timeoutMs} ms`
            : `exited with ${err.code}`;
    throw new StepError(`${file} ${why}${err.stderr ? `: ${String(err.stderr).trim().slice(0, 500)}` : ""}`, { command: file });
  }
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

/**
 * Serves one asset on 127.0.0.1 at an unguessable path until closed. Only that
 * path answers; every other request gets 404.
 */
async function serveOnce(bytes: Uint8Array, mime: string, ext: string): Promise<{ url: string; hits: () => number; close: () => Promise<void> }> {
  const { createServer } = await import("node:http");
  const { randomBytes } = await import("node:crypto");
  const path = `/provenancepath/${randomBytes(12).toString("hex")}/input.${ext}`;
  let hits = 0;
  const server = createServer((req, res) => {
    if (req.method !== "GET" && req.method !== "HEAD") {
      res.writeHead(405).end();
      return;
    }
    if (req.url !== path) {
      res.writeHead(404).end();
      return;
    }
    hits++;
    res.writeHead(200, { "content-type": mime, "content-length": String(bytes.length), "cache-control": "no-store" });
    res.end(req.method === "HEAD" ? undefined : Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength));
  });
  // The service under test is not trusted: a request that never finishes must not hold the step open.
  server.headersTimeout = 10_000;
  server.requestTimeout = 30_000;
  await new Promise<void>((ok, fail) => server.once("error", fail).listen(0, "127.0.0.1", () => ok()));
  const port = (server.address() as { port: number }).port;
  return {
    url: `http://127.0.0.1:${port}${path}`,
    hits: () => hits,
    close: () =>
      new Promise<void>((ok) => {
        server.close(() => ok());
        // close() waits for open connections; drop them so a half-sent request can't hang the run.
        server.closeAllConnections();
      }),
  };
}

/**
 * Puts the served input's address into a service URL: {input_url} URL-encoded (a query
 * parameter or a path segment), {input_url_raw} as is, for services that read the address
 * from the rest of the path (willnorris/imageproxy, Cloudflare's /cdn-cgi/image/).
 */
export function withInputUrl(template: string, inputUrl: string): string {
  const encoded = encodeURIComponent(inputUrl);
  return template
    .replaceAll("{input_url_raw}", inputUrl)
    .replaceAll("%7Binput_url_raw%7D", inputUrl)
    .replaceAll("{input_url}", encoded)
    .replaceAll("%7Binput_url%7D", encoded);
}

function httpAdapter(opts: Extract<StepConfig, { use: "http" }>["with"]): Adapter {
  return {
    kind: "http",
    async run(input, signal) {
      const timeout = AbortSignal.timeout(opts.timeoutMs ?? 60_000);
      const mime = mimeTypeOf(input.format) ?? "application/octet-stream";
      let body: FormData | Uint8Array<ArrayBuffer> | undefined;
      // Headers compares names without regard to case, so a configured "Content-Type" is not sent twice.
      const headers = new Headers(opts.headers ?? {});
      const served = opts.serveInput ? await serveOnce(input.bytes, mime, EXT[input.format] ?? "bin") : undefined;
      const url = served ? withInputUrl(opts.url, served.url) : opts.url;
      try {
        if (served) {
          body = undefined;
        } else if (opts.field) {
          const form = new FormData();
          form.append(opts.field, new Blob([new Uint8Array(input.bytes)], { type: mime }), `upload.${EXT[input.format]}`);
          body = form;
          // fetch must write the multipart boundary itself; a configured content type would drop it.
          headers.delete("content-type");
        } else {
          body = new Uint8Array(input.bytes);
          if (!headers.has("content-type")) headers.set("content-type", mime);
        }
        let res: Response;
        try {
          res = await fetch(url, {
            method: opts.method,
            headers,
            ...(body !== undefined ? { body } : {}),
            redirect: "error",
            signal: signal ? AbortSignal.any([signal, timeout]) : timeout,
          });
        } catch (e) {
          throw new StepError(`request to ${redact(opts.url)} failed: ${(e as Error).message}`);
        }
        if (!res.ok) {
          const hint = served && served.hits() === 0 ? " (it never fetched the input; is 127.0.0.1 allowed as an image source?)" : "";
          throw new StepError(`${redact(opts.url)} answered ${res.status}${hint}`, { status: res.status });
        }
        const declared = Number(res.headers.get("content-length") ?? "0");
        if (declared > MAX_OUTPUT_BYTES) throw new StepError(`response is larger than ${MAX_OUTPUT_BYTES} bytes`);
        const bytes = await readCapped(res, MAX_OUTPUT_BYTES);
        if (sniffFormat(bytes) === "unknown") {
          throw new StepError(`${redact(opts.url)} returned ${res.headers.get("content-type") ?? "a body"} that is not an image ProvenancePath recognises`, {
            status: res.status,
          });
        }
        return {
          bytes,
          details: {
            url: redact(opts.url),
            status: res.status,
            ...(res.headers.get("content-type") ? { contentType: res.headers.get("content-type")! } : {}),
            ...(served ? { fetchedInput: served.hits() } : {}),
            // A remote manifest named by the response rather than the file (C2PA's Link header).
            ...(c2paLinkFromHeader(res.headers.get("link"), url) ? { c2paManifest: c2paLinkFromHeader(res.headers.get("link"), url)! } : {}),
          },
        };
      } finally {
        await served?.close();
      }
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

const IPTC = "http://cv.iptc.org/newscodes/digitalsourcetype/";

/**
 * Signs the current asset with an earlier asset as its parent ingredient: the
 * remediation most diagnoses recommend. Lets a config show that a pipeline
 * which re-signs its derivatives keeps both the credential and its history.
 */
function resignAdapter(name: string, opts: Extract<StepConfig, { use: "resign" }>["with"], ctx: AdapterContext): Adapter {
  return {
    kind: "resign",
    async run(input) {
      const signer = ctx.signer;
      if (!signer) throw new StepError("no signer: set with.signer (chain and key), or use fixtures inputs to sign with their test signer");
      const parent = input.history?.get(opts.parent);
      if (!parent) throw new StepError(`parent "${opts.parent}" is not available`);
      const parentManifest = await input.detachedManifest?.(opts.parent);
      let sourceTypeUri: string | undefined;
      if (opts.keepSourceType) {
        const { Reader } = await import("@contentauth/c2pa-node");
        const { offlineContext } = await import("@provenancepath/fixtures");
        const mime = mimeTypeOf(sniffFormat(parent));
        try {
          const asset = mime ? { buffer: Buffer.from(parent), mimeType: mime } : undefined;
          const r = !asset
            ? null
            : parentManifest
              ? await Reader.fromManifestDataAndAsset(Buffer.from(parentManifest), asset, offlineContext())
              : await Reader.fromAsset(asset, offlineContext());
          const store = r?.json() as unknown as { active_manifest?: string; manifests?: Record<string, { assertions?: Array<{ label?: string; data?: { actions?: Array<{ digitalSourceType?: string }> } }> }> } | undefined;
          const active = store?.active_manifest ? store.manifests?.[store.active_manifest] : undefined;
          for (const a of active?.assertions ?? []) {
            if (!/^c2pa\.actions/.test(a.label ?? "")) continue;
            sourceTypeUri ??= a.data?.actions?.find((x) => x.digitalSourceType?.startsWith(IPTC))?.digitalSourceType;
          }
        } catch {
          /* parent has no readable credential: nothing to keep */
        }
      }
      let bytes: Buffer;
      try {
        bytes = await signDerived(input.bytes, parent, {
          signer,
          title: name,
          parentTitle: opts.parent,
          actions: opts.actions,
          ...(sourceTypeUri ? { sourceTypeUri } : {}),
          ...(parentManifest ? { parentManifest } : {}),
        });
      } catch (e) {
        throw new StepError(`signing failed: ${(e as Error).message.split("\n")[0]}`);
      }
      return { bytes: new Uint8Array(bytes), details: { parent: opts.parent, ...(sourceTypeUri ? { sourceType: sourceTypeUri.slice(IPTC.length) } : {}) } };
    },
  };
}
