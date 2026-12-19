/**
 * Watermark plug-ins. ProvenancePath does not carry a watermark model: it runs
 * an outside command that does (such as the TrustMark wrapper in
 * examples/trustmark), the way a `command` step runs a tool.
 *
 * The contract:
 *
 *   decode: argv with {input} (the image's path; appended when left out).
 *           The last line of stdout is one JSON object:
 *           {"alg": "com.adobe.trustmark.Q", "found": true, "value": "2*0101…", "confidence": 0.98}
 *           with "found": false (and no value) when there is no watermark.
 *   encode: argv with {input}, {output} (appended in that order when left out)
 *           and optionally {value}, the payload to embed (left out of argv when
 *           none is given, so the encoder makes one). It writes the marked image
 *           to {output} and prints {"alg": "…", "value": "…"} as its last line.
 *
 * `value` is written the way a manifest records it in a c2pa.soft-binding
 * block: the text, or base64 for bytes. Commands run with execFile, with no
 * shell, a timeout (default 120 s) and the caller's environment. Earlier lines
 * of stdout (a library's log) and anything on stderr are ignored, unless the
 * command fails, when stderr is quoted.
 */
import { execFile } from "node:child_process";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { WatermarkReading } from "@provenancepath/core";
import { SOFT_BINDING_LABEL } from "./binding.js";

export interface WatermarkToolOptions {
  /** argv of the decoder. */
  decode?: string[];
  /** argv of the encoder, for making test files. */
  encode?: string[];
  /** Per call. Default 120000 ms (a model can take a while to load). */
  timeoutMs?: number;
  /** Folder the commands run in. Default: the current folder. */
  cwd?: string;
}

/** The watermark an encoder embedded. */
export interface WatermarkMark {
  alg: string;
  value: string;
}

/** A watermark command was missing, failed, timed out or printed something that is not the contract's JSON. */
export class WatermarkError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "WatermarkError";
  }
}

export const DEFAULT_WATERMARK_TIMEOUT_MS = 120_000;
const MAX_STDOUT = 4 * 1024 * 1024;
const MAX_VALUE = 4096;

/**
 * Splits a command line into argv the way a shell would split words, with
 * single and double quotes and backslash escapes, but nothing else: no
 * variables, globs or pipes, because no shell runs it.
 */
export function splitCommand(line: string): string[] {
  const out: string[] = [];
  let word = "";
  let inWord = false;
  let quote: "'" | '"' | undefined;
  for (let i = 0; i < line.length; i++) {
    const c = line[i]!;
    if (quote === "'") {
      if (c === "'") quote = undefined;
      else word += c;
    } else if (quote === '"') {
      if (c === '"') quote = undefined;
      else if (c === "\\" && i + 1 < line.length && ['"', "\\"].includes(line[i + 1]!)) word += line[++i];
      else word += c;
    } else if (c === "'" || c === '"') {
      quote = c;
      inWord = true;
    } else if (c === "\\" && i + 1 < line.length) {
      word += line[++i];
      inWord = true;
    } else if (/\s/.test(c)) {
      if (inWord) out.push(word);
      word = "";
      inWord = false;
    } else {
      word += c;
      inWord = true;
    }
  }
  if (quote) throw new WatermarkError(`unclosed ${quote} in the command: ${line}`);
  if (inWord) out.push(word);
  return out;
}

export class WatermarkTool {
  readonly timeoutMs: number;

  constructor(readonly options: WatermarkToolOptions) {
    this.timeoutMs = options.timeoutMs ?? DEFAULT_WATERMARK_TIMEOUT_MS;
    if (options.decode && !options.decode.length) throw new WatermarkError("the watermark decoder command is empty");
    if (options.encode && !options.encode.length) throw new WatermarkError("the watermark encoder command is empty");
  }

  get canDecode(): boolean {
    return !!this.options.decode?.length;
  }

  get canEncode(): boolean {
    return !!this.options.encode?.length;
  }

  /** Reads the watermark of the image at `path`. */
  async decodeFile(path: string, signal?: AbortSignal): Promise<WatermarkReading> {
    const argv = this.options.decode;
    if (!argv?.length) throw new WatermarkError("no watermark decoder is configured");
    const args = withPlaceholders(argv, { "{input}": path });
    return parseReading(await this.exec(args, signal), args[0]!);
  }

  /** Reads the watermark of an image held in memory, through a temp file named with `ext`. */
  async decodeBytes(bytes: Uint8Array, ext: string, signal?: AbortSignal): Promise<WatermarkReading> {
    const dir = await mkdtemp(join(tmpdir(), "provenancepath-wm-"));
    try {
      const path = join(dir, `input.${/^[a-z0-9]+$/i.test(ext) ? ext : "bin"}`);
      await writeFile(path, bytes);
      return await this.decodeFile(path, signal);
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  }

  /** Embeds a watermark (`value`, or one the encoder makes) in `input`, writing `output`. */
  async encodeFile(input: string, output: string, value?: string, signal?: AbortSignal): Promise<WatermarkMark> {
    const argv = this.options.encode;
    if (!argv?.length) throw new WatermarkError("no watermark encoder is configured");
    const withValue = value === undefined ? argv.filter((a) => a !== "{value}") : argv;
    const args = withPlaceholders(withValue, { "{input}": input, "{output}": output, ...(value !== undefined ? { "{value}": value } : {}) });
    return parseMark(await this.exec(args, signal), args[0]!);
  }

  private async exec(args: string[], signal?: AbortSignal): Promise<string> {
    const [file, ...rest] = args;
    return new Promise((resolve, reject) => {
      execFile(
        file!,
        rest,
        { timeout: this.timeoutMs, maxBuffer: MAX_STDOUT, encoding: "utf8", ...(this.options.cwd ? { cwd: this.options.cwd } : {}), ...(signal ? { signal } : {}) },
        (e, stdout, stderr) => {
          if (!e) return resolve(stdout);
          const err = e as NodeJS.ErrnoException & { killed?: boolean; code?: string | number };
          const why =
            err.code === "ENOENT"
              ? "was not found"
              : err.code === "ERR_CHILD_PROCESS_STDIO_MAXBUFFER"
                ? `was stopped after writing more than ${MAX_STDOUT} bytes`
                : err.name === "AbortError"
                  ? "was cancelled"
                  : err.killed
                    ? `timed out after ${this.timeoutMs} ms`
                    : `exited with ${err.code}`;
          const tail = String(stderr ?? "").trim().split("\n").slice(-5).join("\n").slice(-500);
          reject(new WatermarkError(`watermark command ${file} ${why}${tail && err.code !== "ENOENT" ? `: ${tail}` : ""}`));
        },
      );
    });
  }
}

/**
 * Replaces placeholders in each argument, all in one pass, so a value that
 * holds "$&" or another placeholder's name is put in as it is. A placeholder
 * that appears nowhere is appended, in the order given.
 */
function withPlaceholders(argv: string[], values: Record<string, string>): string[] {
  const keys = Object.keys(values);
  if (!keys.length) return [...argv];
  const pattern = new RegExp(keys.map((k) => k.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).join("|"), "g");
  const out = argv.map((a) => a.replace(pattern, (m) => values[m] ?? m));
  for (const k of keys) if (!argv.some((a) => a.includes(k))) out.push(values[k]!);
  return out;
}

function lastJson(stdout: string, file: string): Record<string, unknown> {
  const line = stdout.split(/\r?\n/).map((l) => l.trim()).filter(Boolean).at(-1);
  if (!line) throw new WatermarkError(`watermark command ${file} printed nothing; it should print one JSON line`);
  let doc: unknown;
  try {
    doc = JSON.parse(line);
  } catch {
    throw new WatermarkError(`watermark command ${file} did not end with a JSON line: ${line.slice(0, 200)}`);
  }
  if (!doc || typeof doc !== "object" || Array.isArray(doc)) throw new WatermarkError(`watermark command ${file} printed JSON that is not an object`);
  return doc as Record<string, unknown>;
}

const goodValue = (v: unknown): v is string => typeof v === "string" && v.length > 0 && v.length <= MAX_VALUE && !/[\u0000-\u001f]/.test(v);

/** Checks a decoder's last line against the contract. */
export function parseReading(stdout: string, file = "decoder"): WatermarkReading {
  const doc = lastJson(stdout, file);
  if (!goodValue(doc.alg)) throw new WatermarkError(`watermark decoder ${file} gave no alg, or one that is too long or holds control characters`);
  if (typeof doc.found !== "boolean") throw new WatermarkError(`watermark decoder ${file} gave no found: true or false`);
  if (doc.found && !goodValue(doc.value)) throw new WatermarkError(`watermark decoder ${file} found a watermark but gave no usable value`);
  if (doc.confidence !== undefined && (typeof doc.confidence !== "number" || !Number.isFinite(doc.confidence))) {
    throw new WatermarkError(`watermark decoder ${file} gave a confidence that is not a number`);
  }
  return {
    alg: doc.alg,
    found: doc.found,
    ...(doc.found ? { value: doc.value as string } : {}),
    ...(typeof doc.confidence === "number" ? { confidence: doc.confidence } : {}),
  };
}

/** Checks an encoder's last line against the contract. */
export function parseMark(stdout: string, file = "encoder"): WatermarkMark {
  const doc = lastJson(stdout, file);
  if (!goodValue(doc.alg)) throw new WatermarkError(`watermark encoder ${file} gave no alg, or one that is too long or holds control characters`);
  if (!goodValue(doc.value)) throw new WatermarkError(`watermark encoder ${file} gave no usable value`);
  return { alg: doc.alg, value: doc.value };
}

/**
 * The c2pa.soft-binding assertion for an embedded watermark, with the value
 * as text, as Adobe's TrustMark C2PA example records it.
 */
export function watermarkSoftBindingAssertion(mark: WatermarkMark) {
  return { label: SOFT_BINDING_LABEL, data: { alg: mark.alg, blocks: [{ scope: {}, value: mark.value }] } };
}
