/**
 * Audio and video features for the ISCC Audio-Code and Video-Code, read the
 * way iscc-sdk 0.9.7 reads them: a Chromaprint vector from `fpcalc` and
 * MPEG-7 frame signatures from FFmpeg's `signature` filter. Both tools run as
 * child processes on a temp file (execFile, no shell). Set
 * PROVENANCEPATH_FPCALC or PROVENANCEPATH_FFMPEG to use a binary that is not
 * on the PATH.
 */
import { execFile } from "node:child_process";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { promisify } from "node:util";

const execFileAsync = promisify(execFile);

/** Frames per second the signature filter sees (iscc-sdk's default video_fps). */
export const VIDEO_FPS = 5;
/** Default time limit for one tool run. Decoding a long file takes a while. */
export const MEDIA_TIMEOUT_MS = 300_000;

export const fpcalcBinary = (env: NodeJS.ProcessEnv = process.env) => env.PROVENANCEPATH_FPCALC || "fpcalc";
export const ffmpegBinary = (env: NodeJS.ProcessEnv = process.env) => env.PROVENANCEPATH_FFMPEG || "ffmpeg";

/**
 * A tool could not read a file. `unavailable` is true when the failure says
 * nothing about the file: the tool is missing, timed out, or has no decoder
 * for the codec.
 */
export class MediaToolError extends Error {
  constructor(
    message: string,
    readonly unavailable: boolean,
    readonly stderr = "",
  ) {
    super(message);
    this.name = "MediaToolError";
  }
}

const NO_DECODER = /decoder \(codec [^)]*\) not found|decoder not found|no decoder|unknown codec|no such filter/i;

async function run(file: string, args: string[], timeoutMs: number, cwd?: string): Promise<string> {
  try {
    const { stdout } = await execFileAsync(file, args, { timeout: timeoutMs, maxBuffer: 64 * 1024 * 1024, ...(cwd ? { cwd } : {}) });
    return stdout;
  } catch (e) {
    const err = e as NodeJS.ErrnoException & { stderr?: string; code?: string | number; killed?: boolean; signal?: string | null };
    if (err.code === "ENOENT") throw new MediaToolError(`command not found: ${file}`, true);
    const stderr = err.stderr ? String(err.stderr).trim().slice(0, 500) : "";
    if (err.killed) throw new MediaToolError(`${file} timed out after ${timeoutMs} ms`, true);
    // Stopped from outside, or not allowed to run: says nothing about the file.
    if (err.signal) throw new MediaToolError(`${file} was stopped by ${err.signal}`, true, stderr);
    if (err.code === "EACCES") throw new MediaToolError(`${file} could not be run: permission denied`, true);
    const why = err.code === "ERR_CHILD_PROCESS_STDIO_MAXBUFFER" ? "wrote more than 64 MB" : `exited with ${err.code}`;
    throw new MediaToolError(`${file} ${why}${stderr ? `: ${stderr}` : ""}`, NO_DECODER.test(stderr), stderr);
  }
}

/** Runs `fn` with `bytes` in a temp file named input.<ext>, then removes the folder. */
export async function withTempFile<T>(bytes: Uint8Array, ext: string, fn: (path: string, dir: string) => Promise<T>): Promise<T> {
  // Absolute, because FFmpeg runs inside this folder and a relative TMPDIR would no longer point at the file.
  const dir = await mkdtemp(join(resolve(tmpdir()), "provenancepath-"));
  try {
    const path = join(dir, `input.${ext}`);
    await writeFile(path, bytes);
    return await fn(path, dir);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}

export interface MediaToolOptions {
  timeoutMs?: number;
  env?: NodeJS.ProcessEnv;
}

/** The Chromaprint vector of an audio file: `fpcalc -raw -json -signed -length 0` (iscc_sdk.audio.audio_features_extract). */
export async function chromaprint(path: string, options: MediaToolOptions = {}): Promise<number[]> {
  let out: string;
  try {
    out = await run(fpcalcBinary(options.env), ["-raw", "-json", "-signed", "-length", "0", path], options.timeoutMs ?? MEDIA_TIMEOUT_MS);
  } catch (e) {
    // fpcalc exits with an error when the audio is too short to give any value.
    if (e instanceof MediaToolError && /empty fingerprint/i.test(e.stderr)) return [];
    throw e;
  }
  let parsed: { fingerprint?: unknown };
  try {
    parsed = JSON.parse(out);
  } catch {
    throw new MediaToolError("fpcalc did not print JSON", false);
  }
  const fp = parsed.fingerprint;
  if (!Array.isArray(fp) || !fp.every((v) => Number.isInteger(v))) throw new MediaToolError("fpcalc printed no fingerprint", false);
  return fp as number[];
}

/**
 * The binary MPEG-7 video signature of a file's video, as FFmpeg's signature
 * filter writes it at 5 frames per second (iscc_sdk.video.video_mp7sig_extract).
 * Undefined when the file has no video stream.
 */
export async function mp7Signature(path: string, dir: string, options: MediaToolOptions = {}): Promise<Uint8Array | undefined> {
  // The signature file is named relative to `dir`, so no path needs escaping inside the filter graph.
  const args = ["-nostdin", "-loglevel", "error", "-i", path, "-an", "-sn", "-dn", "-vf", `fps=fps=${VIDEO_FPS},signature=format=binary:filename=sig.bin`, "-f", "null", "-"];
  try {
    await run(ffmpegBinary(options.env), args, options.timeoutMs ?? MEDIA_TIMEOUT_MS, dir);
  } catch (e) {
    // With the audio left out, a file without video leaves FFmpeg nothing to write.
    if (e instanceof MediaToolError && /does not contain any stream/i.test(e.stderr)) return undefined;
    throw e;
  }
  try {
    return new Uint8Array(await readFile(join(dir, "sig.bin")));
  } catch {
    return undefined;
  }
}

/** One MPEG-7 frame signature: 380 values from 0 to 2, and when the frame was shown. */
export interface Mp7Frame {
  vector: Uint8Array;
  /** Seconds since the start, as a media time over its time unit. */
  elapsed: number;
  confidence: number;
}

const SIGELEM_SIZE = 380;

/** Decodes a binary MPEG-7 video signature into frame signatures (iscc_sdk.mp7.read_mp7_signature). */
export function readMp7Signature(data: Uint8Array): Mp7Frame[] {
  let pos = 0;
  const bits = (n: number) => {
    if (pos + n > data.length * 8) throw new Error("The MPEG-7 signature ends early");
    let v = 0;
    for (let i = 0; i < n; i++, pos++) v = v * 2 + ((data[pos >> 3]! >> (7 - (pos & 7))) & 1);
    return v;
  };
  pos += 129;
  const frames = bits(32);
  const timeUnit = bits(16);
  pos += 1 + 32 + 32;
  const segments = bits(32);
  pos += segments * (4 * 32 + 1 + 5 * 243) + 1;
  if (pos + frames * (1 + 32 + 8 + 40 + 8 * (SIGELEM_SIZE / 5)) > data.length * 8) throw new Error("The MPEG-7 signature ends early");
  const out: Mp7Frame[] = [];
  for (let f = 0; f < frames; f++) {
    pos += 1;
    const time = bits(32);
    const confidence = bits(8);
    pos += 5 * 8;
    const vector = new Uint8Array(SIGELEM_SIZE);
    for (let i = 0; i < SIGELEM_SIZE; i += 5) {
      // Each byte packs five values from 0 to 2, most significant first.
      let b = bits(8);
      for (let j = 4; j >= 0; j--) {
        vector[i + j] = b % 3;
        b = Math.floor(b / 3);
      }
    }
    out.push({ vector, elapsed: timeUnit ? time / timeUnit : 0, confidence });
  }
  return out;
}
