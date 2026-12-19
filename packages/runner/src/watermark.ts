/**
 * Watermark checks in pipelines: whether a step's output still decodes to the
 * watermark its input's manifest records. The decoding is done by an outside
 * command (see WatermarkTool in @provenancepath/softbinding).
 */
import type { MediaFormat, Observation, SoftBindingSummary, WatermarkCheck, WatermarkReading } from "@provenancepath/core";
import { WatermarkError, WatermarkTool } from "@provenancepath/softbinding";
import type { LoadedConfig } from "./config.js";

const EXT: Partial<Record<MediaFormat, string>> = { jpeg: "jpg", png: "png", webp: "webp", avif: "avif", heic: "heic", gif: "gif", tiff: "tif", svg: "svg", mp4: "mp4", mov: "mov", m4a: "m4a", mp3: "mp3", wav: "wav", flac: "flac" };

/** The config's watermark plug-in, run in the config's folder, if it has one. */
export function watermarkToolFor(loaded: LoadedConfig): WatermarkTool | undefined {
  const w = loaded.config.watermark;
  if (!w) return undefined;
  return new WatermarkTool({ ...(w.decode ? { decode: w.decode } : {}), ...(w.encode ? { encode: w.encode } : {}), ...(w.timeoutMs ? { timeoutMs: w.timeoutMs } : {}), cwd: loaded.baseDir });
}

/** The watermarks an asset's active manifest records (soft bindings of kind watermark, or unlisted, that can be used). */
export function recordedWatermarks(obs: Observation): SoftBindingSummary[] {
  return (obs.verification.activeManifest?.softBindings ?? []).filter((b) => b.kind !== "fingerprint" && !b.problem && b.alg && b.value);
}

/** Compares what a decoder read with the recorded watermarks. */
export function compareWatermark(reading: WatermarkReading, recorded: readonly SoftBindingSummary[]): WatermarkCheck {
  const same = recorded.filter((r) => r.alg === reading.alg);
  const ref = same[0] ?? recorded[0]!;
  const base = { alg: ref.alg, expected: ref.value, decoded: reading };
  if (!same.length) return { status: "not-checked", ...base, detail: `the decoder reads ${reading.alg}, and the input's manifest records only ${[...new Set(recorded.map((r) => r.alg))].join(", ")}` };
  if (!reading.found) return { status: "lost", ...base };
  const match = same.find((r) => r.value === reading.value);
  return match ? { status: "kept", alg: match.alg, expected: match.value, decoded: reading } : { status: "changed", ...base };
}

/** Decodes `bytes` and compares the result with the recorded watermarks; a decoder failure is kept as an error, not thrown. */
export async function checkWatermark(
  tool: WatermarkTool | undefined,
  bytes: Uint8Array,
  format: MediaFormat,
  recorded: readonly SoftBindingSummary[],
  signal?: AbortSignal,
): Promise<WatermarkCheck> {
  const ref = recorded[0]!;
  if (!tool?.canDecode) return { status: "not-checked", alg: ref.alg, expected: ref.value, detail: "no watermark decoder is configured (watermark.decode in the config, or --watermark-decoder)" };
  try {
    return compareWatermark(await tool.decodeBytes(bytes, EXT[format] ?? "bin", signal), recorded);
  } catch (e) {
    if (!(e instanceof WatermarkError)) throw e;
    return { status: "not-checked", alg: ref.alg, expected: ref.value, error: e.message };
  }
}
