/**
 * ISCC soft bindings (IEP-0020) for C2PA: making the `c2pa.soft-binding`
 * assertion for a file, reading one back from a manifest, and checking whether
 * a file still matches it.
 */
import type { SoftBindingCheck } from "@provenancepath/core";
import { softBindingKind, type SoftBindingKind } from "./algorithms.js";
import {
  ContentSubType,
  DEFAULT_THRESHOLD,
  MainType,
  compareSeqs,
  decodeSeq,
  encodeSeq,
  hashInstance,
  isFeaturelessImage,
  softHashAudio,
  softHashData,
  softHashImage,
  softHashVideo,
  unitToString,
  type IsccUnit,
  type SeqComparison,
} from "./iscc.js";
import { MediaToolError, chromaprint, mp7Signature, readMp7Signature, withTempFile, type MediaToolOptions } from "./media.js";
import { normalizeImage } from "./normalize.js";

export const ISCC_ALG = "io.iscc.v0";
export const SOFT_BINDING_LABEL = "c2pa.soft-binding";
const IEP_0020_URL = "https://ieps.iscc.codes/iep-0020/";

/** The ISCC units of a file and the ISCC-SEQ made from them. */
export interface Fingerprint {
  /**
   * Content-Code (an Image-Code for images, a Video-Code for video, an
   * Audio-Code for audio; left out when it cannot be made), Data-Code and
   * Instance-Code, in that order.
   */
  units: IsccUnit[];
  /** The units as canonical "ISCC:" strings. */
  codes: string[];
  /** ISCC-SEQ bytes: the value of the soft binding block. */
  seq: Uint8Array;
  /** The ISCC-SEQ in base64 with padding, as the Soft Binding Resolution API takes it. */
  base64: string;
  /** Why there is no Image-Code, when the file is an image without one. */
  /** "undecodable": this machine has no decoder for the image, or it is past the pixel limit; "featureless": a blank image. */
  imageNote?: "featureless" | "undecodable";
  /**
   * Why there is no Audio-Code or Video-Code, when the file is audio or video
   * without one. "undecodable": this machine could not read it (fpcalc or
   * FFmpeg is missing, has no decoder for it, or timed out); "featureless":
   * it was read but gave nothing to hash (too short, or no frames).
   */
  contentNote?: "featureless" | "undecodable";
  /** What went wrong, when contentNote is set. */
  contentDetail?: string;
}

export interface FingerprintOptions extends MediaToolOptions {
  /** Leave out the Audio-Code and Video-Code, so no tool is run. */
  skipMedia?: boolean;
}

const NOT_DECODABLE_HERE = /exceeds pixel limit|has not been built in|unsupported (codec|compression|image format)|no (suitable )?decoder|not a known file format|unsupported file format/i;
const IMAGE_FORMATS = new Set(["jpeg", "png", "webp", "avif", "gif", "tiff", "heic", "svg"]);
const VIDEO_FORMATS = new Set(["mp4", "mov"]);
const AUDIO_FORMATS = new Set(["mp3", "wav", "flac", "m4a"]);

/**
 * Computes the ISCC soft binding units of `bytes` with 256-bit bodies, as
 * iscc-sdk 0.9.7 does without its optional Meta-Code and Semantic-Code.
 * `format` decides which Content-Code is tried: an Image-Code for images (pass
 * "unknown" to try one), a Video-Code for MP4 and QuickTime (an Audio-Code
 * when the file has no video), an Audio-Code for MP3, WAV, FLAC and M4A.
 * Audio and video need fpcalc and FFmpeg; without them the file gets only its
 * Data-Code and Instance-Code, and contentNote says why.
 */
export async function fingerprint(bytes: Uint8Array, format: string = "unknown", options: FingerprintOptions = {}): Promise<Fingerprint> {
  const units: IsccUnit[] = [];
  let imageNote: Fingerprint["imageNote"];
  let content: Awaited<ReturnType<typeof mediaContentUnit>> = {};
  if (!options.skipMedia && (VIDEO_FORMATS.has(format) || AUDIO_FORMATS.has(format))) {
    content = await mediaContentUnit(bytes, format, options);
    if (content.unit) units.push(content.unit);
  }
  if (IMAGE_FORMATS.has(format) || format === "unknown") {
    try {
      const image: IsccUnit = {
        mainType: MainType.CONTENT,
        subType: ContentSubType.IMAGE,
        version: 0,
        bits: 256,
        body: softHashImage(await normalizeImage(bytes)),
      };
      if (isFeaturelessImage(image)) imageNote = "featureless";
      else units.push(image);
    } catch (e) {
      // A machine without the decoder (HEVC for HEIC), or an image past the pixel limit, is not a
      // verdict on the image. A corrupt file is: it gets no Image-Code, and scores on its bytes.
      if (format !== "unknown" && NOT_DECODABLE_HERE.test((e as Error)?.message ?? "")) imageNote = "undecodable";
    }
  }
  units.push({ mainType: MainType.DATA, subType: 0, version: 0, bits: 256, body: softHashData(bytes) });
  units.push({ mainType: MainType.INSTANCE, subType: 0, version: 0, bits: 256, body: hashInstance(bytes) });
  const seq = encodeSeq(units);
  return {
    units,
    codes: units.map(unitToString),
    seq,
    base64: Buffer.from(seq).toString("base64"),
    ...(imageNote ? { imageNote } : {}),
    ...(content.note ? { contentNote: content.note, contentDetail: content.detail } : {}),
  };
}

/**
 * The Video-Code or Audio-Code of a video or audio file. A tool that is
 * missing, has no decoder or times out says nothing about the file, so that
 * is "undecodable"; a file the tool rejects outright gets no unit and no note,
 * like a corrupt image.
 */
async function mediaContentUnit(bytes: Uint8Array, format: string, options: MediaToolOptions): Promise<{ unit?: IsccUnit; note?: "featureless" | "undecodable"; detail?: string }> {
  const unit = (subType: number, body: Uint8Array): IsccUnit => ({ mainType: MainType.CONTENT, subType, version: 0, bits: 256, body });
  try {
    return await withTempFile(bytes, format, async (path, dir) => {
      if (VIDEO_FORMATS.has(format)) {
        const sig = await mp7Signature(path, dir, options);
        if (sig) {
          const frames = readMp7Signature(sig);
          if (!frames.length) return { note: "featureless", detail: "the video has no frames" };
          return { unit: unit(ContentSubType.VIDEO, softHashVideo(frames.map((f) => f.vector))) };
        }
        // No video stream: an MP4 or QuickTime file with sound only is fingerprinted as audio.
      }
      const cv = await chromaprint(path, options);
      if (!cv.length) return { note: "featureless", detail: "the audio is too short to fingerprint" };
      return { unit: unit(ContentSubType.AUDIO, softHashAudio(cv)) };
    });
  } catch (e) {
    if (e instanceof MediaToolError && e.unavailable) return { note: "undecodable", detail: e.message };
    return {};
  }
}

/**
 * The `c2pa.soft-binding` assertion for a manifest definition. Compute it from
 * the file exactly as it will be signed, before the manifest is embedded. The
 * value is a list of byte values, which c2pa-rs stores as a CBOR byte string.
 */
export function isccSoftBindingAssertion(fp: Fingerprint, generator = { name: "provenancepath", version: "0" }) {
  return {
    label: SOFT_BINDING_LABEL,
    data: {
      alg: ISCC_ALG,
      blocks: [{ scope: {}, value: Array.from(fp.seq) }],
      bindingMetadata: { informationalUrl: IEP_0020_URL, "io.iscc.generator": generator },
    },
  };
}

/** One soft binding found in a manifest. */
export interface SoftBindingEntry {
  alg: string;
  kind: SoftBindingKind | "unlisted";
  /** Byte values, when the block holds bytes. */
  bytes?: Uint8Array;
  /** Text, when the block holds text (TrustMark writes its payload as text). */
  text?: string;
  /** Why a block was not usable, when it was not. */
  problem?: string;
}

/**
 * Reads a block value as the manifest reader gives it: a list of byte values,
 * a byte string shown as "b64'…'", or text.
 */
export function blockValue(value: unknown): { bytes?: Uint8Array; text?: string } {
  if (value instanceof Uint8Array) return { bytes: value };
  if (Array.isArray(value) && value.every((v) => Number.isInteger(v) && v >= 0 && v <= 255)) return { bytes: Uint8Array.from(value) };
  if (typeof value === "string") {
    const m = /^b64'([A-Za-z0-9+/]*={0,2})'$/.exec(value);
    if (m) return { bytes: Uint8Array.from(Buffer.from(m[1]!, "base64")) };
    return { text: value };
  }
  return {};
}

/**
 * The soft bindings in a manifest's assertions (as the C2PA reader's JSON
 * lists them). Labels may carry an instance suffix, as in c2pa.soft-binding__1.
 */
export function softBindingsOf(assertions: ReadonlyArray<{ label?: string; data?: unknown }>): SoftBindingEntry[] {
  const out: SoftBindingEntry[] = [];
  for (const a of assertions) {
    if (!a.label || !/^c2pa\.soft-binding(__\d+)?$/.test(a.label)) continue;
    const data = (a.data ?? {}) as { alg?: unknown; blocks?: unknown };
    const alg = typeof data.alg === "string" ? data.alg : "";
    const blocks = Array.isArray(data.blocks) ? data.blocks : [];
    if (!alg) {
      out.push({ alg: "", kind: "unlisted", problem: "The assertion names no algorithm." });
      continue;
    }
    if (!blocks.length) out.push({ alg, kind: softBindingKind(alg), problem: "The assertion has no blocks." });
    for (const block of blocks as Array<{ scope?: unknown; value?: unknown }>) {
      const entry: SoftBindingEntry = { alg, kind: softBindingKind(alg), ...blockValue(block?.value) };
      if (alg === ISCC_ALG) {
        const scope = block?.scope;
        if (scope && typeof scope === "object" && Object.keys(scope).length) entry.problem = "IEP-0020 says to ignore a block with a non-empty scope.";
        else if (!entry.bytes) entry.problem = "An io.iscc.v0 value must be bytes, not text.";
        else {
          try {
            decodeSeq(entry.bytes);
          } catch (e) {
            entry.problem = `The value is not a valid ISCC-SEQ: ${(e as Error).message}.`;
          }
        }
      } else if (!entry.bytes && entry.text === undefined) entry.problem = "The block has no value.";
      out.push(entry);
    }
  }
  return out;
}

/** How well a file matches an ISCC soft binding. */
export interface IsccMatch extends SeqComparison {
  /** The IEP-0020 threshold used. */
  threshold: number;
  /** Score at or above the threshold: a lookup by fingerprint would find the manifest. */
  matches: boolean;
  /** The Image-Code similarity alone, when both sides have one. */
  imageSimilarity?: number;
  /** The best Content-Code similarity (image, audio or video), when both sides have one of the same kind. */
  contentSimilarity?: number;
}

export function matchIscc(stored: Uint8Array | IsccUnit[], fp: Fingerprint, threshold = DEFAULT_THRESHOLD): IsccMatch {
  const units = stored instanceof Uint8Array ? decodeSeq(stored) : stored;
  const cmp = compareSeqs(units, fp.units);
  const image = cmp.pairs.find((p) => p.mainType === MainType.CONTENT && p.subType === ContentSubType.IMAGE);
  const content = cmp.pairs.filter((p) => p.mainType === MainType.CONTENT).map((p) => p.similarity);
  return {
    ...cmp,
    threshold,
    matches: cmp.score >= threshold,
    ...(image ? { imageSimilarity: image.similarity } : {}),
    ...(content.length ? { contentSimilarity: Math.max(...content) } : {}),
  };
}

/** The check a verifier reports: how a file scores against a stored ISCC soft binding. */
export function softBindingCheck(stored: Uint8Array | IsccUnit[], fp: Fingerprint, threshold = DEFAULT_THRESHOLD): SoftBindingCheck {
  const m = matchIscc(stored, fp, threshold);
  return {
    alg: ISCC_ALG,
    score: m.score,
    threshold: m.threshold,
    matches: m.matches,
    ...(m.imageSimilarity !== undefined ? { imageSimilarity: m.imageSimilarity } : {}),
    ...(fp.imageNote ? { imageNote: fp.imageNote } : {}),
    ...(fp.contentNote ? { contentNote: fp.contentNote } : {}),
  };
}
