import { createHash } from "node:crypto";
import type { MediaFormat, PixelFingerprint } from "@provenancepath/core";
import sharp from "sharp";

/** Formats whose pixels can be compared. SVG would be rasterized and video is not decoded, so neither is fingerprinted. */
const DECODABLE: ReadonlySet<MediaFormat> = new Set(["jpeg", "png", "webp", "avif", "heic", "gif", "tiff"]);
/** Larger images are not decoded, to keep a run's memory bounded. */
export const MAX_FINGERPRINT_PIXELS = 50_000_000;

/**
 * A hash of the decoded pixels, so a lossless re-compression (OptiPNG, a PNG
 * re-encoded as lossless WebP) can be told apart from a lossy re-encode even
 * though the coded data differs. Every frame is decoded, converted to 8- or
 * 16-bit RGBA in the sRGB colour space, and hashed with its size. Returns
 * undefined when the image cannot be decoded here (an HEVC HEIC without a
 * decoder, a damaged file, an image over the size limit).
 */
export async function pixelFingerprint(bytes: Uint8Array, format: MediaFormat): Promise<PixelFingerprint | undefined> {
  if (!DECODABLE.has(format)) return undefined;
  try {
    const img = sharp(bytes, { pages: -1, failOn: "none", limitInputPixels: MAX_FINGERPRINT_PIXELS });
    const meta = await img.metadata();
    const sixteen = meta.depth === "ushort";
    const { data, info } = await img
      .toColourspace(sixteen ? "rgb16" : "srgb")
      .ensureAlpha()
      .raw({ depth: sixteen ? "ushort" : "uchar" })
      .toBuffer({ resolveWithObject: true });
    const pages = meta.pages ?? 1;
    const h = createHash("sha256").update(`${info.width}x${info.height}x${info.channels}x${sixteen ? 16 : 8}\n`).update(data);
    return { width: info.width, height: pages > 1 ? Math.round(info.height / pages) : info.height, frames: pages, depth: sixteen ? 16 : 8, sha256: h.digest("hex") };
  } catch {
    return undefined;
  }
}
