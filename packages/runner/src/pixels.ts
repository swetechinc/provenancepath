import { createHash } from "node:crypto";
import type { MediaFormat, PixelFingerprint } from "@provenancepath/core";
import sharp from "sharp";

/** Formats whose pixels can be compared. SVG would be rasterized and video is not decoded, so neither is fingerprinted. */
const DECODABLE: ReadonlySet<MediaFormat> = new Set(["jpeg", "png", "webp", "avif", "heic", "gif", "tiff"]);
/**
 * Images whose decoded samples would take more than this many bytes are not
 * decoded. With several cases running at once, this keeps the extra memory a
 * run needs to a few hundred megabytes per case.
 */
export const MAX_FINGERPRINT_BYTES = 256 * 1024 * 1024;

/**
 * A hash of the stored pixel samples, so a lossless re-compression (OptiPNG,
 * jpegtran -optimize, a PNG re-encoded as lossless WebP) can be told apart from
 * a lossy re-encode even though the coded data differs.
 *
 * The samples are hashed as stored, with no colour management: a conversion to
 * sRGB maps different values to the same output, so it could call a real
 * change "identical". Grey is expanded to RGB and a missing alpha channel is
 * added, so palette, grey and truecolour storage of the same picture match;
 * CMYK keeps its four bands. Frame timing and the loop count are part of the
 * hash, and the embedded ICC profile is hashed on its own, because changing
 * either changes what a viewer shows. Returns undefined when the image cannot be decoded here (an
 * HEVC HEIC without a decoder, a damaged file, float or 32-bit samples, an
 * image over the size limit).
 */
export async function pixelFingerprint(bytes: Uint8Array, format: MediaFormat): Promise<PixelFingerprint | undefined> {
  if (!DECODABLE.has(format)) return undefined;
  try {
    const img = sharp(bytes, { pages: -1, failOn: "none", limitInputPixels: false });
    const meta = await img.metadata();
    const depth = meta.depth === "uchar" || meta.depth === "char" ? 8 : meta.depth === "ushort" || meta.depth === "short" ? 16 : undefined;
    if (!depth || !meta.width || !meta.height) return undefined;
    const frames = meta.pages ?? 1;
    const frameHeight = meta.pageHeight ?? meta.height / frames;
    const cmyk = meta.space === "cmyk";
    if (meta.width * meta.height * 4 * (depth / 8) > MAX_FINGERPRINT_BYTES) return undefined;
    const { data, info } = await img
      .keepIccProfile()
      .raw({ depth: depth === 16 ? "ushort" : "uchar" })
      .toBuffer({ resolveWithObject: true });
    const rgba = cmyk ? data : toRgba(data, info.channels, depth);
    const h = createHash("sha256");
    h.update(`${cmyk ? "cmyk" : "rgba"} ${info.width}x${info.height} ${depth}\n`);
    if (frames > 1) h.update(`frames ${frames} delay ${(meta.delay ?? []).join(",")} loop ${meta.loop ?? ""}\n`);
    h.update(rgba);
    const icc = meta.icc ? createHash("sha256").update(meta.icc).digest("hex") : null;
    return { width: info.width, height: frameHeight, frames, depth, sha256: h.digest("hex"), icc };
  } catch {
    return undefined;
  }
}

/** Expand grey (1 or 2 bands) and RGB (3 bands) samples to RGBA, so the same picture hashes the same however it is stored. */
function toRgba(data: Buffer, channels: number, depth: 8 | 16): Buffer {
  if (channels === 4) return data;
  const size = depth / 8;
  const opaque = depth === 16 ? 0xffff : 0xff;
  const pixels = data.length / (channels * size);
  const out = Buffer.alloc(pixels * 4 * size);
  const read = (i: number) => (size === 2 ? data.readUInt16LE(i * 2) : data[i]!);
  const write = (i: number, v: number) => (size === 2 ? out.writeUInt16LE(v, i * 2) : (out[i] = v));
  for (let p = 0; p < pixels; p++) {
    const s = p * channels;
    const d = p * 4;
    if (channels <= 2) {
      const g = read(s);
      write(d, g);
      write(d + 1, g);
      write(d + 2, g);
      write(d + 3, channels === 2 ? read(s + 1) : opaque);
    } else {
      write(d, read(s));
      write(d + 1, read(s + 1));
      write(d + 2, read(s + 2));
      write(d + 3, opaque);
    }
  }
  return out;
}
