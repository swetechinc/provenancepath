import { createHash } from "node:crypto";
import type { MediaFormat } from "./types.js";
import { MIME_TYPES } from "./types.js";

export function sha256Hex(...parts: Uint8Array[]): string {
  const h = createHash("sha256");
  for (const p of parts) h.update(p);
  return h.digest("hex");
}

/** Identify a media format from its leading bytes. Never trusts file extensions. */
export function sniffFormat(bytes: Uint8Array): MediaFormat {
  if (bytes.length >= 3 && bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff) return "jpeg";
  if (
    bytes.length >= 8 &&
    bytes[0] === 0x89 &&
    bytes[1] === 0x50 &&
    bytes[2] === 0x4e &&
    bytes[3] === 0x47 &&
    bytes[4] === 0x0d &&
    bytes[5] === 0x0a &&
    bytes[6] === 0x1a &&
    bytes[7] === 0x0a
  )
    return "png";
  if (bytes.length >= 12 && ascii(bytes, 0, 4) === "RIFF" && ascii(bytes, 8, 4) === "WEBP") return "webp";
  if (bytes.length >= 6 && (ascii(bytes, 0, 6) === "GIF87a" || ascii(bytes, 0, 6) === "GIF89a")) return "gif";
  if (bytes.length >= 4 && (ascii(bytes, 0, 4) === "II*\u0000" || ascii(bytes, 0, 4) === "MM\u0000*")) return "tiff";
  if (bytes.length >= 12 && ascii(bytes, 0, 4) === "RIFF" && ascii(bytes, 8, 4) === "WAVE") return "wav";
  if (bytes.length >= 12 && ascii(bytes, 4, 4) === "ftyp") return bmffFlavour(bytes);
  if (bytes.length >= 4 && ascii(bytes, 0, 4) === "fLaC") return "flac";
  if (bytes.length >= 10 && ascii(bytes, 0, 3) === "ID3") return afterId3(bytes);
  if (isMpegAudioAt(bytes, 0, 3)) return "mp3";
  if (looksLikeSvg(bytes)) return "svg";
  return "unknown";
}

const AVIF_BRANDS = new Set(["avif", "avis"]);
/** HEIF brands that name the codec; mif1/msf1/mif2 only say "some HEIF image" and may be AVIF. */
const HEIC_BRANDS = new Set(["heic", "heix", "hevc", "hevx", "heim", "heis", "hevm", "hevs"]);
const HEIF_GENERIC = new Set(["mif1", "msf1", "mif2"]);
const M4A_BRANDS = new Set(["M4A ", "M4B ", "M4P "]);
const MP4_BRANDS = new Set(["isom", "iso2", "iso3", "iso4", "iso5", "iso6", "iso8", "iso9", "mp41", "mp42", "avc1", "dash", "M4V ", "mmp4", "3gp4", "3gp5", "3gp6", "3g2a"]);

/**
 * Tell AVIF, HEIF and MP4 apart by the ftyp box. The major brand decides when it
 * names one; compatible brands only break ties. QuickTime (`qt  `) is its own
 * format, and so is M4A (by its major brand only), which is diagnosed as audio.
 */
function bmffFlavour(bytes: Uint8Array): MediaFormat {
  const size = ((bytes[0]! << 24) | (bytes[1]! << 16) | (bytes[2]! << 8) | bytes[3]!) >>> 0;
  const end = Math.min(bytes.length, size >= 16 ? size : 16);
  const major = ascii(bytes, 8, 4);
  const compatible: string[] = [];
  for (let o = 16; o + 4 <= end; o += 4) compatible.push(ascii(bytes, o, 4));
  if (AVIF_BRANDS.has(major)) return "avif";
  if (HEIC_BRANDS.has(major)) return "heic";
  if (MP4_BRANDS.has(major)) return "mp4";
  if (M4A_BRANDS.has(major)) return "m4a";
  if (major === "qt  ") return "mov";
  if (compatible.some((b) => AVIF_BRANDS.has(b))) return "avif";
  if (HEIF_GENERIC.has(major) || compatible.some((b) => HEIC_BRANDS.has(b) || HEIF_GENERIC.has(b))) return "heic";
  if (compatible.some((b) => MP4_BRANDS.has(b))) return "mp4";
  if (compatible.includes("qt  ")) return "mov";
  return "unknown";
}

/**
 * What follows one or more ID3v2 tags: FLAC (which C2PA signers prefix with an
 * ID3 tag to carry the manifest) or MPEG audio. ID3 alone says nothing about
 * the codec, so a tag followed by anything else is not recognised.
 */
function afterId3(bytes: Uint8Array): MediaFormat {
  let p = 0;
  for (let n = 0; n < 16 && p + 10 <= bytes.length && ascii(bytes, p, 3) === "ID3"; n++) {
    const size = ((bytes[p + 6]! & 0x7f) << 21) | ((bytes[p + 7]! & 0x7f) << 14) | ((bytes[p + 8]! & 0x7f) << 7) | (bytes[p + 9]! & 0x7f);
    p += 10 + size + (bytes[p + 3] === 4 && bytes[p + 5]! & 0x10 ? 10 : 0);
  }
  if (ascii(bytes, p, 4) === "fLaC") return "flac";
  // MPEG audio normally starts right after the tag, perhaps after zero padding: two frames in a row are enough there.
  let z = p;
  while (z < bytes.length && z < p + 4096 && bytes[z] === 0) z++;
  if (isMpegAudioAt(bytes, z, 2)) return "mp3";
  // Some writers leave other bytes before the first frame; further in, a chance match is likelier, so ask for three.
  for (let q = z + 1; q < Math.min(bytes.length, p + 4096); q++) if (isMpegAudioAt(bytes, q, 3)) return "mp3";
  return "unknown";
}

/**
 * `frames` MPEG-1/2/2.5 audio frame headers in a row starting at `p`, each
 * where the one before says it ends. A lone header (11 set bits and a few
 * valid fields) is easily chance. A file that ends after at least two frames
 * counts too.
 */
export function isMpegAudioAt(bytes: Uint8Array, p: number, frames = 2): boolean {
  let q = p;
  for (let n = 0; n < frames; n++) {
    if (q === bytes.length && n >= Math.min(2, frames)) return true;
    const len = mpegFrameLength(bytes, q);
    if (!len) return false;
    q += len;
  }
  return true;
}

const BITRATES: Record<string, number[]> = {
  "1-1": [0, 32, 64, 96, 128, 160, 192, 224, 256, 288, 320, 352, 384, 416, 448],
  "1-2": [0, 32, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320, 384],
  "1-3": [0, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320],
  "2-1": [0, 32, 48, 56, 64, 80, 96, 112, 128, 144, 160, 176, 192, 224, 256],
  "2-2": [0, 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160],
  "2-3": [0, 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160],
};
const RATES: Record<number, number[]> = { 3: [44100, 48000, 32000], 2: [22050, 24000, 16000], 0: [11025, 12000, 8000] };

/** The fields of an MPEG audio frame header, or undefined when the four bytes at `p` are not one (free-format bitrates are not supported). */
export function mpegFrameHeader(bytes: Uint8Array, p: number): { version: 1 | 2 | 25; layer: 1 | 2 | 3; bitrate: number; sampleRate: number; padding: number; channels: number; crc: boolean; length: number } | undefined {
  if (p + 4 > bytes.length || bytes[p] !== 0xff || (bytes[p + 1]! & 0xe0) !== 0xe0) return undefined;
  const v = (bytes[p + 1]! >> 3) & 3;
  const l = (bytes[p + 1]! >> 1) & 3;
  const b = bytes[p + 2]! >> 4;
  const r = (bytes[p + 2]! >> 2) & 3;
  if (v === 1 || l === 0 || b === 0 || b === 15 || r === 3) return undefined;
  const layer = (4 - l) as 1 | 2 | 3;
  const version = v === 3 ? 1 : v === 2 ? 2 : 25;
  const bitrate = BITRATES[`${version === 1 ? 1 : 2}-${layer}`]![b]! * 1000;
  const sampleRate = RATES[v]![r]!;
  const padding = (bytes[p + 2]! >> 1) & 1;
  const channels = bytes[p + 3]! >> 6 === 3 ? 1 : 2;
  const length =
    layer === 1
      ? (Math.floor((12 * bitrate) / sampleRate) + padding) * 4
      : Math.floor(((layer === 3 && version !== 1 ? 72 : 144) * bitrate) / sampleRate) + padding;
  return { version, layer, bitrate, sampleRate, padding, channels, crc: (bytes[p + 1]! & 1) === 0, length };
}

function mpegFrameLength(bytes: Uint8Array, p: number): number | undefined {
  const h = mpegFrameHeader(bytes, p);
  return h && h.length >= 4 ? h.length : undefined;
}

/** An SVG document: its root element is <svg>, after at most an XML declaration, comments and a DOCTYPE. */
function looksLikeSvg(bytes: Uint8Array): boolean {
  let head = ascii(bytes, 0, Math.min(bytes.length, 4096)).replace(/^\xEF\xBB\xBF/, "").trimStart();
  for (;;) {
    const before = head;
    head = head.replace(/^<\?xml[\s\S]*?\?>/, "").replace(/^<!--[\s\S]*?-->/, "").replace(/^<!DOCTYPE\s+svg[^>]*>/i, "").trimStart();
    if (head === before) break;
  }
  return /^<svg[\s>]/.test(head);
}

export function mimeTypeOf(format: MediaFormat): string | undefined {
  return format === "unknown" ? undefined : MIME_TYPES[format];
}

export function ascii(bytes: Uint8Array, offset: number, length: number): string {
  let s = "";
  for (let i = offset; i < offset + length && i < bytes.length; i++) s += String.fromCharCode(bytes[i] as number);
  return s;
}
