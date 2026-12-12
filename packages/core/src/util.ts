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
  if (bytes.length >= 12 && ascii(bytes, 4, 4) === "ftyp") return bmffFlavour(bytes);
  if (looksLikeSvg(bytes)) return "svg";
  return "unknown";
}

const AVIF_BRANDS = new Set(["avif", "avis"]);
/** HEIF brands that name the codec; mif1/msf1/mif2 only say "some HEIF image" and may be AVIF. */
const HEIC_BRANDS = new Set(["heic", "heix", "hevc", "hevx", "heim", "heis", "hevm", "hevs"]);
const HEIF_GENERIC = new Set(["mif1", "msf1", "mif2"]);
const MP4_BRANDS = new Set(["isom", "iso2", "iso3", "iso4", "iso5", "iso6", "iso8", "iso9", "mp41", "mp42", "avc1", "dash", "M4V ", "mmp4", "3gp4", "3gp5", "3gp6", "3g2a"]);

/**
 * Tell AVIF, HEIF and MP4 apart by the ftyp box. The major brand decides when it
 * names one; compatible brands only break ties. QuickTime (`qt  `) is its own
 * format; audio-only M4A is not treated as video.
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
  if (major === "qt  ") return "mov";
  if (compatible.some((b) => AVIF_BRANDS.has(b))) return "avif";
  if (HEIF_GENERIC.has(major) || compatible.some((b) => HEIC_BRANDS.has(b) || HEIF_GENERIC.has(b))) return "heic";
  if (compatible.some((b) => MP4_BRANDS.has(b))) return "mp4";
  if (compatible.includes("qt  ")) return "mov";
  return "unknown";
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
