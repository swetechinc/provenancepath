import type { CarrierReport } from "@provenancepath/core";
import { sha256Hex, sniffFormat } from "@provenancepath/core";
import { extractJpegStore, inspectJpeg, stripJpeg, tamperJpeg } from "./jpeg.js";
import { extractPngStore, inspectPng, stripPng, tamperPng } from "./png.js";
import { extractWebpStore, inspectWebp, stripWebp, tamperWebp } from "./webp.js";
import { extractBmffStore, inspectBmff, stripBmff, tamperBmff } from "./bmff.js";
import { extractFlacStore, extractMp3Store, extractWavStore, inspectFlac, inspectMp3, inspectWav, stripFlac, stripMp3, stripWav, tamperFlac, tamperMp3, tamperWav } from "./audio.js";

export * from "./jumbf.js";
import { inspectStore } from "./jumbf.js";
export * from "./xmp.js";
export * from "./cbor.js";
export { verifySegmentProofs, checkMerkleProof, bmffExclusionHash, type SegmentProofReport, type SegmentProblem, type SegmentProblemCode } from "./segments.js";
export { mp4Tracks, tracksEssence, mediaTracks, shiftMp4Offsets, MAX_SAMPLE_HASHES, MAX_AUDIO_HASHES } from "./mp4.js";
export { parseJpeg, app11Packets, reassembleJumbf, inspectJpeg, stripJpeg, extractJpegStore, tamperJpeg } from "./jpeg.js";
export { parsePng, inspectPng, stripPng, extractPngStore, tamperPng } from "./png.js";
export { parseWebp, inspectWebp, stripWebp, extractWebpStore, tamperWebp, replaceWebpEssence } from "./webp.js";
export { trimAudio, inspectMp3, inspectWav, inspectFlac, extractMp3Store, extractWavStore, extractFlacStore, stripMp3, stripWav, stripFlac, tamperMp3, tamperWav, tamperFlac } from "./audio.js";
export { parseId3, leadingId3, type Id3Tag, type Id3Frame } from "./id3.js";
export { parseBmff, inspectBmff, stripBmff, extractBmffStore, tamperBmff, replaceBmffEssence, ilocExtents, itemTypes, shiftIloc } from "./bmff.js";

const C2PA_STORE_UUID = Uint8Array.from([0x63, 0x32, 0x70, 0x61, 0x00, 0x11, 0x00, 0x10, 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71]);

/** Whether the bytes contain a C2PA store description anywhere. Used for formats that are not parsed. */
export function containsC2paStore(bytes: Uint8Array): boolean {
  return Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength).indexOf(C2PA_STORE_UUID) >= 0;
}

const NAMES: Record<string, string> = { gif: "GIF", tiff: "TIFF", svg: "SVG" };

/** Inspect any supported container. Unknown formats get a minimal report instead of an error. */
export function inspect(bytes: Uint8Array): CarrierReport {
  const withManifestHashes = (r: CarrierReport): CarrierReport => {
    if (!r.c2pa.present) return r;
    const store = extractStore(bytes);
    return store ? { ...r, c2pa: { ...r.c2pa, manifestSha256: inspectStore(store).manifestSha256 } } : r;
  };
  const format = sniffFormat(bytes);
  switch (format) {
    case "jpeg":
      return withManifestHashes(inspectJpeg(bytes));
    case "png":
      return withManifestHashes(inspectPng(bytes));
    case "webp":
      return withManifestHashes(inspectWebp(bytes));
    case "avif":
    case "heic":
    case "mp4":
    case "mov":
    case "m4a":
      return withManifestHashes(inspectBmff(bytes, format));
    case "mp3":
      return withManifestHashes(inspectMp3(bytes));
    case "wav":
      return withManifestHashes(inspectWav(bytes));
    case "flac":
      return withManifestHashes(inspectFlac(bytes));
    case "gif":
    case "tiff":
    case "svg":
      return {
        format,
        size: bytes.length,
        fileSha256: sha256Hex(bytes),
        essenceSha256: null,
        wellFormed: true,
        problems: [],
        limited: `ProvenancePath does not parse ${NAMES[format]} files byte by byte; the C2PA engine still verifies the credential`,
        structure: [],
        c2pa: { present: containsC2paStore(bytes), ranges: [], manifestLabels: [] },
        xmp: { present: false },
      };
    default:
      return {
        format: "unknown",
        size: bytes.length,
        fileSha256: sha256Hex(bytes),
        essenceSha256: null,
        wellFormed: false,
        problems: ["not a format ProvenancePath recognises"],
        structure: [],
        c2pa: { present: false, ranges: [], manifestLabels: [] },
        xmp: { present: false },
      };
  }
}

/** The raw C2PA manifest store (a JUMBF superbox), if the asset embeds one. */
export function extractStore(bytes: Uint8Array): Uint8Array | undefined {
  switch (sniffFormat(bytes)) {
    case "jpeg":
      return extractJpegStore(bytes);
    case "png":
      return extractPngStore(bytes);
    case "webp":
      return extractWebpStore(bytes);
    case "avif":
    case "heic":
    case "mp4":
    case "mov":
    case "m4a":
      return extractBmffStore(bytes);
    case "mp3":
      return extractMp3Store(bytes);
    case "wav":
      return extractWavStore(bytes);
    case "flac":
      return extractFlacStore(bytes);
    default:
      return undefined;
  }
}

/** Remove embedded C2PA stores and nothing else. Useful to simulate "metadata-only" stripping. */
export function stripC2pa(bytes: Uint8Array): Uint8Array {
  switch (sniffFormat(bytes)) {
    case "jpeg":
      return stripJpeg(bytes);
    case "png":
      return stripPng(bytes);
    case "webp":
      return stripWebp(bytes);
    case "avif":
    case "heic":
    case "mp4":
    case "mov":
    case "m4a":
      return stripBmff(bytes);
    case "mp3":
      return stripMp3(bytes);
    case "wav":
      return stripWav(bytes);
    case "flac":
      return stripFlac(bytes);
    default:
      throw new Error("unsupported format");
  }
}

/** Flip one bit of coded image, video or audio data while keeping the container well formed. */
export function tamperEssence(bytes: Uint8Array): Uint8Array {
  switch (sniffFormat(bytes)) {
    case "jpeg":
      return tamperJpeg(bytes);
    case "png":
      return tamperPng(bytes);
    case "webp":
      return tamperWebp(bytes);
    case "avif":
    case "heic":
    case "mp4":
    case "mov":
    case "m4a":
      return tamperBmff(bytes);
    case "mp3":
      return tamperMp3(bytes);
    case "wav":
      return tamperWav(bytes);
    case "flac":
      return tamperFlac(bytes);
    default:
      throw new Error("unsupported format");
  }
}
