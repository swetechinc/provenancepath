import type { CarrierReport } from "@provenancepath/core";
import { sha256Hex, sniffFormat } from "@provenancepath/core";
import { extractJpegStore, inspectJpeg, stripJpeg, tamperJpeg } from "./jpeg.js";
import { extractPngStore, inspectPng, stripPng, tamperPng } from "./png.js";
import { extractWebpStore, inspectWebp, stripWebp, tamperWebp } from "./webp.js";

export * from "./jumbf.js";
import { inspectStore } from "./jumbf.js";
export * from "./xmp.js";
export { parseJpeg, app11Packets, reassembleJumbf, inspectJpeg, stripJpeg, extractJpegStore, tamperJpeg } from "./jpeg.js";
export { parsePng, inspectPng, stripPng, extractPngStore, tamperPng } from "./png.js";
export { parseWebp, inspectWebp, stripWebp, extractWebpStore, tamperWebp, replaceWebpEssence } from "./webp.js";

/** Inspect any supported container. Unknown formats get a minimal report instead of an error. */
export function inspect(bytes: Uint8Array): CarrierReport {
  const withManifestHashes = (r: CarrierReport): CarrierReport => {
    if (!r.c2pa.present) return r;
    const store = extractStore(bytes);
    return store ? { ...r, c2pa: { ...r.c2pa, manifestSha256: inspectStore(store).manifestSha256 } } : r;
  };
  switch (sniffFormat(bytes)) {
    case "jpeg":
      return withManifestHashes(inspectJpeg(bytes));
    case "png":
      return withManifestHashes(inspectPng(bytes));
    case "webp":
      return withManifestHashes(inspectWebp(bytes));
    default:
      return {
        format: "unknown",
        size: bytes.length,
        fileSha256: sha256Hex(bytes),
        essenceSha256: null,
        wellFormed: false,
        problems: ["unrecognised container format"],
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
    default:
      throw new Error("unsupported format");
  }
}

/** Flip one bit of coded image data while keeping the container well formed. */
export function tamperEssence(bytes: Uint8Array): Uint8Array {
  switch (sniffFormat(bytes)) {
    case "jpeg":
      return tamperJpeg(bytes);
    case "png":
      return tamperPng(bytes);
    case "webp":
      return tamperWebp(bytes);
    default:
      throw new Error("unsupported format");
  }
}
