import { createHash } from "node:crypto";
import type { CarrierReport, StructureUnit } from "@provenancepath/core";
import { sha256Hex } from "@provenancepath/core";
import { inspectStore } from "./jumbf.js";
import { provenanceFromXmp } from "./xmp.js";

export interface RiffChunk extends StructureUnit {
  dataOffset: number;
  dataLength: number;
}

/** Chunks that determine decoded pixels. VP8X is excluded: its flags change when metadata is added. */
const ESSENCE_CHUNKS = new Set(["VP8 ", "VP8L", "ALPH", "ANIM", "ANMF"]);

export function parseWebp(buf: Uint8Array): { chunks: RiffChunk[]; problems: string[] } {
  const problems: string[] = [];
  const chunks: RiffChunk[] = [];
  const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  if (buf.length < 12) return { chunks, problems: ["file too short for RIFF header"] };
  const riffSize = dv.getUint32(4, true);
  const end = Math.min(buf.length, 8 + riffSize);
  if (8 + riffSize !== buf.length) problems.push(`RIFF size ${riffSize} does not match file length ${buf.length}`);
  let p = 12;
  while (p + 8 <= end) {
    const id = String.fromCharCode(buf[p]!, buf[p + 1]!, buf[p + 2]!, buf[p + 3]!);
    const len = dv.getUint32(p + 4, true);
    if (p + 8 + len > end) {
      problems.push(`chunk ${JSON.stringify(id)} at offset ${p} overruns the RIFF container`);
      break;
    }
    const padded = len + (len & 1);
    chunks.push({ id: id.trimEnd() || id, offset: p, length: 8 + padded, dataOffset: p + 8, dataLength: len });
    p += 8 + padded;
  }
  return { chunks, problems };
}

export function inspectWebp(buf: Uint8Array): CarrierReport {
  const { chunks, problems } = parseWebp(buf);
  const essence = createHash("sha256");
  let essenceSeen = false;
  let xmpPresent = false;
  let provenanceUrl: string | undefined;
  const stores: Array<{ index: number; bytes: Uint8Array; labels: string[] }> = [];
  const structure: StructureUnit[] = chunks.map((c, i) => {
    const unit: StructureUnit = { id: c.id, offset: c.offset, length: c.length };
    const data = buf.subarray(c.dataOffset, c.dataOffset + c.dataLength);
    const fourcc = String.fromCharCode(buf[c.offset]!, buf[c.offset + 1]!, buf[c.offset + 2]!, buf[c.offset + 3]!);
    if (fourcc === "C2PA") {
      const info = inspectStore(data);
      if (info.isC2paStore) {
        unit.c2pa = true;
        stores.push({ index: i, bytes: data, labels: info.manifestLabels });
        problems.push(...info.problems);
      }
    }
    if (fourcc === "XMP ") {
      unit.xmp = true;
      xmpPresent = true;
      provenanceUrl ??= provenanceFromXmp(Buffer.from(data).toString("utf8"));
    }
    if (ESSENCE_CHUNKS.has(fourcc)) {
      essence.update(buf.subarray(c.offset, c.offset + 4));
      essence.update(data);
      essenceSeen = true;
    }
    return unit;
  });
  if (stores.length > 1) problems.push(`${stores.length} C2PA stores found; only one is allowed`);
  const store = stores[0];
  return {
    format: "webp",
    size: buf.length,
    fileSha256: sha256Hex(buf),
    essenceSha256: essenceSeen ? essence.digest("hex") : null,
    wellFormed: problems.length === 0,
    problems,
    structure,
    c2pa: {
      present: !!store,
      ranges: store ? [{ offset: chunks[store.index]!.offset, length: chunks[store.index]!.length }] : [],
      ...(store ? { storeSha256: sha256Hex(store.bytes), storeLength: store.bytes.length } : {}),
      manifestLabels: store?.labels ?? [],
    },
    xmp: { present: xmpPresent, ...(provenanceUrl ? { provenanceUrl } : {}) },
  };
}

export function extractWebpStore(buf: Uint8Array): Uint8Array | undefined {
  for (const c of parseWebp(buf).chunks) {
    if (c.id !== "C2PA") continue;
    const data = buf.subarray(c.dataOffset, c.dataOffset + c.dataLength);
    if (inspectStore(data).isC2paStore) return new Uint8Array(data);
  }
  return undefined;
}

export function stripWebp(buf: Uint8Array): Uint8Array {
  const { chunks } = parseWebp(buf);
  const parts: Uint8Array[] = [buf.subarray(0, 12)];
  for (const c of chunks) {
    const data = buf.subarray(c.dataOffset, c.dataOffset + c.dataLength);
    if (c.id === "C2PA" && inspectStore(data).isC2paStore) continue;
    parts.push(buf.subarray(c.offset, c.offset + c.length));
  }
  const out = Buffer.concat(parts);
  out.writeUInt32LE(out.length - 8, 4);
  return out;
}

/** Flip one bit in the middle of the VP8/VP8L bitstream. RIFF has no checksum, so the container stays valid. */
export function tamperWebp(buf: Uint8Array): Uint8Array {
  const out = new Uint8Array(buf); // copy: Buffer#slice would share memory
  const c = parseWebp(out).chunks.find((x) => (x.id === "VP8" || x.id === "VP8L") && x.dataLength > 32);
  if (!c) throw new Error("no VP8/VP8L data to tamper with");
  const i = c.dataOffset + Math.floor(c.dataLength / 2);
  out[i] = out[i]! ^ 0x01;
  return out;
}

const WEBP_ESSENCE = new Set(["VP8", "VP8L", "ALPH", "ANIM", "ANMF"]);

/**
 * Replace the coded image chunks of `target` with those of `donor`, keeping
 * every other chunk (including the C2PA chunk) in place. The donor must have
 * the same canvas size and features. The result decodes normally, but its
 * pixels no longer match the manifest. Used to make decodable tampered fixtures.
 */
export function replaceWebpEssence(target: Uint8Array, donor: Uint8Array): Uint8Array {
  const t = parseWebp(target).chunks;
  const d = parseWebp(donor).chunks.filter((c) => WEBP_ESSENCE.has(c.id));
  if (d.length === 0) throw new Error("donor has no coded image data");
  const parts: Uint8Array[] = [target.subarray(0, 12)];
  let placed = false;
  for (const c of t) {
    if (WEBP_ESSENCE.has(c.id)) {
      if (!placed) parts.push(...d.map((x) => donor.subarray(x.offset, x.offset + x.length)));
      placed = true;
      continue;
    }
    parts.push(target.subarray(c.offset, c.offset + c.length));
  }
  if (!placed) throw new Error("target has no coded image data");
  const out = Buffer.concat(parts);
  out.writeUInt32LE(out.length - 8, 4);
  return out;
}
