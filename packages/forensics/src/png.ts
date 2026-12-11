import { createHash } from "node:crypto";
import { crc32, inflateSync } from "node:zlib";
import type { CarrierReport, StructureUnit } from "@provenancepath/core";
import { sha256Hex } from "@provenancepath/core";
import { inspectStore } from "./jumbf.js";
import { provenanceFromXmp } from "./xmp.js";

export interface PngChunk extends StructureUnit {
  dataOffset: number;
  dataLength: number;
  crcOk: boolean;
}

/** Chunks that determine decoded pixels. Everything else is metadata. */
const ESSENCE_CHUNKS = new Set(["IHDR", "PLTE", "tRNS", "IDAT", "acTL", "fcTL", "fdAT"]);

export function parsePng(buf: Uint8Array): { chunks: PngChunk[]; problems: string[] } {
  const problems: string[] = [];
  const chunks: PngChunk[] = [];
  let p = 8;
  const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  let sawEnd = false;
  while (p + 12 <= buf.length) {
    const len = dv.getUint32(p);
    const id = String.fromCharCode(buf[p + 4]!, buf[p + 5]!, buf[p + 6]!, buf[p + 7]!);
    if (p + 12 + len > buf.length) {
      problems.push(`chunk ${id} at offset ${p} overruns the file`);
      break;
    }
    const crcStored = dv.getUint32(p + 8 + len);
    const crcOk = crc32(buf.subarray(p + 4, p + 8 + len)) >>> 0 === crcStored;
    if (!crcOk) problems.push(`chunk ${id} at offset ${p} has a bad CRC`);
    chunks.push({ id, offset: p, length: 12 + len, dataOffset: p + 8, dataLength: len, crcOk });
    p += 12 + len;
    if (id === "IEND") {
      sawEnd = true;
      break;
    }
  }
  if (!sawEnd) problems.push("missing IEND chunk");
  if (p < buf.length && sawEnd) problems.push(`${buf.length - p} bytes after IEND`);
  return { chunks, problems };
}

function xmpFromItxt(data: Uint8Array): string | undefined {
  const nul = data.indexOf(0);
  if (nul < 0) return undefined;
  const keyword = Buffer.from(data.subarray(0, nul)).toString("latin1");
  if (keyword !== "XML:com.adobe.xmp") return undefined;
  const compressed = data[nul + 1] === 1;
  let q = nul + 3;
  const langEnd = data.indexOf(0, q);
  if (langEnd < 0) return undefined;
  const transEnd = data.indexOf(0, langEnd + 1);
  if (transEnd < 0) return undefined;
  q = transEnd + 1;
  const text = data.subarray(q);
  try {
    return Buffer.from(compressed ? inflateSync(text) : text).toString("utf8");
  } catch {
    return undefined;
  }
}

export function inspectPng(buf: Uint8Array): CarrierReport {
  const { chunks, problems } = parsePng(buf);
  const essence = createHash("sha256");
  let essenceSeen = false;
  let xmpPresent = false;
  let provenanceUrl: string | undefined;
  const stores: Array<{ index: number; bytes: Uint8Array; labels: string[] }> = [];
  const structure: StructureUnit[] = chunks.map((c, i) => {
    const unit: StructureUnit = { id: c.id, offset: c.offset, length: c.length };
    const data = buf.subarray(c.dataOffset, c.dataOffset + c.dataLength);
    if (c.id === "caBX") {
      const info = inspectStore(data);
      if (info.isC2paStore) {
        unit.c2pa = true;
        stores.push({ index: i, bytes: data, labels: info.manifestLabels });
        problems.push(...info.problems);
      }
    }
    if (c.id === "iTXt") {
      const x = xmpFromItxt(data);
      if (x !== undefined) {
        unit.xmp = true;
        xmpPresent = true;
        provenanceUrl ??= provenanceFromXmp(x);
      }
    }
    if (ESSENCE_CHUNKS.has(c.id)) {
      // Hash chunk type + data, not the CRC or the split of IDAT boundaries' headers.
      if (c.id !== "IDAT") essence.update(buf.subarray(c.offset + 4, c.offset + 8));
      essence.update(data);
      essenceSeen = true;
    }
    return unit;
  });
  if (stores.length > 1) problems.push(`${stores.length} C2PA stores found; only one is allowed`);
  const store = stores[0];
  return {
    format: "png",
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

export function extractPngStore(buf: Uint8Array): Uint8Array | undefined {
  const { chunks } = parsePng(buf);
  for (const c of chunks) {
    if (c.id !== "caBX") continue;
    const data = buf.subarray(c.dataOffset, c.dataOffset + c.dataLength);
    if (inspectStore(data).isC2paStore) return new Uint8Array(data);
  }
  return undefined;
}

export function stripPng(buf: Uint8Array): Uint8Array {
  const { chunks } = parsePng(buf);
  const parts: Uint8Array[] = [buf.subarray(0, 8)];
  let cursor = 8;
  for (const c of chunks) {
    const data = buf.subarray(c.dataOffset, c.dataOffset + c.dataLength);
    const drop = c.id === "caBX" && inspectStore(data).isC2paStore;
    if (drop) {
      parts.push(buf.subarray(cursor, c.offset));
      cursor = c.offset + c.length;
    }
  }
  parts.push(buf.subarray(cursor));
  return Buffer.concat(parts);
}

/** Flip one bit in the middle of the first IDAT chunk and fix its CRC, so the file stays well formed. */
export function tamperPng(buf: Uint8Array): Uint8Array {
  const out = new Uint8Array(buf); // copy: Buffer#slice would share memory
  const { chunks } = parsePng(out);
  const idat = chunks.find((c) => c.id === "IDAT" && c.dataLength > 8);
  if (!idat) throw new Error("no IDAT data to tamper with");
  const i = idat.dataOffset + Math.floor(idat.dataLength / 2);
  out[i] = out[i]! ^ 0x01;
  const crc = crc32(out.subarray(idat.offset + 4, idat.dataOffset + idat.dataLength)) >>> 0;
  new DataView(out.buffer, out.byteOffset, out.byteLength).setUint32(idat.dataOffset + idat.dataLength, crc);
  return out;
}
