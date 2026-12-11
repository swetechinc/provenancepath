import { createHash } from "node:crypto";
import type { CarrierReport, StructureUnit } from "@provenancepath/core";
import { sha256Hex } from "@provenancepath/core";
import { inspectStore } from "./jumbf.js";
import { provenanceFromXmp } from "./xmp.js";

const XMP_NS = "http://ns.adobe.com/xap/1.0/\0";

function markerName(m: number): string {
  if (m >= 0xe0 && m <= 0xef) return `APP${m - 0xe0}`;
  if (m >= 0xc0 && m <= 0xcf && m !== 0xc4 && m !== 0xc8 && m !== 0xcc) return `SOF${m - 0xc0}`;
  if (m >= 0xd0 && m <= 0xd7) return `RST${m - 0xd0}`;
  switch (m) {
    case 0xc4:
      return "DHT";
    case 0xcc:
      return "DAC";
    case 0xd8:
      return "SOI";
    case 0xd9:
      return "EOI";
    case 0xda:
      return "SOS";
    case 0xdb:
      return "DQT";
    case 0xdd:
      return "DRI";
    case 0xfe:
      return "COM";
    default:
      return `0x${m.toString(16).toUpperCase()}`;
  }
}

export interface JpegSegment extends StructureUnit {
  marker: number;
  /** Offset of the segment payload (after the 2-byte length). */
  payloadOffset: number;
  payloadLength: number;
  /** For SOS: length of the entropy-coded data that follows the header. */
  scanLength?: number;
}

export interface App11Packet {
  segmentIndex: number;
  instance: number;
  sequence: number;
  /** Offset/length of the JUMBF bytes carried by this packet (after CI/En/Z). */
  dataOffset: number;
  dataLength: number;
}

export interface ParsedJpeg {
  segments: JpegSegment[];
  problems: string[];
  /** Bytes after EOI, if any (some tools append data there). */
  trailingBytes: number;
}

/** Walk JPEG marker segments, including entropy-coded scan data, without decoding. */
export function parseJpeg(buf: Uint8Array): ParsedJpeg {
  const problems: string[] = [];
  const segments: JpegSegment[] = [];
  if (buf.length < 4 || buf[0] !== 0xff || buf[1] !== 0xd8) {
    return { segments, problems: ["missing SOI marker"], trailingBytes: 0 };
  }
  segments.push({ id: "SOI", marker: 0xd8, offset: 0, length: 2, payloadOffset: 2, payloadLength: 0 });
  let p = 2;
  let sawEoi = false;
  while (p < buf.length) {
    if (buf[p] !== 0xff) {
      problems.push(`expected marker at offset ${p}`);
      break;
    }
    // Fill bytes (0xFF padding) are allowed before a marker.
    while (p + 1 < buf.length && buf[p + 1] === 0xff) p++;
    if (p + 1 >= buf.length) {
      problems.push("truncated marker at end of file");
      break;
    }
    const m = buf[p + 1]!;
    if (m === 0xd9) {
      segments.push({ id: "EOI", marker: m, offset: p, length: 2, payloadOffset: p + 2, payloadLength: 0 });
      p += 2;
      sawEoi = true;
      break;
    }
    if ((m >= 0xd0 && m <= 0xd7) || m === 0x01) {
      // Standalone markers outside scan data are unusual but legal.
      segments.push({ id: markerName(m), marker: m, offset: p, length: 2, payloadOffset: p + 2, payloadLength: 0 });
      p += 2;
      continue;
    }
    if (p + 4 > buf.length) {
      problems.push(`truncated segment header at offset ${p}`);
      break;
    }
    const len = (buf[p + 2]! << 8) | buf[p + 3]!;
    if (len < 2 || p + 2 + len > buf.length) {
      problems.push(`segment ${markerName(m)} at offset ${p} overruns the file`);
      break;
    }
    const seg: JpegSegment = {
      id: markerName(m),
      marker: m,
      offset: p,
      length: 2 + len,
      payloadOffset: p + 4,
      payloadLength: len - 2,
    };
    p += 2 + len;
    if (m === 0xda) {
      // Entropy-coded data runs until a marker that is not a stuffed byte or RSTn.
      const start = p;
      while (p + 1 < buf.length) {
        if (buf[p] === 0xff) {
          const n = buf[p + 1]!;
          if (n !== 0x00 && !(n >= 0xd0 && n <= 0xd7) && n !== 0xff) break;
        }
        p++;
      }
      if (p + 1 >= buf.length) {
        p = buf.length;
        problems.push("scan data runs to end of file without EOI");
      }
      seg.scanLength = p - start;
      seg.length += seg.scanLength;
    }
    segments.push(seg);
  }
  if (!sawEoi && !problems.some((x) => x.includes("EOI"))) problems.push("missing EOI marker");
  return { segments, problems, trailingBytes: sawEoi ? Math.max(0, buf.length - p) : 0 };
}

/** Find APP11 packets that carry JUMBF (Common Identifier "JP"). */
export function app11Packets(buf: Uint8Array, segments: JpegSegment[]): App11Packet[] {
  const out: App11Packet[] = [];
  segments.forEach((s, i) => {
    if (s.marker !== 0xeb || s.payloadLength < 8) return;
    const q = s.payloadOffset;
    if (buf[q] !== 0x4a || buf[q + 1] !== 0x50) return; // "JP"
    const instance = (buf[q + 2]! << 8) | buf[q + 3]!;
    const sequence = ((buf[q + 4]! << 24) | (buf[q + 5]! << 16) | (buf[q + 6]! << 8) | buf[q + 7]!) >>> 0;
    out.push({ segmentIndex: i, instance, sequence, dataOffset: q + 8, dataLength: s.payloadLength - 8 });
  });
  return out;
}

/**
 * Reassemble JUMBF boxes split across APP11 packets (JPEG XT / ISO 19566-5).
 * Continuation packets repeat the box header (LBox+TBox, plus XLBox when
 * LBox == 1), which is dropped when concatenating.
 */
export function reassembleJumbf(buf: Uint8Array, packets: App11Packet[]): Map<number, { bytes: Uint8Array; segmentIndexes: number[]; problems: string[] }> {
  const byInstance = new Map<number, App11Packet[]>();
  for (const pk of packets) {
    const list = byInstance.get(pk.instance) ?? [];
    list.push(pk);
    byInstance.set(pk.instance, list);
  }
  const result = new Map<number, { bytes: Uint8Array; segmentIndexes: number[]; problems: string[] }>();
  for (const [instance, list] of byInstance) {
    const problems: string[] = [];
    list.sort((a, b) => a.sequence - b.sequence);
    list.forEach((pk, i) => {
      if (pk.sequence !== i + 1) problems.push(`APP11 instance ${instance}: expected packet ${i + 1}, found ${pk.sequence}`);
    });
    const parts: Uint8Array[] = [];
    list.forEach((pk, i) => {
      const data = buf.subarray(pk.dataOffset, pk.dataOffset + pk.dataLength);
      if (i === 0) {
        parts.push(data);
      } else {
        const lbox = data.length >= 4 ? ((data[0]! << 24) | (data[1]! << 16) | (data[2]! << 8) | data[3]!) >>> 0 : 0;
        const skip = lbox === 1 ? 16 : 8;
        parts.push(data.subarray(Math.min(skip, data.length)));
      }
    });
    const total = parts.reduce((n, x) => n + x.length, 0);
    const bytes = new Uint8Array(total);
    let o = 0;
    for (const x of parts) {
      bytes.set(x, o);
      o += x.length;
    }
    result.set(instance, { bytes, segmentIndexes: list.map((x) => x.segmentIndex), problems });
  }
  return result;
}

function isXmpSegment(buf: Uint8Array, s: JpegSegment): boolean {
  if (s.marker !== 0xe1 || s.payloadLength < XMP_NS.length) return false;
  for (let i = 0; i < XMP_NS.length; i++) if (buf[s.payloadOffset + i] !== XMP_NS.charCodeAt(i)) return false;
  return true;
}

/** Locate C2PA stores in a parsed JPEG. Returns the segment indexes that carry them. */
function findStores(buf: Uint8Array, segments: JpegSegment[]) {
  const assembled = reassembleJumbf(buf, app11Packets(buf, segments));
  const stores: Array<{ bytes: Uint8Array; segmentIndexes: number[]; labels: string[]; problems: string[] }> = [];
  for (const [, a] of assembled) {
    const info = inspectStore(a.bytes);
    if (info.isC2paStore) stores.push({ bytes: a.bytes, segmentIndexes: a.segmentIndexes, labels: info.manifestLabels, problems: [...a.problems, ...info.problems] });
  }
  return stores;
}

export function inspectJpeg(buf: Uint8Array): CarrierReport {
  const parsed = parseJpeg(buf);
  const { segments } = parsed;
  const problems = [...parsed.problems];
  if (parsed.trailingBytes > 0) problems.push(`${parsed.trailingBytes} bytes after EOI`);

  const stores = findStores(buf, segments);
  const c2paSegments = new Set(stores.flatMap((s) => s.segmentIndexes));
  const resplit = stores.length === 0 ? findResplitStore(buf, segments) : undefined;
  if (resplit) {
    for (const i of resplit.segmentIndexes) c2paSegments.add(i);
    problems.push(resplit.reason);
  }
  if (stores.length > 1) problems.push(`${stores.length} C2PA stores found; only one is allowed`);
  const store = stores[0];
  if (store) problems.push(...store.problems);

  // Essence: every segment that affects decoded pixels (tables, frame, scans), excluding APPn and COM.
  const essence = createHash("sha256");
  let essenceSeen = false;
  let provenanceUrl: string | undefined;
  let xmpPresent = false;
  const structure: StructureUnit[] = segments.map((s, i) => {
    const unit: StructureUnit = { id: s.id, offset: s.offset, length: s.length };
    if (c2paSegments.has(i)) unit.c2pa = true;
    if (isXmpSegment(buf, s)) {
      unit.xmp = true;
      xmpPresent = true;
      const text = Buffer.from(buf.subarray(s.payloadOffset + XMP_NS.length, s.payloadOffset + s.payloadLength)).toString("utf8");
      provenanceUrl ??= provenanceFromXmp(text);
    }
    const isMeta = (s.marker >= 0xe0 && s.marker <= 0xef) || s.marker === 0xfe;
    if (!isMeta && s.id !== "SOI" && s.id !== "EOI") {
      essence.update(buf.subarray(s.offset, s.offset + s.length));
      essenceSeen = true;
    }
    return unit;
  });

  return {
    format: "jpeg",
    size: buf.length,
    fileSha256: sha256Hex(buf),
    essenceSha256: essenceSeen ? essence.digest("hex") : null,
    wellFormed: parsed.problems.length === 0,
    problems,
    structure,
    c2pa: {
      present: !!store,
      ranges: store ? store.segmentIndexes.map((i) => ({ offset: segments[i]!.offset, length: segments[i]!.length })) : [],
      ...(store ? { storeSha256: sha256Hex(store.bytes), storeLength: store.bytes.length } : {}),
      manifestLabels: store?.labels ?? [],
      ...(resplit ? { unreadable: resplit.reason } : {}),
    },
    xmp: { present: xmpPresent, ...(provenanceUrl ? { provenanceUrl } : {}) },
  };
}

/**
 * Some tools treat APP11 as an opaque profile: they concatenate the payloads and
 * write them back cut at the 64 KiB segment limit, without the JPEG XT packet
 * header (CI, En, Z, repeated box header) on each continuation. The first
 * segment still announces a C2PA store, but the rest cannot be reassembled.
 */
function findResplitStore(buf: Uint8Array, segments: JpegSegment[]): { segmentIndexes: number[]; reason: string } | undefined {
  const app11 = segments.map((s, i) => ({ s, i })).filter(({ s }) => s.marker === 0xeb);
  for (let k = 0; k < app11.length; k++) {
    const { s, i } = app11[k]!;
    const q = s.payloadOffset;
    if (s.payloadLength < 24 || buf[q] !== 0x4a || buf[q + 1] !== 0x50) continue;
    const head = buf.subarray(q + 8, q + 8 + 64);
    if (Buffer.from(head).indexOf("jumb") < 0 || Buffer.from(buf.subarray(q + 8, q + 8 + 128)).indexOf("c2pa") < 0) continue;
    const declared = ((buf[q + 8]! << 24) | (buf[q + 9]! << 16) | (buf[q + 10]! << 8) | buf[q + 11]!) >>> 0;
    const followers: number[] = [];
    for (let j = k + 1; j < app11.length; j++) {
      const n = app11[j]!;
      if (n.i !== app11[j - 1]!.i + 1) break;
      const nq = n.s.payloadOffset;
      if (buf[nq] === 0x4a && buf[nq + 1] === 0x50) break;
      followers.push(n.i);
    }
    const reason = followers.length
      ? `the C2PA store's APP11 segments were re-split without JPEG XT packet headers (${followers.length + 1} segments, only the first has one), so the ${declared}-byte store cannot be reassembled`
      : `the first APP11 segment announces a ${declared}-byte C2PA store but its continuation segments are missing`;
    return { segmentIndexes: [i, ...followers], reason };
  }
  return undefined;
}

/** Return the reassembled C2PA store bytes, if any. */
export function extractJpegStore(buf: Uint8Array): Uint8Array | undefined {
  return findStores(buf, parseJpeg(buf).segments)[0]?.bytes;
}

/** Remove every APP11 segment that carries a C2PA store. Everything else is kept byte for byte. */
export function stripJpeg(buf: Uint8Array): Uint8Array {
  const { segments } = parseJpeg(buf);
  const drop = new Set(findStores(buf, segments).flatMap((s) => s.segmentIndexes));
  if (drop.size === 0) return new Uint8Array(buf);
  const keep: Uint8Array[] = [];
  let cursor = 0;
  segments.forEach((s, i) => {
    if (drop.has(i)) {
      keep.push(buf.subarray(cursor, s.offset));
      cursor = s.offset + s.length;
    }
  });
  keep.push(buf.subarray(cursor));
  return Buffer.concat(keep);
}

/**
 * Flip one bit inside the entropy-coded data of the first scan, choosing a byte
 * whose change cannot create a marker. The container stays well formed, the
 * C2PA store is untouched, and the data hash must then fail.
 */
export function tamperJpeg(buf: Uint8Array): Uint8Array {
  const out = new Uint8Array(buf); // copy: Buffer#slice would share memory
  const { segments } = parseJpeg(out);
  const sos = segments.find((s) => s.marker === 0xda && (s.scanLength ?? 0) > 16);
  if (!sos) throw new Error("no scan data to tamper with");
  const start = sos.offset + 2 + (sos.length - (sos.scanLength ?? 0) - 2);
  const mid = start + Math.floor((sos.scanLength ?? 0) / 2);
  for (let i = mid; i < start + (sos.scanLength ?? 0) - 1; i++) {
    const b = out[i]!;
    const prev = out[i - 1]!;
    const flipped = b ^ 0x01;
    if (b !== 0xff && flipped !== 0xff && prev !== 0xff) {
      out[i] = flipped;
      return out;
    }
  }
  throw new Error("could not find a safe byte to tamper with");
}
