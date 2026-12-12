import { createHash } from "node:crypto";
import type { CarrierReport, MediaFormat, StructureUnit } from "@provenancepath/core";
import { isMovie, sha256Hex } from "@provenancepath/core";
import { inspectStore } from "./jumbf.js";
import { mp4Tracks, shiftMp4Offsets, tracksEssence } from "./mp4.js";
import { provenanceFromXmp } from "./xmp.js";

/**
 * ISO base media file format (AVIF, HEIF/HEIC, MP4). C2PA puts the manifest
 * store in a top-level `uuid` box whose user type is the C2PA UUID below; XMP
 * lives in a `uuid` box with the XMP UUID (or, in HEIF, an item in `meta`).
 */
const C2PA_BOX_UUID = "d8fec3d61b0e483c92975828877ec481";
const XMP_BOX_UUID = "be7acfcb97a942e89c71999491e3afac";

export interface BmffBox extends StructureUnit {
  type: string;
  headerLength: number;
  usertype?: string;
}

const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");

export function parseBmff(buf: Uint8Array): { boxes: BmffBox[]; problems: string[] } {
  const boxes: BmffBox[] = [];
  const problems: string[] = [];
  const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  let p = 0;
  while (p + 8 <= buf.length) {
    let size = dv.getUint32(p);
    const type = String.fromCharCode(buf[p + 4]!, buf[p + 5]!, buf[p + 6]!, buf[p + 7]!);
    let header = 8;
    if (size === 1) {
      if (p + 16 > buf.length) {
        problems.push(`box ${JSON.stringify(type)} at offset ${p} is cut off`);
        break;
      }
      const big = dv.getBigUint64(p + 8);
      if (big > BigInt(Number.MAX_SAFE_INTEGER)) {
        problems.push(`box ${JSON.stringify(type)} at offset ${p} is too large`);
        break;
      }
      size = Number(big);
      header = 16;
    } else if (size === 0) {
      size = buf.length - p;
    }
    if (size < header) {
      problems.push(`box ${JSON.stringify(type)} at offset ${p} has an impossible size ${size}`);
      break;
    }
    if (p + size > buf.length) {
      problems.push(`box ${JSON.stringify(type)} at offset ${p} overruns the file`);
      break;
    }
    const box: BmffBox = { id: type, type, offset: p, length: size, headerLength: header };
    if (type === "uuid" && size >= header + 16) {
      box.usertype = hex(buf.subarray(p + header, p + header + 16));
      box.headerLength = header + 16;
    }
    boxes.push(box);
    p += size;
  }
  if (p < buf.length && problems.length === 0) problems.push(`${buf.length - p} trailing bytes after the last box`);
  return { boxes, problems };
}

/** The JUMBF store inside a C2PA uuid box: after version/flags, a purpose string and (for "manifest") an 8-byte offset. */
function storeOf(buf: Uint8Array, box: BmffBox): Uint8Array | undefined {
  const payload = buf.subarray(box.offset + box.headerLength, box.offset + box.length);
  let i = 4;
  while (i < payload.length && payload[i] !== 0) i++;
  const purpose = Buffer.from(payload.subarray(4, i)).toString("latin1");
  i++;
  if (purpose === "manifest") i += 8;
  else return undefined; // "merkle" and other purposes carry no store
  const data = payload.subarray(i);
  return inspectStore(data).isC2paStore ? data : undefined;
}

export function inspectBmff(buf: Uint8Array, format: MediaFormat): CarrierReport {
  const { boxes, problems } = parseBmff(buf);
  const essence = createHash("sha256");
  let essenceSeen = false;
  let xmpPresent = false;
  let provenanceUrl: string | undefined;
  const stores: Array<{ box: BmffBox; bytes: Uint8Array; labels: string[] }> = [];
  const structure: StructureUnit[] = boxes.map((b) => {
    const unit: StructureUnit = { id: b.usertype ? `uuid:${b.usertype.slice(0, 8)}` : b.type, offset: b.offset, length: b.length };
    if (b.usertype === C2PA_BOX_UUID) {
      const store = storeOf(buf, b);
      if (store) {
        const info = inspectStore(store);
        unit.c2pa = true;
        stores.push({ box: b, bytes: store, labels: info.manifestLabels });
        problems.push(...info.problems);
      }
    }
    if (b.usertype === XMP_BOX_UUID) {
      unit.xmp = true;
      xmpPresent = true;
      provenanceUrl ??= provenanceFromXmp(Buffer.from(buf.subarray(b.offset + b.headerLength, b.offset + b.length)).toString("utf8"));
    }
    // Coded samples live in mdat. Hashing mdat payloads tells a container
    // rewrite from a re-encode, which is what the diagnosis needs. For HEIF and
    // AVIF the image items are hashed instead, below, when they can be found.
    if (b.type === "mdat") {
      essence.update(buf.subarray(b.offset + b.headerLength, b.offset + b.length));
      essenceSeen = true;
    }
    return unit;
  });
  // Only a still image is fully described by its items. In an image sequence
  // or a movie (a moov box), the frames are track samples the items don't cover.
  const meta = boxes.find((b) => b.type === "meta");
  const itemEssence = meta && !boxes.some((b) => b.type === "moov") ? imageItemsHash(buf, meta) : undefined;
  // A movie's samples are found through its sample tables, so a remux or a move
  // of the movie box is not mistaken for a re-encode.
  const tracks = isMovie(format) ? mp4Tracks(buf) : undefined;
  if (boxes[0]?.type !== "ftyp") problems.push("the file does not start with an ftyp box");
  if (stores.length > 1) problems.push(`${stores.length} C2PA stores found; only one is allowed`);
  const store = stores[0];
  return {
    format,
    size: buf.length,
    fileSha256: sha256Hex(buf),
    essenceSha256: tracks ? tracksEssence(tracks) : (itemEssence ?? (essenceSeen ? essence.digest("hex") : null)),
    wellFormed: problems.length === 0,
    problems,
    structure,
    ...(tracks ? { tracks } : {}),
    c2pa: {
      present: !!store,
      ranges: store ? [{ offset: store.box.offset, length: store.box.length }] : [],
      ...(store ? { storeSha256: sha256Hex(store.bytes), storeLength: store.bytes.length } : {}),
      manifestLabels: store?.labels ?? [],
    },
    xmp: { present: xmpPresent, ...(provenanceUrl ? { provenanceUrl } : {}) },
  };
}

export function extractBmffStore(buf: Uint8Array): Uint8Array | undefined {
  for (const b of parseBmff(buf).boxes) {
    if (b.usertype !== C2PA_BOX_UUID) continue;
    const s = storeOf(buf, b);
    if (s) return new Uint8Array(s);
  }
  return undefined;
}

/**
 * Remove the C2PA uuid box. HEIF and AVIF locate image data with absolute
 * offsets in the `iloc` box, and MP4 with absolute chunk offsets (stco, co64)
 * and fragment base offsets, so every offset past the box is shifted to match.
 */
export function stripBmff(buf: Uint8Array): Uint8Array {
  const { boxes } = parseBmff(buf);
  const target = boxes.find((b) => b.usertype === C2PA_BOX_UUID);
  if (!target) return new Uint8Array(buf);
  const out = new Uint8Array(buf);
  // Any media data after the box moves back when it is removed, so the
  // absolute offsets that point at it are shifted to match.
  const mdatAfter = boxes.some((b) => b.type === "mdat" && b.offset > target.offset);
  const meta = boxes.find((b) => b.type === "meta");
  const movie = boxes.some((b) => b.type === "moov" || b.type === "moof");
  if (movie) shiftMp4Offsets(out, target.offset + target.length, target.length);
  if (meta) shiftIloc(out, meta, target.offset + target.length, target.length);
  else if (mdatAfter && !movie) throw new Error("the C2PA box sits before media data and this file has no iloc box to update; removing it would corrupt the file");
  return Buffer.concat([out.subarray(0, target.offset), out.subarray(target.offset + target.length)]);
}

const MAX_ILOC_EXTENTS = 100_000;

function readUint(dv: DataView, at: number, size: number): number {
  switch (size) {
    case 0:
      return 0;
    case 4:
      return dv.getUint32(at);
    case 8: {
      const v = dv.getBigUint64(at);
      if (v > BigInt(Number.MAX_SAFE_INTEGER)) throw new Error("iloc offset too large");
      return Number(v);
    }
    default:
      throw new Error(`unsupported iloc field size ${size}`);
  }
}

function writeUint(dv: DataView, at: number, size: number, value: number): void {
  if (size === 4) dv.setUint32(at, value);
  else if (size === 8) dv.setBigUint64(at, BigInt(value));
}

interface IlocExtent {
  item: number;
  method: number;
  /** Non-zero when the data is in another file, named in dinf. */
  dref: number;
  baseAt: number;
  baseSize: number;
  base: number;
  offAt: number;
  offSize: number;
  off: number;
  lenAt: number;
  lenSize: number;
  len: number;
}

/** Item types that hold metadata, not coded image data. */
const METADATA_ITEM_TYPES = new Set(["Exif", "mime", "uri "]);

/** Each item's type, from the meta box's iinf (infe version 2 and 3). */
export function itemTypes(buf: Uint8Array, meta: BmffBox): Map<number, string> {
  return new Map([...itemInfos(buf, meta)].map(([id, i]) => [id, i.type]));
}

/** Each item's type and infe flags (bit 0 marks a hidden item), from iinf. */
function itemInfos(buf: Uint8Array, meta: BmffBox): Map<number, { type: string; flags: number }> {
  const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  const types = new Map<number, { type: string; flags: number }>();
  const end = meta.offset + meta.length;
  const fourcc = (at: number) => String.fromCharCode(buf[at]!, buf[at + 1]!, buf[at + 2]!, buf[at + 3]!);
  let p = meta.offset + meta.headerLength + 4;
  while (p + 8 <= end) {
    const size = dv.getUint32(p);
    if (size < 8 || p + size > end) throw new Error("malformed meta box");
    if (fourcc(p + 4) === "iinf") {
      const iinfEnd = p + size;
      let q = p + 8;
      if (q + 4 > iinfEnd) throw new Error("malformed iinf box");
      q += (buf[q] === 0 ? 2 : 4) + 4; // version and flags, then the entry count
      while (q + 8 <= iinfEnd) {
        const esize = dv.getUint32(q);
        if (esize < 8 || q + esize > iinfEnd) throw new Error("malformed iinf box");
        if (fourcc(q + 4) === "infe") {
          const version = buf[q + 8]!;
          if (version === 2 || version === 3) {
            const idSize = version === 2 ? 2 : 4;
            const at = q + 12;
            if (at + idSize + 2 + 4 > q + esize) throw new Error("malformed infe box");
            const id = idSize === 2 ? dv.getUint16(at) : dv.getUint32(at);
            types.set(id, { type: fourcc(at + idSize + 2), flags: (buf[q + 9]! << 16) | (buf[q + 10]! << 8) | buf[q + 11]! });
          }
        }
        q += esize;
      }
      return types;
    }
    p += size;
  }
  return types;
}

/**
 * The item references in iref, one line each ("dimg 1>2,3"), leaving out
 * references from items the caller skips. Grid tile order, alpha planes and
 * thumbnails all live here, so they change what the file shows.
 */
function itemRefs(buf: Uint8Array, iref: { offset: number; length: number }, skip: (from: number) => boolean): string[] {
  const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  const end = iref.offset + iref.length;
  if (iref.offset + 12 > end) throw new Error("malformed iref box");
  const idSize = buf[iref.offset + 8] === 0 ? 2 : 4;
  const id = (at: number) => (idSize === 2 ? dv.getUint16(at) : dv.getUint32(at));
  const out: string[] = [];
  let p = iref.offset + 12;
  while (p + 8 <= end) {
    const size = dv.getUint32(p);
    if (size < 8 || p + size > end || size < 8 + idSize + 2) throw new Error("malformed iref box");
    const type = String.fromCharCode(buf[p + 4]!, buf[p + 5]!, buf[p + 6]!, buf[p + 7]!);
    const from = id(p + 8);
    const count = dv.getUint16(p + 8 + idSize);
    if (8 + idSize + 2 + count * idSize > size) throw new Error("malformed iref box");
    if (!skip(from)) {
      const to: number[] = [];
      for (let i = 0; i < count; i++) to.push(id(p + 8 + idSize + 2 + i * idSize));
      out.push(`${type} ${from}>${to.join(",")}`);
    }
    p += size;
  }
  return out;
}

/** A child box of meta, by type. */
function metaChild(buf: Uint8Array, meta: BmffBox, type: string): { offset: number; length: number } | undefined {
  const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  const end = meta.offset + meta.length;
  let p = meta.offset + meta.headerLength + 4;
  while (p + 8 <= end) {
    const size = dv.getUint32(p);
    if (size < 8 || p + size > end) return undefined;
    if (String.fromCharCode(buf[p + 4]!, buf[p + 5]!, buf[p + 6]!, buf[p + 7]!) === type) return { offset: p, length: size };
    p += size;
  }
  return undefined;
}

/**
 * A hash of a still HEIF or AVIF image's coded image items, in iloc order and
 * tagged with their ids, leaving out metadata items (Exif, XMP), plus what
 * decides how they are shown: the primary item, hidden flags, item references
 * (grid tiles, alpha, thumbnails), groups and item properties (codec
 * configuration, rotation, crop). ExifTool and similar tools add
 * or grow a metadata item inside mdat; hashing all of mdat would call that a
 * change to the image. Undefined when the items can't be read this way (no
 * iinf, a malformed box, data in another file, more data than the file could
 * hold), so the caller
 * falls back to hashing mdat.
 */
function imageItemsHash(buf: Uint8Array, meta: BmffBox): string | undefined {
  try {
    const infos = itemInfos(buf, meta);
    if (infos.size === 0) return undefined;
    const isMetadata = (item: number) => METADATA_ITEM_TYPES.has(infos.get(item)?.type ?? "");
    const extents = ilocExtents(buf, meta).filter((x) => !isMetadata(x.item));
    if (extents.length === 0) return undefined;
    // Construction method 1 points into idat (where a grid's layout lives); 0 into the file.
    const idat = metaChild(buf, meta, "idat");
    const ranges: Array<[number, number, number]> = [];
    let total = 0;
    for (const x of extents) {
      // Data in another file (dref) can't be checked from this one.
      if (x.len === 0 || x.dref !== 0 || (x.method !== 0 && x.method !== 1)) return undefined;
      let start = x.base + x.off;
      if (x.method === 1) {
        if (!idat || start + x.len > idat.length - 8) return undefined;
        start += idat.offset + 8;
      }
      if (start + x.len > buf.length) return undefined;
      total += x.len;
      // A crafted iloc can point thousands of extents at the same large range; hashing stays linear in the file.
      if (total > 2 * buf.length) return undefined;
      ranges.push([x.item, start, x.len]);
    }
    const h = createHash("sha256");
    for (const [item, start, len] of ranges) {
      h.update(`${item}:${infos.get(item)?.type ?? "?"}:${len}\n`);
      h.update(buf.subarray(start, start + len));
    }
    // What the file shows, beyond the coded bytes: which item is primary, which
    // items are hidden, how they link (grid tiles, alpha, thumbnails), groups and
    // properties (codec configuration, rotation, crop). Metadata items and the
    // references from them are left out, since adding Exif adds both.
    const items = [...infos].filter(([id]) => !isMetadata(id)).sort((a, b) => a[0] - b[0]);
    h.update(`iinf ${items.map(([id, i]) => `${id}:${i.type}:${i.flags}`).join(" ")}\n`);
    const iref = metaChild(buf, meta, "iref");
    h.update(`iref ${iref ? itemRefs(buf, iref, isMetadata).join(" ") : ""}\n`);
    for (const type of ["pitm", "grpl", "iprp"]) {
      const b = metaChild(buf, meta, type);
      if (b) h.update(buf.subarray(b.offset, b.offset + b.length));
    }
    return h.digest("hex");
  } catch {
    return undefined;
  }
}

/** Every extent in the meta box's iloc, with where each field sits so it can be rewritten. */
export function ilocExtents(buf: Uint8Array, meta: BmffBox): IlocExtent[] {
  const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  const end = meta.offset + meta.length;
  let p = meta.offset + meta.headerLength + 4; // meta is a FullBox
  while (p + 8 <= end) {
    const size = dv.getUint32(p);
    const type = String.fromCharCode(buf[p + 4]!, buf[p + 5]!, buf[p + 6]!, buf[p + 7]!);
    if (size < 8 || p + size > end) throw new Error("malformed meta box");
    if (type !== "iloc") {
      p += size;
      continue;
    }
    const out: IlocExtent[] = [];
    const ilocEnd = p + size;
    // Every read stays inside the iloc box, and the extent count is bounded, so a
    // crafted header can't read other boxes or claim millions of empty extents.
    const need = (n: number) => {
      if (q + n > ilocEnd) throw new Error("malformed iloc box");
    };
    let q = p + 8;
    need(6);
    const version = buf[q]!;
    q += 4;
    const offSize = buf[q]! >> 4;
    const lenSize = buf[q]! & 0x0f;
    const baseSize = buf[q + 1]! >> 4;
    const indexSize = version === 1 || version === 2 ? buf[q + 1]! & 0x0f : 0;
    q += 2;
    if (version > 2) throw new Error(`unsupported iloc version ${version}`);
    need(version < 2 ? 2 : 4);
    const count = version < 2 ? dv.getUint16(q) : dv.getUint32(q);
    q += version < 2 ? 2 : 4;
    for (let i = 0; i < count; i++) {
      need((version < 2 ? 2 : 4) + (version === 1 || version === 2 ? 2 : 0) + 2 + baseSize + 2);
      const item = version < 2 ? dv.getUint16(q) : dv.getUint32(q);
      q += version < 2 ? 2 : 4;
      let method = 0;
      if (version === 1 || version === 2) {
        method = dv.getUint16(q) & 0x0f;
        q += 2;
      }
      const dref = dv.getUint16(q);
      q += 2;
      const baseAt = q;
      const base = readUint(dv, q, baseSize);
      q += baseSize;
      const extents = dv.getUint16(q);
      q += 2;
      const extentBytes = indexSize + offSize + lenSize;
      if (extentBytes === 0 ? extents > 1 : extents * extentBytes > ilocEnd - q) throw new Error("malformed iloc box");
      if (out.length + extents > MAX_ILOC_EXTENTS) throw new Error("iloc box lists too many extents");
      for (let e = 0; e < extents; e++) {
        need(extentBytes);
        q += indexSize;
        const offAt = q;
        const off = readUint(dv, q, offSize);
        q += offSize;
        const lenAt = q;
        const len = readUint(dv, q, lenSize);
        q += lenSize;
        out.push({ item, method, dref, baseAt, baseSize, base, offAt, offSize, off, lenAt, lenSize, len });
      }
    }
    return out;
  }
  return [];
}

/** Subtract `delta` from every file offset in `iloc` that points at or past `from` (construction method 0 only). */
export function shiftIloc(buf: Uint8Array, meta: BmffBox, from: number, delta: number): void {
  const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  const shiftedBases = new Set<number>();
  for (const x of ilocExtents(buf, meta)) {
    if (x.method !== 0) continue;
    if (x.baseSize > 0 && x.base >= from) {
      if (!shiftedBases.has(x.baseAt)) writeUint(dv, x.baseAt, x.baseSize, x.base - delta);
      shiftedBases.add(x.baseAt);
    } else if (x.offSize > 0 && x.base + x.off >= from) {
      writeUint(dv, x.offAt, x.offSize, x.off - delta);
    }
  }
}

/**
 * Put `donor`'s coded image data into `target`, keeping every other box
 * (the C2PA store included) as it is. Both must be single-mdat HEIF/AVIF files
 * made by the same encoder at the same size, with the mdat last. The result
 * decodes, but its pixels no longer match the manifest. Used to make
 * decodable tampered fixtures; flipping a bit in AV1 data stops it decoding.
 */
export function replaceBmffEssence(target: Uint8Array, donor: Uint8Array): Uint8Array {
  const t = parseBmff(target).boxes;
  const d = parseBmff(donor).boxes;
  const tMdat = t.find((b) => b.type === "mdat");
  const dMdat = d.find((b) => b.type === "mdat");
  const tMeta = t.find((b) => b.type === "meta");
  const dMeta = d.find((b) => b.type === "meta");
  if (!tMdat || !dMdat || !tMeta || !dMeta) throw new Error("both files need meta and mdat boxes");
  if (t[t.length - 1] !== tMdat) throw new Error("the target's mdat must be its last box");
  const inMdat = (x: IlocExtent, m: BmffBox) => x.method === 0 && x.base + x.off >= m.offset && x.base + x.off < m.offset + m.length;
  const out = new Uint8Array(target.subarray(0, tMdat.offset + tMdat.headerLength));
  const tx = ilocExtents(out, tMeta).filter((x) => inMdat(x, tMdat));
  const dx = ilocExtents(donor, dMeta).filter((x) => inMdat(x, dMdat));
  if (tx.length === 0 || tx.length !== dx.length) throw new Error("the two files do not have matching image items");
  if (new Set(tx.filter((x) => x.baseSize > 0).map((x) => x.baseAt)).size !== tx.filter((x) => x.baseSize > 0).length) {
    throw new Error("items with several extents under one base offset are not supported here");
  }
  const dv = new DataView(out.buffer);
  const chunks: Uint8Array[] = [];
  let at = tMdat.offset + tMdat.headerLength;
  tx.forEach((x, i) => {
    const src = dx[i]!;
    const bytes = donor.subarray(src.base + src.off, src.base + src.off + src.len);
    if (x.baseSize > 0) {
      writeUint(dv, x.baseAt, x.baseSize, at);
      if (x.offSize > 0) writeUint(dv, x.offAt, x.offSize, 0);
    } else {
      writeUint(dv, x.offAt, x.offSize, at);
    }
    writeUint(dv, x.lenAt, x.lenSize, bytes.length);
    chunks.push(bytes);
    at += bytes.length;
  });
  const payload = Buffer.concat(chunks);
  if (tMdat.headerLength !== 8) throw new Error("large mdat headers are not supported here");
  dv.setUint32(tMdat.offset, 8 + payload.length);
  return Buffer.concat([out, payload]);
}

/** Flip one bit in the middle of the first mdat payload. */
export function tamperBmff(buf: Uint8Array): Uint8Array {
  const out = new Uint8Array(buf);
  const m = parseBmff(out).boxes.find((b) => b.type === "mdat" && b.length - b.headerLength > 32);
  if (!m) throw new Error("no media data to tamper with");
  const i = m.offset + m.headerLength + Math.floor((m.length - m.headerLength) / 2);
  out[i] = out[i]! ^ 0x01;
  return out;
}
