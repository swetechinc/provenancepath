import type { StructureUnit } from "@provenancepath/core";
import { inspectStore } from "./jumbf.js";

/**
 * ID3v2 tags, as C2PA uses them in MP3 and FLAC: the manifest store sits in a
 * GEOB (general encapsulated object) frame whose MIME type is
 * application/c2pa, and XMP in a PRIV frame owned by "XMP".
 */

/** MIME types a C2PA GEOB frame may carry. The second is deprecated but still read. */
const C2PA_MIME = new Set(["application/c2pa", "application/x-c2pa-manifest-store"]);

export interface Id3Frame {
  id: string;
  /** Where the frame is stored. In an unsynchronised ID3v2.3 tag, where its decoded bytes start in the tag, so only approximately. */
  offset: number;
  /** Header plus body, as stored. */
  length: number;
  /** The body with unsynchronisation and a data length prefix undone; undefined when it is compressed or encrypted. */
  body?: Uint8Array;
}

export interface Id3Tag {
  offset: number;
  /** Header, frames, padding and footer. */
  length: number;
  version: number;
  /** Header flags: 0x80 unsynchronisation, 0x40 extended header, 0x10 footer (v2.4). */
  flags: number;
  frames: Id3Frame[];
  problems: string[];
  /** Set when the tag can't be edited in place (an unsynchronised ID3v2.3 tag), with the reason. */
  uneditable?: string;
}

/** Undo unsynchronisation: every 0xFF 0x00 pair was written for a 0xFF. */
function resync(b: Uint8Array): Uint8Array {
  if (b.indexOf(0xff) < 0) return b;
  const out = new Uint8Array(b.length);
  let n = 0;
  for (let i = 0; i < b.length; i++) {
    out[n++] = b[i]!;
    if (b[i] === 0xff && b[i + 1] === 0x00) i++;
  }
  return out.subarray(0, n);
}

const syncsafe = (b: Uint8Array, p: number) => ((b[p]! & 0x7f) << 21) | ((b[p + 1]! & 0x7f) << 14) | ((b[p + 2]! & 0x7f) << 7) | (b[p + 3]! & 0x7f);
const be32 = (b: Uint8Array, p: number) => ((b[p]! << 24) | (b[p + 1]! << 16) | (b[p + 2]! << 8) | b[p + 3]!) >>> 0;
const ascii = (b: Uint8Array, p: number, n: number) => Buffer.from(b.buffer, b.byteOffset + p, Math.max(0, Math.min(n, b.length - p))).toString("latin1");

/** Whether an ID3v2 tag header starts at `p`. */
export function isId3At(buf: Uint8Array, p: number): boolean {
  return (
    p + 10 <= buf.length &&
    buf[p] === 0x49 &&
    buf[p + 1] === 0x44 &&
    buf[p + 2] === 0x33 &&
    buf[p + 3]! >= 2 &&
    buf[p + 3]! <= 4 &&
    buf[p + 3] !== 0xff &&
    ((buf[p + 6]! | buf[p + 7]! | buf[p + 8]! | buf[p + 9]!) & 0x80) === 0
  );
}

/** Parse the ID3v2 tag at `p`. Its frames are listed as stored; nothing is decoded but GEOB and PRIV. */
export function parseId3(buf: Uint8Array, p: number): Id3Tag {
  const version = buf[p + 3]!;
  const flags = buf[p + 5]!;
  const size = syncsafe(buf, p + 6);
  const footer = version === 4 && flags & 0x10 ? 10 : 0;
  const problems: string[] = [];
  let length = 10 + size + footer;
  if (p + length > buf.length) {
    problems.push(`the ID3v2 tag at offset ${p} says it is ${length} bytes but the file ends first`);
    length = buf.length - p;
  }
  const tag: Id3Tag = { offset: p, length, version, flags, frames: [], problems };
  let src = buf;
  let base = 0;
  let end = p + Math.min(length, 10 + size);
  let q = p + 10;
  // In ID3v2.2 and v2.3, unsynchronisation covers the whole tag and frame sizes count the decoded bytes:
  // decode the tag first and walk that. Frame offsets are then approximate, and the tag can't be edited in place.
  if (flags & 0x80 && version < 4) {
    src = resync(buf.subarray(p + 10, end));
    base = p + 10;
    q = 0;
    end = src.length;
    tag.uneditable = "the ID3v2 tag is unsynchronised";
  }
  if (flags & 0x40 && version >= 3) {
    // v2.3 counts the extended header without its own size field; v2.4 counts all of it.
    const ext = version === 3 ? be32(src, q) + 4 : syncsafe(src, q);
    if (ext < 6 || q + ext > end) {
      problems.push("the ID3v2 extended header overruns the tag");
      return tag;
    }
    q += ext;
  }
  const head = version === 2 ? 6 : 10;
  while (q + head <= end) {
    if (src[q] === 0) break; // padding
    const id = ascii(src, q, version === 2 ? 3 : 4);
    if (!/^[A-Z0-9]+$/.test(id)) {
      problems.push(`ID3v2 frame id ${JSON.stringify(id)} at offset ${base + q} is not valid`);
      break;
    }
    const bodyLength =
      version === 2 ? (src[q + 3]! << 16) | (src[q + 4]! << 8) | src[q + 5]! : version === 4 ? v24Size(src, q, end) : be32(src, q + 4);
    if (q + head + bodyLength > end) {
      problems.push(`ID3v2 frame ${id} at offset ${base + q} overruns the tag`);
      break;
    }
    const body = frameBody(src.subarray(q + head, q + head + bodyLength), version, flags, version === 2 ? 0 : src[q + 9]!);
    tag.frames.push({ id, offset: base + q, length: head + bodyLength, ...(body ? { body } : {}) });
    q += head + bodyLength;
  }
  return tag;
}

/** Whether a frame (or the end of the frames) can start at `q`. */
function frameStartsAt(src: Uint8Array, q: number, end: number): boolean {
  if (q === end || (q < end && src[q] === 0)) return true;
  return q + 10 <= end && /^[A-Z0-9]{4}$/.test(ascii(src, q, 4));
}

/**
 * An ID3v2.4 frame size. The standard says syncsafe, but iTunes and some
 * older taggers wrote plain 32-bit sizes in v2.4 tags. Read it as plain when
 * it can't be syncsafe, or when only the plain reading lands on a next frame.
 */
function v24Size(src: Uint8Array, q: number, end: number): number {
  const plain = be32(src, q + 4);
  if ((src[q + 4]! | src[q + 5]! | src[q + 6]! | src[q + 7]!) & 0x80) return plain;
  const safe = syncsafe(src, q + 4);
  if (safe === plain || frameStartsAt(src, q + 10 + safe, end)) return safe;
  return frameStartsAt(src, q + 10 + plain, end) ? plain : safe;
}

/**
 * A frame's body as written by its frame flags: ID3v2.4 frames may each be
 * unsynchronised (or all of them, by the tag's flag) and carry a four-byte
 * data length first; compressed or encrypted bodies are not read.
 */
function frameBody(stored: Uint8Array, version: number, tagFlags: number, frameFlags: number): Uint8Array | undefined {
  // v2.3: compression 0x80, encryption 0x40, grouping 0x20 (one group byte before the data).
  if (version === 3) return frameFlags & 0xc0 ? undefined : frameFlags & 0x20 ? stored.subarray(1) : stored;
  if (version !== 4) return stored;
  // v2.4: grouping 0x40 (one byte), compression 0x08, encryption 0x04, unsynchronisation 0x02, data length 0x01 (four bytes).
  if (frameFlags & 0x0c) return undefined;
  const extra = (frameFlags & 0x40 ? 1 : 0) + (frameFlags & 0x01 ? 4 : 0);
  const data = stored.subarray(extra);
  return frameFlags & 0x02 || tagFlags & 0x80 ? resync(data) : data;
}

/** Skip one text string in `encoding` starting at `p`; returns the offset past its terminator. */
function skipString(b: Uint8Array, p: number, end: number, encoding: number): number {
  if (encoding === 1 || encoding === 2) {
    for (let i = p; i + 1 < end; i += 2) if (b[i] === 0 && b[i + 1] === 0) return i + 2;
    return end;
  }
  for (let i = p; i < end; i++) if (b[i] === 0) return i + 1;
  return end;
}

/** The data of a GEOB frame whose MIME type is C2PA's, when it holds a C2PA store. */
export function geobStore(f: Id3Frame): Uint8Array | undefined {
  const d = geobC2pa(f);
  return d && inspectStore(d).isC2paStore ? d : undefined;
}

/** The data of a GEOB frame whose MIME type is C2PA's, whatever it holds. */
function geobC2pa(f: Id3Frame): Uint8Array | undefined {
  if ((f.id !== "GEOB" && f.id !== "GEO") || !f.body) return undefined;
  const buf = f.body;
  const end = buf.length;
  const enc = buf[0]!;
  let p = 1;
  // GEOB (v2.3, v2.4) and GEO (v2.2) both start with a NUL-terminated MIME type. Only a short one can be C2PA's.
  const m = skipString(buf, p, Math.min(end, p + 64), 0);
  if (buf[m - 1] !== 0) return undefined;
  const mime = ascii(buf, p, m - p - 1);
  p = m;
  if (!C2PA_MIME.has(mime.toLowerCase())) return undefined;
  p = skipString(buf, p, end, enc); // file name
  p = skipString(buf, p, end, enc); // description
  return buf.subarray(p, end);
}

/** The XMP packet in a PRIV frame owned by "XMP". */
export function privXmp(f: Id3Frame): Uint8Array | undefined {
  if (f.id !== "PRIV" || !f.body || ascii(f.body, 0, 4) !== "XMP\u0000") return undefined;
  return f.body.subarray(4);
}

/** Every ID3v2 tag at the start of the file, one after another. Returns where the next thing begins. */
export function leadingId3(buf: Uint8Array): { tags: Id3Tag[]; end: number } {
  const tags: Id3Tag[] = [];
  let p = 0;
  while (tags.length < 16 && isId3At(buf, p)) {
    const t = parseId3(buf, p);
    tags.push(t);
    if (t.length <= 0) break;
    p += t.length;
  }
  return { tags, end: p };
}

/** Structure units for ID3 tags: one per frame, named "ID3:<frame id>", so a tag edit shows which frames changed. */
export function id3Units(buf: Uint8Array, tags: Id3Tag[]): { units: StructureUnit[]; stores: Array<{ unit: StructureUnit; bytes: Uint8Array }>; xmp: Uint8Array[]; problems: string[]; unreadable?: string } {
  const units: StructureUnit[] = [];
  const stores: Array<{ unit: StructureUnit; bytes: Uint8Array }> = [];
  const xmp: Uint8Array[] = [];
  const problems: string[] = [];
  let unreadable: string | undefined;
  for (const t of tags) {
    problems.push(...t.problems);
    units.push({ id: `ID3v2.${t.version}`, offset: t.offset, length: 10 });
    for (const f of t.frames) {
      const unit: StructureUnit = { id: `ID3:${f.id}`, offset: f.offset, length: f.length };
      const store = geobStore(f);
      if (store) {
        unit.c2pa = true;
        stores.push({ unit, bytes: store });
      } else if (geobC2pa(f)) unreadable ??= "the ID3 frame for C2PA does not hold a manifest store";
      else if (!f.body && (f.id === "GEOB" || f.id === "GEO")) unreadable ??= "an ID3 GEOB frame is compressed or encrypted, so it can't be read";
      const x = privXmp(f);
      if (x) {
        unit.xmp = true;
        xmp.push(x);
      }
      units.push(unit);
    }
  }
  return { units, stores, xmp, problems, ...(unreadable ? { unreadable } : {}) };
}

/**
 * Remove every C2PA GEOB frame from the leading ID3 tags, keeping every other
 * frame and the tag's padding. Refuses tags it can't edit in place.
 */
export function stripId3Stores(buf: Uint8Array): Uint8Array {
  const { tags } = leadingId3(buf);
  const parts: Uint8Array[] = [];
  let at = 0;
  for (const t of tags) {
    const drop = t.frames.filter((f) => geobStore(f));
    if (drop.length === 0) continue;
    if (drop.length === t.frames.length && t.problems.length === 0) {
      // A tag with no frames left is not valid ID3v2: leave the whole tag out, padding and all.
      parts.push(buf.subarray(at, t.offset));
      at = t.offset + t.length;
      continue;
    }
    if (t.uneditable) throw new Error(`cannot edit the ID3 tag: ${t.uneditable}`);
    const removed = drop.reduce((n, f) => n + f.length, 0);
    const header = new Uint8Array(buf.subarray(t.offset, t.offset + 10));
    const size = syncsafe(header, 6) - removed;
    header[6] = (size >> 21) & 0x7f;
    header[7] = (size >> 14) & 0x7f;
    header[8] = (size >> 7) & 0x7f;
    header[9] = size & 0x7f;
    parts.push(buf.subarray(at, t.offset), header);
    let q = t.offset + 10;
    for (const f of drop) {
      parts.push(buf.subarray(q, f.offset));
      q = f.offset + f.length;
    }
    const footer = t.version === 4 && t.flags & 0x10;
    const bodyEnd = footer ? t.offset + t.length - 10 : t.offset + t.length;
    parts.push(buf.subarray(q, bodyEnd));
    if (footer) {
      const f = new Uint8Array(buf.subarray(bodyEnd, bodyEnd + 10));
      f.set(header.subarray(6, 10), 6);
      parts.push(f);
    }
    at = t.offset + t.length;
  }
  parts.push(buf.subarray(at));
  return Buffer.concat(parts);
}
