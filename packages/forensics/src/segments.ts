/**
 * Checks the per-segment proofs of a C2PA-signed fragmented MP4 stream (HLS or
 * DASH with CMAF segments).
 *
 * A stream signed segment by segment keeps its manifest in the init segment.
 * The manifest's BMFF hash assertion (c2pa.hash.bmff.v2 or v3) holds, instead of
 * one hash over the file, a Merkle tree: a hash of the init segment and the root
 * of a tree whose leaves are the hashes of the media segments. Each media
 * segment carries a small C2PA uuid box (purpose "merkle") with its position in
 * the tree and the sibling hashes needed to reach the root.
 *
 * The C2PA library that ProvenancePath loads verifies files, not streams: it
 * checks the init segment's signature and assertion hashes, but not the
 * segments. This module checks the segments, following the C2PA specification
 * and the reference implementation (c2pa-rs `BmffHash::verify_stream_segments`):
 * the same box tree, exclusions, version 2 offsets and proof walk. It adds what
 * the reference leaves to the player: every leaf of the tree is present exactly
 * once, in order.
 *
 * Everything here is untrusted input: counts, lengths and offsets are bounded
 * and checked, and a malformed stream yields a failure, not an exception.
 */
import { createHash } from "node:crypto";
import { decodeCbor, type CborValue } from "./cbor.js";
import { readBoxHeader, readDescription, type BoxHeader } from "./jumbf.js";

/** The C2PA uuid box's extended type. */
const C2PA_UUID = "d8fec3d61b0e483c92975828877ec481";
const ALGS: Record<string, string> = { sha256: "sha256", sha384: "sha384", sha512: "sha512" };
/** At most this many leaves in one tree: more segments than any VOD stream has. */
const MAX_LEAVES = 1_000_000;
/** At most this many exclusions, subsets or data matches in one assertion. */
const MAX_LIST = 1_000;
/** Boxes nested deeper than this are refused, as in c2pa-rs. */
const MAX_DEPTH = 64;

/** What the C2PA code would be for each kind of failure, so reports read like the engine's. */
export type SegmentProblemCode =
  | "assertion.bmffHash.mismatch"
  | "assertion.bmffHash.malformed"
  | "assertion.hashedURI.mismatch"
  | "assertion.missing"
  | "stream.segment.missing"
  | "stream.segment.duplicated"
  | "stream.segment.outOfOrder";

export interface SegmentProblem {
  code: SegmentProblemCode;
  /** One sentence for a person. */
  message: string;
  /** The segment it is about, counted from 1 in playlist order. */
  segment?: number;
}

export interface SegmentProofReport {
  /**
   * - valid: the init segment and every media segment match the signed tree, in order.
   * - invalid: something does not match; `problems` says what.
   * - not-segmented: the active manifest binds the content in another way (one hash over the whole file, or no BMFF hash), so the stream is checked as one file.
   * - no-manifest: there is no C2PA store to read.
   */
  status: "valid" | "invalid" | "not-segmented" | "no-manifest";
  /** The hash assertion's label, e.g. c2pa.hash.bmff.v3. */
  assertion?: string;
  segments: number;
  /** Media segments that carry a proof box. */
  withProof: number;
  /** The trees the segments belong to, with the leaf count each was signed with. */
  trees: Array<{ uniqueId: number; localId: number; count: number; matched: number }>;
  problems: SegmentProblem[];
}

// ------------------------------------------------------------------ JUMBF

interface Jumb {
  box: BoxHeader;
  label?: string;
  uuid: string;
  /** Offset where the superbox's content starts, after its description box. */
  content: number;
}

function children(buf: Uint8Array, start: number, end: number): Array<{ box: BoxHeader; jumb?: Jumb }> {
  const out: Array<{ box: BoxHeader; jumb?: Jumb }> = [];
  let p = start;
  while (p < end) {
    const box = readBoxHeader(buf, p, end);
    if (!box) break;
    if (box.type === "jumb") {
      const d = readDescription(buf, box);
      const jd = readBoxHeader(buf, box.offset + box.headerLength, box.offset + box.length);
      if (d && jd) out.push({ box, jumb: { box, uuid: d.uuid, ...(d.label !== undefined ? { label: d.label } : {}), content: jd.offset + jd.length } });
      else out.push({ box });
    } else out.push({ box });
    p += box.length;
  }
  return out;
}

const jumbs = (buf: Uint8Array, j: Jumb) => children(buf, j.content, j.box.offset + j.box.length).flatMap((c) => (c.jumb ? [c.jumb] : []));

/** The CBOR content of an assertion or claim superbox. */
function cborOf(buf: Uint8Array, j: Jumb): CborValue | undefined {
  const c = children(buf, j.content, j.box.offset + j.box.length).find((c) => c.box.type === "cbor");
  if (!c) return undefined;
  try {
    return decodeCbor(buf.subarray(c.box.offset + c.box.headerLength, c.box.offset + c.box.length));
  } catch {
    return undefined;
  }
}

type Obj = { [k: string]: CborValue };
const isObj = (v: CborValue | undefined): v is Obj => typeof v === "object" && v !== null && !Array.isArray(v) && !(v instanceof Uint8Array);
const num = (v: CborValue | undefined): number | undefined => (typeof v === "number" && Number.isSafeInteger(v) && v >= 0 ? v : undefined);
const bytes = (v: CborValue | undefined): Uint8Array | undefined => (v instanceof Uint8Array ? v : undefined);
const str = (v: CborValue | undefined): string | undefined => (typeof v === "string" ? v : undefined);
const list = (v: CborValue | undefined): CborValue[] => (Array.isArray(v) ? v : []);

interface BmffAssertion {
  label: string;
  version: number;
  value: Obj;
}

type Found = { assertion: BmffAssertion } | { problem: SegmentProblem } | { none: true };

/**
 * The active manifest's BMFF hash assertion, checked against the hash the claim
 * records for it. The active manifest is the last one in the store.
 */
function activeBmffAssertion(store: Uint8Array): Found {
  const top = readBoxHeader(store, 0);
  if (!top || top.type !== "jumb") return { none: true };
  const d = readDescription(store, top);
  const jd = readBoxHeader(store, top.offset + top.headerLength, top.offset + top.length);
  if (!d || !jd) return { none: true };
  const manifests = jumbs(store, { box: top, uuid: d.uuid, content: jd.offset + jd.length });
  const active = manifests[manifests.length - 1];
  if (!active) return { none: true };
  const parts = jumbs(store, active);
  const assertions = parts.find((p) => p.label === "c2pa.assertions");
  const claimBox = parts.find((p) => p.label === "c2pa.claim.v2") ?? parts.find((p) => p.label === "c2pa.claim");
  const claim = claimBox ? cborOf(store, claimBox) : undefined;
  if (!assertions || !isObj(claim)) return { none: true };
  const box = jumbs(store, assertions).find((a) => a.label !== undefined && /^c2pa\.hash\.bmff(\.v[0-9]+)?(__[0-9]+)?$/.test(a.label));
  if (!box) return { none: true };
  const label = box.label!;
  const version = Number(/\.v([0-9]+)/.exec(label)?.[1] ?? 1);

  // The claim names each assertion by a JUMBF URI and its hash. The signature covers the claim,
  // so an assertion counts only when its bytes still hash to what the claim says.
  const refs = [...list(claim.created_assertions), ...list(claim.gathered_assertions), ...list(claim.assertions)].filter(isObj);
  const ref = refs.find((r) => {
    const url = str(r.url)?.replace(/^self#jumbf=/, "") ?? "";
    const path = url.split("/").filter(Boolean);
    return path[path.length - 1] === label && path[path.length - 2] === "c2pa.assertions" && (path.length === 2 || path[path.length - 3] === active.label);
  });
  if (!ref) return { problem: { code: "assertion.missing", message: `the claim does not list the ${label} assertion, so the stream's hashes are not signed` } };
  const alg = ALGS[str(ref.alg) ?? str(claim.alg) ?? "sha256"];
  const want = bytes(ref.hash);
  if (!alg || !want) return { problem: { code: "assertion.bmffHash.malformed", message: `the claim's reference to ${label} has no usable hash` } };
  const got = createHash(alg).update(store.subarray(box.box.offset + box.box.headerLength, box.box.offset + box.box.length)).digest();
  if (!got.equals(want)) return { problem: { code: "assertion.hashedURI.mismatch", message: `the ${label} assertion was changed after signing` } };
  const value = cborOf(store, box);
  if (!isObj(value)) return { problem: { code: "assertion.bmffHash.malformed", message: `the ${label} assertion cannot be read` } };
  return { assertion: { label, version, value } };
}

// ------------------------------------------------------------------ BMFF box tree

interface TreeBox {
  type: string;
  offset: number;
  size: number;
  version?: number;
  flags?: number;
  usertype?: string;
  children: TreeBox[];
}

/** Box types that c2pa-rs descends into. */
const CONTAINERS = new Set(["moov", "trak", "mdia", "minf", "stbl", "moof", "traf", "edts", "udta", "dinf", "tref", "treg", "mvex", "mfra", "meta", "schi"]);
/** Box types c2pa-rs reads a version and flags for. */
const FULL_BOXES = new Set(
  ("pdin mvhd tkhd mdhd hdlr nmhd elng stsd stdp stts ctts cslg stss stsh elst dref stsz stz2 stsc stco co64 padb subs saiz saio mehd trex mfhd tfhd trun tfra mfro tfdt leva trep " +
    "assp sbgp sgpd csgp cprt tsel kind meta bxml iloc pitm ipro infe iinf iref ipma schm fiin fpar fecr gitn fire stri stsg stvi csch sidx ssix prft srpp vmhd smhd srat chnl dmix " +
    "txtC mime uriI hmhd sthd vvhd medc").split(" ").concat(["xml ", "uri "]),
);

class BmffError extends Error {}

/** The box tree as c2pa-rs builds it for hashing. */
function boxTree(buf: Uint8Array): TreeBox[] {
  const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  const walk = (start: number, end: number, depth: number): TreeBox[] => {
    if (depth > MAX_DEPTH) throw new BmffError("boxes are nested too deeply");
    const out: TreeBox[] = [];
    let p = start;
    while (p < end) {
      if (p + 8 > end) break; // a header that can't be read ends the walk, as in c2pa-rs
      let size = dv.getUint32(p);
      const type = String.fromCharCode(buf[p + 4]!, buf[p + 5]!, buf[p + 6]!, buf[p + 7]!);
      let header = 8;
      if (size === 1) {
        if (p + 16 > end) break;
        const big = dv.getBigUint64(p + 8);
        if (big > BigInt(Number.MAX_SAFE_INTEGER)) throw new BmffError(`box ${type} at ${p} is too large`);
        size = Number(big);
        header = 16;
      }
      if (size === 0) break;
      if (size < header) throw new BmffError(`box ${type} at ${p} has an impossible size`);
      if (p + size > end) {
        if (type === "mdat") size = end - p;
        else throw new BmffError(`box ${type} at ${p} runs past its parent`);
      }
      const box: TreeBox = { type, offset: p, size, children: [] };
      let body = p + header;
      if (type === "uuid") {
        if (body + 16 > p + size) throw new BmffError(`uuid box at ${p} is too small`);
        box.usertype = Buffer.from(buf.subarray(body, body + 16)).toString("hex");
        body += 16;
        if (box.usertype === C2PA_UUID) {
          if (body + 4 > p + size) throw new BmffError(`C2PA box at ${p} is too small`);
          box.version = buf[body]!;
          box.flags = dv.getUint32(body) & 0xffffff;
        }
      } else if (FULL_BOXES.has(type) && !(type === "meta" && quickTimeMeta(buf, body, p + size))) {
        if (body + 4 > p + size) throw new BmffError(`box ${type} at ${p} is too small`);
        box.version = buf[body]!;
        box.flags = dv.getUint32(body) & 0xffffff;
        body += 4;
      }
      if (CONTAINERS.has(type) && type !== "uuid") box.children = walk(body, p + size, depth + 1);
      out.push(box);
      p += size;
    }
    return out;
  };
  return walk(0, buf.length, 0);
}

/** A QuickTime `meta` box has no version and flags: its first child header follows at once. */
function quickTimeMeta(buf: Uint8Array, body: number, end: number): boolean {
  if (body + 8 > end) return false;
  const t = String.fromCharCode(buf[body + 4]!, buf[body + 5]!, buf[body + 6]!, buf[body + 7]!);
  return t === "hdlr" || t === "keys" || t === "ilst" || t === "mhdr";
}

/** The boxes an exclusion's xpath names, as c2pa-rs's `fetch` finds them. */
function fetch(tree: TreeBox[], xpath: string): TreeBox[] {
  const parts = xpath.replace(/^\/+/, "").split("/");
  let candidates = tree;
  let current: TreeBox[] = [];
  for (const part of parts) {
    if (part.length < 4) return [];
    if (candidates.length === 0) return [];
    const m = /^([^[]+)\[(\d+)\]$/.exec(part);
    if (part.includes("[")) {
      if (!m || m[1]!.length < 4 || Number(m[2]) === 0) return [];
      const named = candidates.filter((b) => b.type === m[1]);
      const pick = named[Number(m[2]) - 1];
      if (!pick) return [];
      current = [pick];
      candidates = pick.children;
    } else {
      current = candidates.filter((b) => b.type === part);
      candidates = current.flatMap((b) => b.children);
    }
  }
  return current;
}

// ------------------------------------------------------------------ hashing

interface Exclusion {
  xpath: string;
  length?: number;
  version?: number;
  flags?: Uint8Array;
  exact?: boolean;
  data?: Array<{ offset: number; value: Uint8Array }>;
  subset?: Array<{ offset: number; length: number }>;
}

function readExclusions(v: CborValue | undefined): Exclusion[] | string {
  const raw = list(v);
  if (raw.length === 0) return "the assertion lists no exclusions";
  if (raw.length > MAX_LIST) return "the assertion lists too many exclusions";
  const out: Exclusion[] = [];
  for (const e of raw) {
    if (!isObj(e) || typeof e.xpath !== "string") return "an exclusion has no xpath";
    const ex: Exclusion = { xpath: e.xpath };
    if (e.length !== undefined && e.length !== null) {
      const n = num(e.length);
      if (n === undefined) return "an exclusion has a bad length";
      ex.length = n;
    }
    if (e.version !== undefined && e.version !== null) {
      const n = num(e.version);
      if (n === undefined) return "an exclusion has a bad version";
      ex.version = n;
    }
    if (e.flags !== undefined && e.flags !== null) {
      const f = bytes(e.flags);
      if (!f) return "an exclusion has bad flags";
      ex.flags = f;
    }
    if (typeof e.exact === "boolean") ex.exact = e.exact;
    if (e.data !== undefined && e.data !== null) {
      const d = list(e.data);
      if (d.length > MAX_LIST) return "an exclusion has too many data matches";
      ex.data = [];
      for (const x of d) {
        const offset = isObj(x) ? num(x.offset) : undefined;
        const value = isObj(x) ? bytes(x.value) : undefined;
        if (offset === undefined || !value) return "an exclusion has a bad data match";
        ex.data.push({ offset, value });
      }
    }
    if (e.subset !== undefined && e.subset !== null) {
      const s = list(e.subset);
      if (s.length > MAX_LIST) return "an exclusion has too many subsets";
      ex.subset = [];
      for (const x of s) {
        const offset = isObj(x) ? num(x.offset) : undefined;
        const length = isObj(x) ? num(x.length) : undefined;
        if (offset === undefined || length === undefined) return "an exclusion has a bad subset";
        ex.subset.push({ offset, length });
      }
      // As c2pa-rs requires: subsets in order of offset, none overlapping.
      for (let i = 1; i < ex.subset.length; i++) {
        const a = ex.subset[i - 1]!;
        const b = ex.subset[i]!;
        if (b.offset < a.offset || a.offset + a.length > b.offset) return "an exclusion's subsets are out of order or overlap";
      }
    }
    out.push(ex);
  }
  return out;
}

/**
 * The hash of a file minus the exclusions. For BMFF hash version 2 and later,
 * the start offset of each top-level box that is not wholly excluded is hashed,
 * as 8 big-endian bytes, just before the box's bytes, so moving a box changes
 * the hash even when its bytes don't.
 */
export function bmffExclusionHash(buf: Uint8Array, exclusions: Exclusion[], version: number, alg: string): Buffer {
  if (buf.length < 1) throw new BmffError("there is no data to hash");
  const tree = boxTree(buf);
  const removedBoxes = new Set<number>();
  const removed: Array<{ start: number; length: number }> = [];
  for (const ex of exclusions) {
    for (const box of fetch(tree, ex.xpath)) {
      if (ex.length !== undefined && ex.length !== box.size) continue;
      if (ex.version !== undefined && box.version !== undefined && ex.version !== box.version) continue;
      if (ex.flags && box.flags !== undefined) {
        const f = ex.flags.length >= 3 ? (ex.flags[0]! << 16) | (ex.flags[1]! << 8) | ex.flags[2]! : 0;
        // c2pa-rs puts the three flag bytes in the top of a 32-bit word and compares that with the box's
        // 24-bit flags, so only all-zero flags ever match exactly. Kept as is, so both agree on every stream.
        const desired = (f << 8) >>> 0;
        if (ex.exact ?? true) {
          if (desired !== box.flags) continue;
        } else if (((desired | box.flags) >>> 0) !== desired) continue;
      }
      if (ex.data) {
        let ok = true;
        for (const d of ex.data) {
          const at = box.offset + d.offset;
          if (at + d.value.length > buf.length) throw new BmffError(`an exclusion's data match reads past the end of the file`);
          if (!Buffer.from(buf.buffer, buf.byteOffset + at, d.value.length).equals(d.value)) {
            ok = false;
            break;
          }
        }
        if (!ok) continue;
      }
      if (ex.subset) {
        for (const s of ex.subset) {
          if (s.offset > box.size) continue;
          const length = s.length === 0 ? box.size - s.offset : Math.min(s.length, box.size - s.offset);
          removed.push({ start: box.offset + s.offset, length });
        }
      } else {
        removed.push({ start: box.offset, length: box.size });
        removedBoxes.add(box.offset);
      }
    }
  }
  // A fully excluded top-level box loses its offset too.
  const topLevel = tree.map((b) => b.offset).filter((o) => !removedBoxes.has(o)).sort((a, b) => a - b);
  removed.sort((a, b) => a.start - b.start);
  const last = removed[removed.length - 1];
  if (last && last.start + last.length > buf.length) throw new BmffError("an exclusion runs past the end of the file");

  // The bytes kept: the whole file minus the excluded ranges, as half-open [start, end).
  const kept: Array<[number, number]> = [];
  let p = 0;
  for (const r of removed) {
    if (r.length === 0) continue;
    if (r.start > p) kept.push([p, r.start]);
    p = Math.max(p, r.start + r.length);
  }
  if (p < buf.length) kept.push([p, buf.length]);

  const h = createHash(alg);
  const offsets = version > 1 ? topLevel : [];
  if (offsets.length === 0) {
    for (const [s, e] of kept) h.update(buf.subarray(s, e));
    return h.digest();
  }
  // Split the kept ranges at each offset and put the offset in front of its box's bytes.
  type Item = { at: number; offset: true } | { at: number; end: number; offset?: false };
  // Both lists are sorted, so one pass places every offset (linear, whatever the box count).
  const items: Item[] = [];
  const placed = new Set<number>();
  let j = 0;
  for (const [s, e] of kept) {
    while (j < offsets.length && offsets[j]! < s) j++;
    let cur = s;
    while (j < offsets.length && offsets[j]! < e) {
      const os = offsets[j++]!;
      if (os > cur) items.push({ at: cur, end: os });
      items.push({ at: os, offset: true });
      placed.add(os);
      cur = os;
    }
    items.push({ at: cur, end: e });
  }
  // An offset of a box whose start was excluded by a subset is hashed in its place, when it falls between kept bytes.
  const first = items[0]?.at ?? 0;
  const lastItem = items[items.length - 1];
  const end = lastItem ? (lastItem.offset ? lastItem.at : lastItem.end - 1) : buf.length - 1;
  for (const os of offsets) {
    // An offset inside a kept range was placed above; only those in excluded bytes are left.
    if (!placed.has(os) && os > first && os < end) items.push({ at: os, offset: true });
  }
  items.sort((a, b) => a.at - b.at || (a.offset ? -1 : 0) - (b.offset ? -1 : 0));
  const word = Buffer.alloc(8);
  for (const it of items) {
    if (it.offset) {
      word.writeBigUInt64BE(BigInt(it.at));
      h.update(word);
    } else h.update(buf.subarray(it.at, it.end));
  }
  return h.digest();
}

// ------------------------------------------------------------------ Merkle trees

interface MerkleMap {
  uniqueId: number;
  localId: number;
  count: number;
  alg?: string;
  initHash?: Uint8Array;
  hashes: Uint8Array[];
}

/** Leaf counts per layer, from the leaves up to the root: [n, ceil(n/2), ..., 1]. */
function layout(n: number): number[] {
  const layers = [n];
  while (layers[layers.length - 1]! > 1) layers.push(Math.ceil(layers[layers.length - 1]! / 2));
  return layers;
}

/**
 * Walk a proof from a leaf to the stored hashes, as c2pa-rs does: at each layer
 * the leaf's sibling, when it has one, comes from the proof; a node without a
 * sibling moves up unchanged. The walk stops at the layer as wide as the
 * stored hash list and compares with the stored hash at that position.
 */
export function checkMerkleProof(alg: string, map: { count: number; hashes: Uint8Array[] }, leaf: Uint8Array, location: number, proof: Uint8Array[] | undefined): boolean {
  if (location >= map.count) return false;
  let index = location;
  let hash = Buffer.from(leaf);
  let used = 0;
  const pair = (l: Uint8Array, r: Uint8Array) => createHash(alg).update(l).update(r).digest();
  for (const layer of layout(map.count)) {
    if (layer === map.hashes.length) break;
    if (proof) {
      if (index % 2 === 1) {
        if (index - 1 < layer) {
          const p = proof[used++];
          if (!p) return false;
          hash = pair(p, hash);
        }
      } else if (index + 1 < layer) {
        const p = proof[used++];
        if (!p) return false;
        hash = pair(hash, p);
      }
    }
    index = Math.floor(index / 2);
  }
  const want = map.hashes[index];
  return !!want && hash.equals(want);
}

interface SegmentProof {
  uniqueId: number;
  localId: number;
  location: number;
  hashes?: Uint8Array[];
}

/** The proofs a media segment carries: top-level C2PA uuid boxes whose purpose is "merkle". */
function proofsIn(seg: Uint8Array, tree: TreeBox[]): SegmentProof[] | string {
  const out: SegmentProof[] = [];
  for (const b of tree) {
    if (b.type !== "uuid" || b.usertype !== C2PA_UUID) continue;
    const header = new DataView(seg.buffer, seg.byteOffset).getUint32(b.offset) === 1 ? 16 : 8;
    let p = b.offset + header + 16 + 4;
    const end = b.offset + b.size;
    const s = p;
    while (p < end && seg[p] !== 0) p++;
    if (p >= end) return "a C2PA box in the segment has no purpose";
    const purpose = Buffer.from(seg.subarray(s, p)).toString("latin1");
    if (purpose !== "merkle") continue;
    let v: CborValue;
    try {
      v = decodeCbor(seg.subarray(p + 1, end));
    } catch {
      return "the segment's proof box cannot be read";
    }
    const uniqueId = isObj(v) ? num(v.uniqueId) : undefined;
    const localId = isObj(v) ? num(v.localId) : undefined;
    const location = isObj(v) ? num(v.location) : undefined;
    if (!isObj(v) || uniqueId === undefined || localId === undefined || location === undefined) return "the segment's proof box is missing its ids or position";
    const hashes = v.hashes === undefined || v.hashes === null ? undefined : list(v.hashes).map(bytes);
    if (hashes && (hashes.length > 64 || hashes.some((h) => !h))) return "the segment's proof has bad hashes";
    out.push({ uniqueId, localId, location, ...(hashes ? { hashes: hashes as Uint8Array[] } : {}) });
  }
  return out;
}

function readMaps(v: CborValue | undefined): MerkleMap[] | string {
  const raw = list(v);
  if (raw.length > MAX_LIST) return "the assertion has too many Merkle trees";
  const out: MerkleMap[] = [];
  for (const m of raw) {
    if (!isObj(m)) return "a Merkle tree entry cannot be read";
    const uniqueId = num(m.uniqueId);
    const localId = num(m.localId);
    const count = num(m.count);
    const hashes = list(m.hashes).map(bytes);
    if (uniqueId === undefined || localId === undefined || count === undefined || count === 0 || count > MAX_LEAVES) return "a Merkle tree entry has bad ids or a bad leaf count";
    if (hashes.length === 0 || hashes.length > count || hashes.some((h) => !h)) return "a Merkle tree entry has bad hashes";
    if (m.fixedBlockSize !== undefined || m.variableBlockSizes !== undefined) return "a Merkle tree hashes chunks of one file, not separate segments";
    const initHash = bytes(m.initHash);
    out.push({ uniqueId, localId, count, ...(str(m.alg) ? { alg: str(m.alg)! } : {}), ...(initHash ? { initHash } : {}), hashes: hashes as Uint8Array[] });
  }
  return out;
}

// ------------------------------------------------------------------ the check

/**
 * Check a stream signed segment by segment.
 *
 * @param store The C2PA store read from the init segment.
 * @param init The init segment's bytes.
 * @param segments The media segments, in playlist order.
 */
export function verifySegmentProofs(store: Uint8Array | undefined, init: Uint8Array, segments: Uint8Array[]): SegmentProofReport {
  const report = (status: SegmentProofReport["status"], extra: Partial<SegmentProofReport> = {}): SegmentProofReport => ({
    status,
    segments: segments.length,
    withProof: 0,
    trees: [],
    problems: [],
    ...extra,
  });
  if (!store) return report("no-manifest");
  const found = activeBmffAssertion(store);
  if ("none" in found) return report("not-segmented");
  if ("problem" in found) return report("invalid", { problems: [found.problem] });
  const { label, version, value } = found.assertion;
  // One hash over the whole file, or no tree: the stream is checked as one file.
  if (value.hash !== undefined && value.hash !== null) return report("not-segmented", { assertion: label });
  if (value.merkle === undefined || value.merkle === null) return report("not-segmented", { assertion: label });
  const fail = (code: SegmentProblemCode, message: string, segment?: number) => report("invalid", { assertion: label, problems: [{ code, message, ...(segment !== undefined ? { segment } : {}) }] });
  if (value.url !== undefined) return fail("assertion.bmffHash.malformed", `${label} points to a remote hash, which C2PA no longer allows`);
  const exclusions = readExclusions(value.exclusions);
  if (typeof exclusions === "string") return fail("assertion.bmffHash.malformed", exclusions);
  const maps = readMaps(value.merkle);
  if (typeof maps === "string") return fail("assertion.bmffHash.malformed", maps);
  const defaultAlg = str(value.alg) ?? "sha256";

  if (segments.length === 0) return fail("stream.segment.missing", "the stream has no media segments");
  const problems: SegmentProblem[] = [];
  const trees = new Map<MerkleMap, { matched: number; order: Array<{ segment: number; location: number }> }>();
  const initChecked = new Set<MerkleMap>();
  let withProof = 0;
  for (const [k, seg] of segments.entries()) {
    const i = k + 1; // segments are counted from 1, in playlist order
    let tree: TreeBox[];
    try {
      tree = boxTree(seg);
    } catch (e) {
      problems.push({ code: "assertion.bmffHash.mismatch", message: `segment ${i} is not a readable MP4 fragment (${(e as Error).message})`, segment: i });
      continue;
    }
    const proofs = proofsIn(seg, tree);
    if (typeof proofs === "string") {
      problems.push({ code: "assertion.bmffHash.mismatch", message: `segment ${i}: ${proofs}`, segment: i });
      continue;
    }
    if (proofs.length === 0) {
      problems.push({ code: "assertion.bmffHash.mismatch", message: `segment ${i} carries no proof, so it is not part of the signed stream`, segment: i });
      continue;
    }
    // One proof per tree is all a signer writes. More would each cost a pass over the segment.
    if (proofs.length > maps.length) {
      problems.push({ code: "assertion.bmffHash.mismatch", message: `segment ${i} carries ${proofs.length} proofs for ${maps.length} signed tree${maps.length === 1 ? "" : "s"}`, segment: i });
      continue;
    }
    withProof++;
    const leaves = new Map<string, Buffer | Error>(); // the segment's hash, once per algorithm
    for (const proof of proofs) {
      const map = maps.find((m) => m.uniqueId === proof.uniqueId && m.localId === proof.localId);
      if (!map) {
        problems.push({ code: "assertion.bmffHash.mismatch", message: `segment ${i}'s proof names a tree (${proof.uniqueId}/${proof.localId}) the manifest does not sign`, segment: i });
        continue;
      }
      const alg = ALGS[map.alg ?? defaultAlg];
      if (!alg) return fail("assertion.bmffHash.malformed", `the hash algorithm ${map.alg ?? defaultAlg} is not supported`);
      if (!map.initHash) return fail("assertion.bmffHash.malformed", "a Merkle tree for a segmented stream has no init segment hash");
      if (!initChecked.has(map)) {
        let initHash: Buffer;
        try {
          initHash = bmffExclusionHash(init, exclusions, version, alg);
        } catch (e) {
          return fail("assertion.bmffHash.mismatch", `the init segment cannot be hashed: ${(e as Error).message}`);
        }
        if (!initHash.equals(map.initHash)) return fail("assertion.bmffHash.mismatch", "the init segment was changed after signing");
        initChecked.add(map);
      }
      let leaf = leaves.get(alg);
      if (leaf === undefined) {
        try {
          leaf = bmffExclusionHash(seg, exclusions, version, alg);
        } catch (e) {
          leaf = e as Error;
        }
        leaves.set(alg, leaf);
      }
      if (leaf instanceof Error) {
        problems.push({ code: "assertion.bmffHash.mismatch", message: `segment ${i} cannot be hashed: ${leaf.message}`, segment: i });
        continue;
      }
      const state = trees.get(map) ?? { matched: 0, order: [] };
      trees.set(map, state);
      // The position is kept even when the segment fails, so a changed segment is not also reported as missing.
      state.order.push({ segment: i, location: proof.location });
      if (!checkMerkleProof(alg, map, leaf, proof.location, proof.hashes)) {
        problems.push({ code: "assertion.bmffHash.mismatch", message: `segment ${i} does not match the signed stream: its bytes were changed, or it comes from another stream`, segment: i });
        continue;
      }
      state.matched++;
    }
  }
  // What c2pa-rs leaves to the player: every signed segment once, in order.
  for (const [map, state] of trees) problems.push(...orderProblems(map.count, state.order));
  return report(problems.length ? "invalid" : "valid", {
    assertion: label,
    withProof,
    trees: [...trees].map(([m, s]) => ({ uniqueId: m.uniqueId, localId: m.localId, count: m.count, matched: s.matched })),
    problems,
  });
}

/** "3", "3 and 4", "3 to 7": signed segment numbers for a sentence. */
function spans(ns: number[]): string {
  const parts: string[] = [];
  for (let i = 0; i < ns.length; ) {
    let j = i;
    while (j + 1 < ns.length && ns[j + 1] === ns[j]! + 1) j++;
    parts.push(j === i ? String(ns[i]) : j === i + 1 ? `${ns[i]}, ${ns[j]}` : `${ns[i]} to ${ns[j]}`);
    i = j + 1;
  }
  const shown = parts.length > 6 ? [...parts.slice(0, 5), `${parts.length - 5} more ranges`] : parts;
  return shown.length > 1 ? `${shown.slice(0, -1).join(", ")} and ${shown[shown.length - 1]}` : shown[0]!;
}

/** Repeated, missing and out-of-order segments of one tree, in that order. */
function orderProblems(count: number, order: Array<{ segment: number; location: number }>): SegmentProblem[] {
  const problems: SegmentProblem[] = [];
  const seen = new Set<number>();
  const firsts: Array<{ segment: number; location: number }> = [];
  for (const o of order) {
    if (o.location >= count) continue; // already reported: its proof can't match
    if (seen.has(o.location)) problems.push({ code: "stream.segment.duplicated", message: `segment ${o.segment} repeats signed segment ${o.location + 1}`, segment: o.segment });
    else {
      seen.add(o.location);
      firsts.push(o);
    }
  }
  const missing: number[] = [];
  for (let l = 0; l < count && missing.length < 10_000; l++) if (!seen.has(l)) missing.push(l + 1);
  if (missing.length) {
    const plural = missing.length > 1;
    problems.push({
      code: "stream.segment.missing",
      message: `signed segment${plural ? "s" : ""} ${spans(missing)} of ${count} ${plural ? "are" : "is"} not in the playlist`,
    });
  }
  const swapped = firsts.findIndex((o, k) => k > 0 && o.location < firsts[k - 1]!.location);
  if (swapped > 0) {
    const o = firsts[swapped]!;
    problems.push({
      code: "stream.segment.outOfOrder",
      message: `the segments are out of order: segment ${o.segment} is signed segment ${o.location + 1}, but it comes after signed segment ${firsts[swapped - 1]!.location + 1}`,
      segment: o.segment,
    });
  }
  return problems;
}
