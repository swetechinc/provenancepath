/**
 * ISCC v0 (ISO 24138) in plain TypeScript: the Image-Code, Audio-Code,
 * Video-Code, Data-Code and Instance-Code units, their headers, and the
 * ISCC-SEQ that C2PA uses as the value of an `io.iscc.v0` soft binding
 * (IEP-0020).
 *
 * The algorithms follow iscc-core 1.5.0 step by step and are checked against
 * its conformance vectors in the tests. Image normalization (decoding, border
 * trim, grayscale, 32 x 32 resize) lives in normalize.ts; audio and video
 * features (Chromaprint, MPEG-7 frame signatures) come from media.ts.
 */
import { blake3 } from "@noble/hashes/blake3.js";
import { CDC_GEAR, MPA, MPB, WTA_VIDEO_ID_PERMUTATIONS } from "./constants.js";

export const MainType = { META: 0, SEMANTIC: 1, CONTENT: 2, DATA: 3, INSTANCE: 4, ISCC: 5 } as const;
export const ContentSubType = { TEXT: 0, IMAGE: 1, AUDIO: 2, VIDEO: 3, MIXED: 4 } as const;

/** One ISCC-UNIT: its header fields and body. */
export interface IsccUnit {
  mainType: number;
  subType: number;
  version: number;
  /** Body length in bits. */
  bits: number;
  body: Uint8Array;
}

// ---------------------------------------------------------------------------
// Discrete cosine transform and the Image-Code soft hash

/** Fast DCT (Nayuki), the same recursion and operation order as iscc_core.dct.alg_dct. */
export function dct(v: readonly number[]): number[] {
  const n = v.length;
  if (n === 1) return [v[0]!];
  if (n === 0 || n % 2 !== 0) throw new Error("DCT input length must be a power of two");
  const half = n / 2;
  const alpha: number[] = [];
  const beta: number[] = [];
  for (let i = 0; i < half; i++) {
    alpha.push(v[i]! + v[n - 1 - i]!);
    beta.push((v[i]! - v[n - 1 - i]!) / (Math.cos(((i + 0.5) * Math.PI) / n) * 2.0));
  }
  const a = dct(alpha);
  const b = dct(beta);
  const out: number[] = [];
  for (let i = 0; i < half - 1; i++) {
    out.push(a[i]!);
    out.push(b[i]! + b[i + 1]!);
  }
  out.push(a[half - 1]!);
  out.push(b[half - 1]!);
  return out;
}

function median(values: number[]): number {
  const s = [...values].sort((x, y) => x - y);
  const m = s.length >> 1;
  return s.length % 2 ? s[m]! : (s[m - 1]! + s[m]!) / 2;
}

/**
 * The Image-Code body for 1024 normalized gray pixels (32 x 32, row by row).
 * Bits come from the four 8 x 8 corners of the upper-left 16 x 16 of the DCT
 * matrix, each compared with its own median.
 */
export function softHashImage(pixels: ArrayLike<number>, bits = 256): Uint8Array {
  if (pixels.length !== 1024) throw new Error(`Image-Code needs 1024 pixels, got ${pixels.length}`);
  if (bits > 256 || bits % 32 !== 0) throw new Error("Image-Code length must be a multiple of 32 up to 256 bits");
  const rows: number[][] = [];
  for (let r = 0; r < 32; r++) rows.push(dct(Array.from({ length: 32 }, (_, c) => pixels[r * 32 + c]!)));
  // DCT of each column, then transpose back so matrix[y][x].
  const cols: number[][] = [];
  for (let c = 0; c < 32; c++) cols.push(dct(rows.map((row) => row[c]!)));
  const matrix = Array.from({ length: 32 }, (_, y) => cols.map((col) => col[y]!));
  const out: number[] = [];
  for (const [x, y] of [
    [0, 0],
    [8, 0],
    [0, 8],
    [8, 8],
  ] as const) {
    const flat: number[] = [];
    for (let j = y; j < y + 8; j++) for (let i = x; i < x + 8; i++) flat.push(matrix[j]![i]!);
    const med = median(flat);
    for (const value of flat) out.push(value > med ? 1 : 0);
    if (out.length >= bits) break;
  }
  return bitsToBytes(out.slice(0, bits));
}

// ---------------------------------------------------------------------------
// Audio-Code and Video-Code soft hashes

/**
 * Similarity hash of equal-length digests (iscc_core.simhash.alg_simhash): a
 * bit is set when at least half of the digests have it set.
 */
export function simhash(digests: readonly Uint8Array[]): Uint8Array {
  if (!digests.length) throw new Error("simhash needs at least one digest");
  const nBytes = digests[0]!.length;
  const counts = new Array<number>(nBytes * 8).fill(0);
  for (const d of digests) {
    if (d.length !== nBytes) throw new Error("simhash digests must have the same length");
    for (let i = 0; i < nBytes * 8; i++) counts[i]! += (d[i >> 3]! >> (7 - (i & 7))) & 1;
  }
  const min = digests.length / 2;
  return bitsToBytes(counts.map((c) => (c >= min ? 1 : 0)));
}

/** A signed 32-bit integer as 4 big-endian bytes (int.to_bytes(4, "big", signed=True)). */
function int32Bytes(v: number): Uint8Array {
  if (!Number.isInteger(v) || v < -(2 ** 31) || v >= 2 ** 31) throw new Error(`Chromaprint value ${v} is not a signed 32-bit integer`);
  const out = new Uint8Array(4);
  new DataView(out.buffer).setInt32(0, v);
  return out;
}

/** Splits `items` into `n` parts in order, the first ones one longer when it does not divide evenly (more_itertools.divide). */
function divide<T>(n: number, items: readonly T[]): T[][] {
  const q = Math.floor(items.length / n);
  const r = items.length % n;
  const parts: T[][] = [];
  let start = 0;
  for (let i = 0; i < n; i++) {
    const end = start + q + (i < r ? 1 : 0);
    parts.push(items.slice(start, end));
    start = end;
  }
  return parts;
}

/**
 * The Audio-Code body for a Chromaprint vector of signed 32-bit integers, as
 * `fpcalc -raw -signed` prints it (iscc_core.code_content_audio.soft_hash_audio_v0):
 * a simhash of the whole vector, of each quarter in order, then of each third
 * of the sorted vector, 32 bits each. An empty vector gives 256 zero bits
 * whatever `bits` asks for, as in iscc-core; the unit encoding cuts them.
 */
export function softHashAudio(cv: readonly number[], bits = 256): Uint8Array {
  if (bits < 64 || bits > 256 || bits % 32 !== 0) throw new Error("Audio-Code length must be a multiple of 32 from 64 to 256 bits");
  if (!cv.length) return new Uint8Array(32);
  const part = (vs: readonly number[]) => (vs.length ? simhash(vs.map(int32Bytes)) : new Uint8Array(4));
  const parts = [part(cv)];
  for (const q of divide(4, cv)) parts.push(part(q));
  const sorted = [...cv].sort((a, b) => a - b);
  for (const t of divide(3, sorted)) parts.push(part(t));
  return concat(parts).subarray(0, bits / 8);
}

/**
 * Winner-take-all hash of a 380-value vector (iscc_core.wtahash.alg_wtahash):
 * one bit per index pair, set when the second value is the larger.
 */
export function wtaHash(vec: ArrayLike<number>, bits = 256): Uint8Array {
  if (bits < 8 || bits > WTA_VIDEO_ID_PERMUTATIONS.length || bits % 8 !== 0) throw new Error("WTA hash length must be a multiple of 8 up to 256 bits");
  const out: number[] = [];
  for (const [a, b] of WTA_VIDEO_ID_PERMUTATIONS.slice(0, bits)) out.push(vec[b]! > vec[a]! ? 1 : 0);
  return bitsToBytes(out);
}

/**
 * The Video-Code body for MPEG-7 frame signatures, 380 values each
 * (iscc_core.code_content_video.soft_hash_video_v0): the column sums of the
 * distinct signatures, WTA-hashed.
 */
export function softHashVideo(frameSigs: readonly ArrayLike<number>[], bits = 256): Uint8Array {
  if (!frameSigs.length) throw new Error("Video-Code needs at least one frame signature");
  const unique = new Map<string, ArrayLike<number>>();
  for (const sig of frameSigs) unique.set(Array.from(sig).join(","), sig);
  const width = Math.min(...[...unique.values()].map((s) => s.length));
  const sums = new Array<number>(width).fill(0);
  for (const sig of unique.values()) for (let i = 0; i < width; i++) sums[i]! += sig[i]!;
  return wtaHash(sums, bits);
}

// ---------------------------------------------------------------------------
// Data-Code: content-defined chunks, xxHash32 features, 256-bit minhash

const P1 = 2654435761;
const P2 = 2246822519;
const P3 = 3266489917;
const P4 = 668265263;
const P5 = 374761393;
const rotl = (x: number, r: number) => ((x << r) | (x >>> (32 - r))) >>> 0;
const mul = (a: number, b: number) => Math.imul(a, b) >>> 0;
const u32 = (b: Uint8Array, i: number) => (b[i]! | (b[i + 1]! << 8) | (b[i + 2]! << 16) | (b[i + 3]! << 24)) >>> 0;

/** xxHash32 with seed 0. */
export function xxh32(data: Uint8Array): number {
  const len = data.length;
  let i = 0;
  let h: number;
  if (len >= 16) {
    let v1 = (P1 + P2) >>> 0;
    let v2 = P2;
    let v3 = 0;
    let v4 = (0 - P1) >>> 0;
    const limit = len - 16;
    while (i <= limit) {
      v1 = mul(rotl((v1 + mul(u32(data, i), P2)) >>> 0, 13), P1);
      v2 = mul(rotl((v2 + mul(u32(data, i + 4), P2)) >>> 0, 13), P1);
      v3 = mul(rotl((v3 + mul(u32(data, i + 8), P2)) >>> 0, 13), P1);
      v4 = mul(rotl((v4 + mul(u32(data, i + 12), P2)) >>> 0, 13), P1);
      i += 16;
    }
    h = (rotl(v1, 1) + rotl(v2, 7) + rotl(v3, 12) + rotl(v4, 18)) >>> 0;
  } else {
    h = P5;
  }
  h = (h + len) >>> 0;
  while (i + 4 <= len) {
    h = mul(rotl((h + mul(u32(data, i), P3)) >>> 0, 17), P4);
    i += 4;
  }
  while (i < len) {
    h = mul(rotl((h + mul(data[i]!, P5)) >>> 0, 11), P1);
    i++;
  }
  h ^= h >>> 15;
  h = mul(h, P2);
  h ^= h >>> 13;
  h = mul(h, P3);
  h ^= h >>> 16;
  return h >>> 0;
}

/** CDC parameters for a target average chunk size (iscc_core.cdc.alg_cdc_params). */
export function cdcParams(avg: number) {
  const min = Math.floor(avg / 4);
  const max = avg * 8;
  const offset = min + Math.ceil(min / 2);
  const center = avg - offset;
  const bits = Math.round(Math.log2(avg));
  return { min, max, center, maskS: 2 ** (bits + 1) - 1, maskL: 2 ** (bits - 1) - 1 };
}

/** Chunk boundaries of `data` (end offsets), as iscc_core.cdc.alg_cdc_chunks with utf32=false. */
export function cdcChunks(data: Uint8Array, avg = 1024): Uint8Array[] {
  if (data.length === 0) return [new Uint8Array(0)];
  const { min, max, center, maskS, maskL } = cdcParams(avg);
  const chunks: Uint8Array[] = [];
  let pos = 0;
  while (pos < data.length) {
    const size = data.length - pos;
    // The gear pattern stays below 2^33, so plain numbers hold it exactly; the masks fit in 32 bits.
    let pattern = 0;
    let i = Math.min(min, size);
    let cut = -1;
    let barrier = Math.min(center, size);
    while (i < barrier) {
      pattern = Math.floor(pattern / 2) + CDC_GEAR[data[pos + i]!]!;
      if ((pattern % 2 ** 32 & maskS) === 0) {
        cut = i + 1;
        break;
      }
      i++;
    }
    if (cut < 0) {
      barrier = Math.min(max, size);
      while (i < barrier) {
        pattern = Math.floor(pattern / 2) + CDC_GEAR[data[pos + i]!]!;
        if ((pattern % 2 ** 32 & maskL) === 0) {
          cut = i + 1;
          break;
        }
        i++;
      }
      if (cut < 0) cut = i;
    }
    chunks.push(data.subarray(pos, pos + cut));
    pos += cut;
  }
  return chunks;
}

const MAXI64 = (1n << 64n) - 1n;
const MPRIME = (1n << 61n) - 1n;
const MAXH = (1n << 32n) - 1n;

/** 256-bit minhash digest of integer features (iscc_core.minhash.alg_minhash_256). */
export function minhash256(features: readonly number[]): Uint8Array {
  const fs = features.map((f) => BigInt(f));
  const mh: bigint[] = [];
  for (let p = 0; p < MPA.length; p++) {
    const a = MPA[p]!;
    const b = MPB[p]!;
    let best = -1n;
    for (const f of fs) {
      const v = (((a * f + b) & MAXI64) % MPRIME) & MAXH;
      if (best < 0n || v < best) best = v;
    }
    mh.push(best);
  }
  const out: number[] = [];
  for (let bit = 0n; bit < 4n; bit++) for (const h of mh) out.push(Number((h >> bit) & 1n));
  return bitsToBytes(out);
}

/** The 256-bit Data-Code body of `data`. */
export function softHashData(data: Uint8Array): Uint8Array {
  const features = cdcChunks(data).map((c) => xxh32(c));
  return minhash256(features);
}

/** The 256-bit Instance-Code body: the BLAKE3 hash of the whole file. */
export function hashInstance(data: Uint8Array): Uint8Array {
  return blake3(data);
}

// ---------------------------------------------------------------------------
// Header, unit and sequence encoding

function pushVarnibble(out: number[], n: number) {
  if (n < 8) pushBits(out, n, 4);
  else if (n < 72) {
    pushBits(out, 0b10, 2);
    pushBits(out, n - 8, 6);
  } else if (n < 584) {
    pushBits(out, 0b110, 3);
    pushBits(out, n - 72, 9);
  } else if (n < 4680) {
    pushBits(out, 0b1110, 4);
    pushBits(out, n - 584, 12);
  } else throw new Error(`Value ${n} is too large for an ISCC header`);
}

function pushBits(out: number[], value: number, count: number) {
  for (let i = count - 1; i >= 0; i--) out.push((value >> i) & 1);
}

/** Length field for units of MainType META to INSTANCE: number of 32-bit blocks minus one. */
function encodeLength(mainType: number, bits: number): number {
  if (mainType > MainType.INSTANCE) throw new Error(`MainType ${mainType} is not a plain unit`);
  if (bits < 32 || bits % 32 !== 0) throw new Error(`Unit length ${bits} must be a positive multiple of 32`);
  return bits / 32 - 1;
}

export function encodeHeader(mainType: number, subType: number, version: number, length: number): Uint8Array {
  const out: number[] = [];
  for (const n of [mainType, subType, version, length]) pushVarnibble(out, n);
  while (out.length % 8) out.push(0);
  return bitsToBytes(out);
}

/** Header and body bytes of one unit. */
export function encodeUnit(u: IsccUnit): Uint8Array {
  const header = encodeHeader(u.mainType, u.subType, u.version, encodeLength(u.mainType, u.bits));
  const body = u.body.subarray(0, u.bits / 8);
  if (body.length !== u.bits / 8) throw new Error("Unit body is shorter than its length");
  return concat([header, body]);
}

/** Reads one unit from `raw` at `offset`; returns the unit and the offset after it. */
export function readUnit(raw: Uint8Array, offset = 0): { unit: IsccUnit; next: number } {
  let bitPos = offset * 8;
  const bit = () => {
    const byte = raw[bitPos >> 3];
    if (byte === undefined) throw new Error("ISCC header runs past the end of the data");
    const b = (byte >> (7 - (bitPos & 7))) & 1;
    bitPos++;
    return b;
  };
  const read = (count: number) => {
    let v = 0;
    for (let i = 0; i < count; i++) v = v * 2 + bit();
    return v;
  };
  const varnibble = () => {
    if (bit() === 0) return read(3);
    if (bit() === 0) return read(6) + 8;
    if (bit() === 0) return read(9) + 72;
    if (bit() === 0) return read(12) + 584;
    throw new Error("Invalid ISCC header nibble");
  };
  const mainType = varnibble();
  const subType = varnibble();
  const version = varnibble();
  const length = varnibble();
  if (mainType > MainType.INSTANCE) throw new Error(`ISCC MainType ${mainType} cannot appear in an ISCC-SEQ`);
  bitPos = Math.ceil(bitPos / 8) * 8;
  const start = bitPos / 8;
  const bits = (length + 1) * 32;
  const end = start + bits / 8;
  if (end > raw.length) throw new Error("ISCC unit body runs past the end of the data");
  return { unit: { mainType, subType, version, bits, body: raw.slice(start, end) }, next: end };
}

/** An ISCC-SEQ: the units' header and body bytes, one after another (IEP-0020). */
export function encodeSeq(units: readonly IsccUnit[]): Uint8Array {
  if (!units.length) throw new Error("An ISCC-SEQ needs at least one unit");
  return concat(units.map(encodeUnit));
}

export function decodeSeq(raw: Uint8Array): IsccUnit[] {
  if (!raw.length) throw new Error("Empty ISCC-SEQ");
  const units: IsccUnit[] = [];
  let pos = 0;
  while (pos < raw.length) {
    const { unit, next } = readUnit(raw, pos);
    units.push(unit);
    pos = next;
  }
  return units;
}

/** Canonical text form of one unit: "ISCC:" and RFC 4648 base32 without padding. */
export function unitToString(u: IsccUnit): string {
  return "ISCC:" + base32(encodeUnit(u));
}

export function unitFromString(s: string): IsccUnit {
  const raw = unbase32(s.replace(/^ISCC:/i, "").replace(/-/g, "").toUpperCase());
  const { unit, next } = readUnit(raw);
  if (next !== raw.length) throw new Error("Trailing data after the ISCC unit");
  return unit;
}

// ---------------------------------------------------------------------------
// Matching (IEP-0020)

/** Default similarity threshold from IEP-0020: 80, that is at most 51 of 256 bits differ. */
export const DEFAULT_THRESHOLD = 80;

/** True when any complete 64-bit word of an Image-Code body has fewer than 8 bits set (iscc-sdk 0.9.7). */
export function isFeaturelessImage(u: IsccUnit): boolean {
  if (u.mainType !== MainType.CONTENT || u.subType !== ContentSubType.IMAGE) return false;
  for (let i = 0; i + 8 <= u.body.length; i += 8) {
    let ones = 0;
    for (let j = i; j < i + 8; j++) ones += popcount(u.body[j]!);
    if (ones < 8) return true;
  }
  return false;
}

export interface UnitComparison {
  mainType: number;
  subType: number;
  /** 0 to 100, from the differing bits; 100 only for an identical body. */
  similarity: number;
  differingBits: number;
}

export interface SeqComparison {
  /** IEP-0020 score: 100 for an identical Instance-Code, else the best pair, capped at 99. -1 when no pair can be compared. */
  score: number;
  identical: boolean;
  pairs: UnitComparison[];
}

/**
 * Compares two ISCC-SEQs as IEP-0020 describes. Only 256-bit, version 0 units
 * of the same MainType and SubType are paired. Instance-Codes count only when
 * equal, and featureless Image-Codes are never paired.
 */
export function compareSeqs(a: readonly IsccUnit[], b: readonly IsccUnit[]): SeqComparison {
  const usable = (u: IsccUnit) => u.bits === 256 && u.version === 0;
  const pairs: UnitComparison[] = [];
  let identical = false;
  for (const x of a.filter(usable)) {
    for (const y of b.filter(usable)) {
      if (x.mainType !== y.mainType || x.subType !== y.subType) continue;
      if (x.mainType === MainType.INSTANCE) {
        if (equalBytes(x.body, y.body)) identical = true;
        continue;
      }
      if (isFeaturelessImage(x) || isFeaturelessImage(y)) continue;
      const d = hamming(x.body, y.body);
      pairs.push({ mainType: x.mainType, subType: x.subType, differingBits: d, similarity: Math.floor((100 * (256 - d)) / 256) });
    }
  }
  if (identical) return { score: 100, identical, pairs };
  if (!pairs.length) return { score: -1, identical, pairs };
  return { score: Math.min(99, Math.max(...pairs.map((p) => p.similarity))), identical, pairs };
}

// ---------------------------------------------------------------------------
// Bytes

export function hamming(a: Uint8Array, b: Uint8Array): number {
  if (a.length !== b.length) throw new Error("Cannot compare bodies of different lengths");
  let d = 0;
  for (let i = 0; i < a.length; i++) d += popcount(a[i]! ^ b[i]!);
  return d;
}

function popcount(x: number): number {
  let c = 0;
  while (x) {
    c += x & 1;
    x >>>= 1;
  }
  return c;
}

function equalBytes(a: Uint8Array, b: Uint8Array): boolean {
  return a.length === b.length && a.every((v, i) => v === b[i]);
}

function bitsToBytes(bits: readonly number[]): Uint8Array {
  const out = new Uint8Array(Math.ceil(bits.length / 8));
  bits.forEach((b, i) => {
    if (b) out[i >> 3]! |= 0x80 >> (i & 7);
  });
  return out;
}

function concat(parts: readonly Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
}

const B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

export function base32(bytes: Uint8Array): string {
  let out = "";
  let buffer = 0;
  let count = 0;
  for (const byte of bytes) {
    buffer = (buffer << 8) | byte;
    count += 8;
    while (count >= 5) {
      out += B32[(buffer >> (count - 5)) & 31];
      count -= 5;
    }
    buffer &= (1 << count) - 1;
  }
  if (count) out += B32[(buffer << (5 - count)) & 31];
  return out;
}

export function unbase32(s: string): Uint8Array {
  const out: number[] = [];
  let buffer = 0;
  let count = 0;
  let end = s.length;
  while (end > 0 && s[end - 1] === "=") end--;
  for (const ch of s.slice(0, end)) {
    const v = B32.indexOf(ch);
    if (v < 0) throw new Error(`Invalid base32 character ${JSON.stringify(ch)}`);
    buffer = (buffer << 5) | v;
    count += 5;
    if (count >= 8) {
      out.push((buffer >> (count - 8)) & 255);
      count -= 8;
      buffer &= (1 << count) - 1;
    }
  }
  return Uint8Array.from(out);
}
