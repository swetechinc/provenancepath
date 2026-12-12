import { createHash } from "node:crypto";
import type { TrackSummary } from "@provenancepath/core";

/**
 * MP4 (and MOV) track samples. A remux, a "fast start" rewrite or a switch to
 * fragmented MP4 moves the coded video and audio around, or splits mdat, while
 * every sample stays byte for byte the same. Hashing each track's samples in
 * decode order, found through the sample tables (or the fragments' trun
 * boxes), tells those container changes apart from a re-encode, and the
 * per-sample hashes tell a cut (a trim without re-encoding) from both. A
 * second hash covers how the samples are shown (codec settings, rotation,
 * timing, edit list), so a speed change or a rotation is not "unchanged".
 */

/** Past this many samples in a file, the tables are not followed (the caller hashes mdat instead). */
const MAX_SAMPLES = 2_000_000;
/** Tracks up to this many samples keep a short hash per sample, for recognising a cut. */
export const MAX_SAMPLE_HASHES = 100_000;
/**
 * The same limit for sound: audio frames are short, so a million (about seven
 * hours of AAC or MP3, two and three-quarter hours of WAV in 10 ms blocks).
 */
export const MAX_AUDIO_HASHES = 1_000_000;

interface Box {
  type: string;
  start: number;
  /** Where the payload starts (after size, type and any 64-bit size). */
  body: number;
  end: number;
}

class Bad extends Error {}

function* children(buf: Uint8Array, dv: DataView, start: number, end: number): Generator<Box> {
  let p = start;
  while (p + 8 <= end) {
    let size = dv.getUint32(p);
    let header = 8;
    if (size === 1) {
      if (p + 16 > end) throw new Bad("cut off");
      const big = dv.getBigUint64(p + 8);
      if (big > BigInt(end - p)) throw new Bad("too large");
      size = Number(big);
      header = 16;
    } else if (size === 0) size = end - p;
    if (size < header || p + size > end) throw new Bad("bad box size");
    yield { type: String.fromCharCode(buf[p + 4]!, buf[p + 5]!, buf[p + 6]!, buf[p + 7]!), start: p, body: p + header, end: p + size };
    p += size;
  }
}

const child = (buf: Uint8Array, dv: DataView, box: Box, type: string, skip = 0): Box | undefined => {
  for (const c of children(buf, dv, box.body + skip, box.end)) if (c.type === type) return c;
  return undefined;
};

const fourcc = (buf: Uint8Array, at: number) => String.fromCharCode(buf[at]!, buf[at + 1]!, buf[at + 2]!, buf[at + 3]!);
const hex = (b: Uint8Array) => Buffer.from(b.buffer, b.byteOffset, b.byteLength).toString("hex");

interface Sample {
  offset: number;
  size: number;
  /** Decode duration, in the track's timescale. */
  dur: number;
  /** Composition offset (presentation time minus decode time). */
  cto: number;
  /** Which sample description (stsd entry) the sample uses, from 1. */
  sdi: number;
}

interface Edit {
  /** In the movie timescale; 0 in a fragmented file means "to the end". */
  duration: number;
  /** In the track timescale; -1 for an empty edit (a delay). */
  mediaTime: number;
  rate: number;
}

interface Track {
  id: number;
  handler: string;
  codec: string;
  timescale: number;
  movieTimescale: number;
  /** A hash of what decides how the samples are decoded and shown, apart from timing. */
  setup: string;
  edits: Edit[] | undefined;
  samples: Sample[];
}

function need(box: Box, at: number, n: number) {
  if (at + n > box.end) throw new Bad("table overruns its box");
}

/** Expand a run-length table (stts, ctts) to one value per sample. */
function runs(buf: Uint8Array, dv: DataView, box: Box | undefined, count: number, signed: boolean): number[] | undefined {
  if (!box) return undefined;
  need(box, box.body, 8);
  const n = dv.getUint32(box.body + 4);
  need(box, box.body + 8, n * 8);
  const out: number[] = [];
  for (let i = 0; i < n && out.length < count; i++) {
    const k = dv.getUint32(box.body + 8 + i * 8);
    const v = signed ? dv.getInt32(box.body + 12 + i * 8) : dv.getUint32(box.body + 12 + i * 8);
    for (let j = 0; j < k && out.length < count; j++) out.push(v);
  }
  return out;
}

/** Samples of a regular (non-fragmented) track, from stsz/stz2, stco/co64, stsc, stts and ctts. */
function tableSamples(buf: Uint8Array, dv: DataView, stbl: Box, budget: { left: number }): Sample[] {
  const sizes: number[] = [];
  const stsz = child(buf, dv, stbl, "stsz");
  const stz2 = child(buf, dv, stbl, "stz2");
  if (stsz) {
    need(stsz, stsz.body, 12);
    const fixed = dv.getUint32(stsz.body + 4);
    const count = dv.getUint32(stsz.body + 8);
    if (count > budget.left) throw new Bad("too many samples");
    budget.left -= count;
    if (fixed === 0) need(stsz, stsz.body + 12, count * 4);
    for (let i = 0; i < count; i++) sizes.push(fixed !== 0 ? fixed : dv.getUint32(stsz.body + 12 + i * 4));
  } else if (stz2) {
    need(stz2, stz2.body, 12);
    const field = buf[stz2.body + 7]!;
    const count = dv.getUint32(stz2.body + 8);
    if (field !== 4 && field !== 8 && field !== 16) throw new Bad("bad stz2 field size");
    if (count > budget.left) throw new Bad("too many samples");
    budget.left -= count;
    need(stz2, stz2.body + 12, Math.ceil((count * field) / 8));
    for (let i = 0; i < count; i++) {
      const at = stz2.body + 12;
      sizes.push(field === 16 ? dv.getUint16(at + i * 2) : field === 8 ? buf[at + i]! : (buf[at + (i >> 1)]! >> (i % 2 ? 0 : 4)) & 0x0f);
    }
  } else if (sizesOrEmpty(buf, dv, stbl)) {
    return [];
  } else throw new Bad("no sample sizes");

  const chunks: number[] = [];
  const stco = child(buf, dv, stbl, "stco");
  const co64 = child(buf, dv, stbl, "co64");
  const table = stco ?? co64;
  if (!table) throw new Bad("no chunk offsets");
  need(table, table.body, 8);
  const chunkCount = dv.getUint32(table.body + 4);
  const width = stco ? 4 : 8;
  need(table, table.body + 8, chunkCount * width);
  if (chunkCount > sizes.length + 1) throw new Bad("more chunks than samples");
  for (let i = 0; i < chunkCount; i++) {
    const at = table.body + 8 + i * width;
    const v = width === 4 ? dv.getUint32(at) : Number(dv.getBigUint64(at));
    chunks.push(v);
  }

  const stsc = child(buf, dv, stbl, "stsc");
  if (!stsc) throw new Bad("no sample-to-chunk table");
  need(stsc, stsc.body, 8);
  const nRuns = dv.getUint32(stsc.body + 4);
  need(stsc, stsc.body + 8, nRuns * 12);
  const perChunk: Array<[number, number, number]> = [];
  for (let i = 0; i < nRuns; i++) {
    const at = stsc.body + 8 + i * 12;
    perChunk.push([dv.getUint32(at), dv.getUint32(at + 4), dv.getUint32(at + 8)]);
  }

  const durs = runs(buf, dv, child(buf, dv, stbl, "stts"), sizes.length, false);
  const ctts = child(buf, dv, stbl, "ctts");
  const ctos = runs(buf, dv, ctts, sizes.length, ctts ? buf[ctts.body] === 1 : false);

  const out: Sample[] = [];
  let s = 0;
  let r = -1;
  for (let c = 0; c < chunks.length && s < sizes.length; c++) {
    // The run that covers chunk c+1 (stsc counts chunks from 1, runs in order).
    while (r + 1 < perChunk.length && perChunk[r + 1]![0] <= c + 1) r++;
    const n = r >= 0 ? perChunk[r]![1] : 0;
    const sdi = r >= 0 ? perChunk[r]![2] : 1;
    let offset = chunks[c]!;
    for (let k = 0; k < n && s < sizes.length; k++, s++) {
      out.push({ offset, size: sizes[s]!, dur: durs?.[s] ?? 0, cto: ctos?.[s] ?? 0, sdi });
      offset += sizes[s]!;
    }
  }
  if (out.length !== sizes.length) throw new Bad("sample tables disagree");
  return out;
}

/** A track with no samples in its own tables (a fragmented file's moov). */
function sizesOrEmpty(buf: Uint8Array, dv: DataView, stbl: Box): boolean {
  return !child(buf, dv, stbl, "stco") && !child(buf, dv, stbl, "co64");
}

interface Trex {
  sdi: number;
  dur: number;
  size: number;
  flags: number;
}

/** Samples in movie fragments (moof/traf/trun), appended to their tracks in file order. */
function fragmentSamples(buf: Uint8Array, dv: DataView, moof: Box, tracks: Map<number, Track>, trex: Map<number, Trex>, budget: { left: number }) {
  // Without an explicit base or default-base-is-moof, a traf's data starts
  // where the previous traf's data ended (the first at the moof itself).
  let implicit = moof.start;
  for (const traf of children(buf, dv, moof.body, moof.end)) {
    if (traf.type !== "traf") continue;
    const tfhd = child(buf, dv, traf, "tfhd");
    if (!tfhd) throw new Bad("traf without tfhd");
    need(tfhd, tfhd.body, 8);
    const flags = dv.getUint32(tfhd.body) & 0xffffff;
    const id = dv.getUint32(tfhd.body + 4);
    const defaults = trex.get(id) ?? { sdi: 1, dur: 0, size: 0, flags: 0 };
    let at = tfhd.body + 8;
    let base = flags & 0x20000 ? moof.start : implicit;
    if (flags & 0x1) {
      need(tfhd, at, 8);
      base = Number(dv.getBigUint64(at));
      at += 8;
    }
    let sdi = defaults.sdi;
    let defDur = defaults.dur;
    let defSize = defaults.size;
    let defFlags = defaults.flags;
    const field = (bit: number, set: (v: number) => void) => {
      if (!(flags & bit)) return;
      need(tfhd, at, 4);
      set(dv.getUint32(at));
      at += 4;
    };
    field(0x2, (v) => (sdi = v));
    field(0x8, (v) => (defDur = v));
    field(0x10, (v) => (defSize = v));
    field(0x20, (v) => (defFlags = v));
    void defFlags;
    const track = tracks.get(id);
    if (!track) throw new Bad("fragment for an unknown track");
    let next = base;
    for (const trun of children(buf, dv, traf.body, traf.end)) {
      if (trun.type !== "trun") continue;
      need(trun, trun.body, 8);
      const v1 = buf[trun.body] === 1;
      const tf = dv.getUint32(trun.body) & 0xffffff;
      const count = dv.getUint32(trun.body + 4);
      if (count > budget.left) throw new Bad("too many samples");
      budget.left -= count;
      let q = trun.body + 8;
      let offset = next;
      if (tf & 0x1) {
        need(trun, q, 4);
        offset = base + dv.getInt32(q);
        q += 4;
      }
      if (tf & 0x4) q += 4;
      const per = (tf & 0x100 ? 4 : 0) + (tf & 0x200 ? 4 : 0) + (tf & 0x400 ? 4 : 0) + (tf & 0x800 ? 4 : 0);
      need(trun, q, count * per);
      for (let i = 0; i < count; i++) {
        let dur = defDur;
        if (tf & 0x100) {
          dur = dv.getUint32(q);
          q += 4;
        }
        let size = defSize;
        if (tf & 0x200) {
          size = dv.getUint32(q);
          q += 4;
        }
        if (tf & 0x400) q += 4;
        let cto = 0;
        if (tf & 0x800) {
          cto = v1 ? dv.getInt32(q) : dv.getUint32(q);
          q += 4;
        }
        track.samples.push({ offset, size, dur, cto, sdi });
        offset += size;
      }
      next = offset;
    }
    implicit = next;
  }
}

/** Child boxes of a sample entry that a remux may add, drop or rewrite without changing what is shown. */
const ENTRY_NOISE = new Set(["btrt"]);

/** The parts of an esds box that decide decoding: object type, stream type and decoder config. */
function esdsKey(b: Uint8Array): string {
  let p = 4;
  const len = () => {
    let n = 0;
    for (let k = 0; k < 4; k++) {
      const c = b[p++]!;
      n = (n << 7) | (c & 0x7f);
      if (!(c & 0x80)) break;
    }
    return n;
  };
  try {
    if (b[p++] !== 3) throw 0;
    len();
    p += 2;
    const f = b[p++]!;
    if (f & 0x80) p += 2;
    if (f & 0x40) p += 1 + b[p]!;
    if (f & 0x20) p += 2;
    if (b[p++] !== 4) throw 0;
    const dcdEnd = len() + p;
    const oti = b[p]!;
    const stream = b[p + 1]! >> 2;
    p += 13;
    let dsi = "";
    if (p < dcdEnd && b[p] === 5) {
      p++;
      const n = len();
      if (p + n > b.length) throw 0;
      dsi = hex(b.subarray(p, p + n));
    }
    return `esds:${oti}:${stream}:${dsi}`;
  } catch {
    return `esds:${hex(b)}`;
  }
}

/**
 * Fixed header length of the common sample entry kinds, before their child
 * boxes. Sound entries come in QuickTime's three versions: 0 (also ISO's
 * layout), 1 (16 more bytes) and 2 (a 64-byte header with a float sample rate).
 */
function entryHeader(handler: string, body: Uint8Array): number | undefined {
  if (handler === "vide") return body.length >= 78 ? 78 : undefined;
  if (handler === "soun") {
    if (body.length < 28) return undefined;
    const v = (body[8]! << 8) | body[9]!;
    const n = v === 0 ? 28 : v === 1 ? 44 : v === 2 ? 64 : undefined;
    return n !== undefined && body.length >= n ? n : undefined;
  }
  return undefined;
}

/** Uncompressed audio, where the sample size field decides how samples decode. */
const PCM = new Set(["lpcm", "sowt", "twos", "in24", "in32", "fl32", "fl64", "raw ", "NONE", "ipcm", "fpcm"]);

/**
 * What a sound entry's header says about decoding, in the same words for each
 * version: the channel count and sample rate, and the sample size for PCM.
 * QuickTime writes AAC as version 1 and MP4 as version 0, with the same audio.
 */
function soundKey(type: string, dv: DataView, at: number): string {
  const v = dv.getUint16(at + 8);
  const [channels, rate, bits] =
    v === 2 ? [dv.getUint32(at + 40), dv.getFloat64(at + 32), dv.getUint32(at + 48)] : [dv.getUint16(at + 16), dv.getUint32(at + 24) / 65536, dv.getUint16(at + 18)];
  if (!PCM.has(type)) return `ch${channels}:hz${rate}`;
  // How PCM decodes: version 2 says float or integer, endianness, signedness and packing in its flags;
  // version 1 adds bytes per packet and frame. Each is compared as written.
  const extra = v === 2 ? [52, 56, 60] : v === 1 ? [28, 32, 36, 40] : [];
  return `ch${channels}:hz${rate}:bits${bits}:${extra.map((o) => dv.getUint32(at + o)).join(".")}`;
}

/** Child boxes of a QuickTime `wave` box that only restate the entry: the original format, a placeholder atom and the terminator. */
const WAVE_NOISE = new Set(["frma", "mp4a", "\0\0\0\0"]);

/** The sample descriptions, with what a remux may rewrite (encoder name, bitrate boxes) left out. */
function stsdKey(buf: Uint8Array, dv: DataView, stsd: Box, handler: string): string {
  const parts: string[] = [];
  for (const e of children(buf, dv, stsd.body + 8, stsd.end)) {
    const body = buf.subarray(e.body, e.end);
    const head = entryHeader(handler, body);
    if (head === undefined) {
      // Entries whose layout isn't known here are compared whole, less a trailing bitrate box.
      const tail = body.length - 20;
      const btrt = tail >= 0 && dv.getUint32(e.body + tail) === 20 && fourcc(buf, e.body + tail + 4) === "btrt";
      parts.push(`${e.type}:${hex(btrt ? body.subarray(0, tail) : body)}`);
      continue;
    }
    let fixed: string;
    if (handler === "vide") {
      const v = new Uint8Array(body.subarray(0, head));
      // QuickTime's version, revision, vendor and quality fields are reserved zeros in ISO; the compressor name is a label.
      v.fill(0, 8, 24).fill(0, 42, 74);
      fixed = hex(v);
    } else {
      fixed = `${hex(body.subarray(0, 8))}:${soundKey(e.type, dv, e.body)}`;
    }
    const kids: string[] = [];
    const add = (from: number, to: number, inWave: boolean) => {
      for (const k of children(buf, dv, from, to)) {
        if (ENTRY_NOISE.has(k.type) || (inWave && WAVE_NOISE.has(k.type))) continue;
        // QuickTime keeps the decoder config inside a wave box; MP4 puts it straight in the entry.
        if (k.type === "wave" && !inWave) {
          add(k.body, k.end, true);
          continue;
        }
        const kb = buf.subarray(k.body, k.end);
        // Square pixels are the default whether or not pasp says so.
        if (k.type === "pasp" && kb.length >= 8 && dv.getUint32(k.body) === dv.getUint32(k.body + 4)) continue;
        // A colour box that says "unspecified" for primaries, transfer and matrix adds nothing; MP4Box writes one into MOV files.
        if (k.type === "colr" && isUnspecifiedColour(kb)) continue;
        // A mono or stereo layout tag with nothing else is what the channel count already says.
        if (k.type === "chan" && isDefaultLayout(kb, dv, k.body, body)) continue;
        kids.push(k.type === "esds" ? esdsKey(kb) : `${k.type}:${hex(kb)}`);
      }
    };
    add(e.body + head, e.end, false);
    // MP4Box keeps a QuickTime wave box next to its own esds, so the same config can appear twice.
    parts.push(`${e.type}:${fixed}:${[...new Set(kids)].sort().join(",")}`);
  }
  return parts.join(";");
}

/** A colr box of type nclc or nclx whose primaries, transfer and matrix are all 2 ("unspecified"), with limited range for nclx. */
function isUnspecifiedColour(kb: Uint8Array): boolean {
  const type = String.fromCharCode(kb[0] ?? 0, kb[1] ?? 0, kb[2] ?? 0, kb[3] ?? 0);
  const two = (i: number) => kb[i] === 0 && kb[i + 1] === 2;
  const coded = two(4) && two(6) && two(8);
  if (type === "nclc") return kb.length === 10 && coded;
  if (type === "nclx") return kb.length === 11 && coded && (kb[10]! & 0x80) === 0;
  return false;
}

/** A QuickTime channel layout that says only "mono" for one channel or "stereo" for two. */
function isDefaultLayout(kb: Uint8Array, dv: DataView, at: number, entry: Uint8Array): boolean {
  // Version and flags, the layout tag, a channel bitmap and the number of channel descriptions.
  if (kb.length !== 16 || entry.length < 28) return false;
  const tag = dv.getUint32(at + 4);
  const channels = (entry[16]! << 8) | entry[17]!;
  const v = (entry[8]! << 8) | entry[9]!;
  if (v === 2) return false;
  return dv.getUint32(at + 8) === 0 && dv.getUint32(at + 12) === 0 && ((tag === 0x00640001 && channels === 1) || (tag === 0x00650002 && channels === 2));
}

function readTracks(buf: Uint8Array): Track[] | undefined {
  const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  const top = [...children(buf, dv, 0, buf.length)];
  const moov = top.find((b) => b.type === "moov");
  if (!moov) return undefined;
  // Every sample costs the file at least a byte, so a few bytes of tables can't
  // describe millions of empty samples.
  const budget = { left: Math.min(MAX_SAMPLES, buf.length) };
  const mvhd = child(buf, dv, moov, "mvhd");
  if (!mvhd) throw new Bad("no mvhd");
  need(mvhd, mvhd.body, 24);
  const mv1 = buf[mvhd.body] === 1;
  const movieTimescale = dv.getUint32(mvhd.body + (mv1 ? 20 : 12));
  // Playback rate, volume and the movie-wide matrix (players apply it on top of each track's).
  const movieAt = mvhd.body + (mv1 ? 32 : 20);
  need(mvhd, movieAt, 52);
  const movie = `movie:${hex(buf.subarray(movieAt, movieAt + 6))}:${hex(buf.subarray(movieAt + 16, movieAt + 52))}`;
  const tracks = new Map<number, Track>();
  const order: Track[] = [];
  for (const trak of children(buf, dv, moov.body, moov.end)) {
    if (trak.type !== "trak") continue;
    const tkhd = child(buf, dv, trak, "tkhd");
    const mdia = child(buf, dv, trak, "mdia");
    if (!tkhd || !mdia) throw new Bad("track without tkhd or mdia");
    const tv1 = buf[tkhd.body] === 1;
    // tkhd ends with the matrix (36 bytes), width and height (4 each).
    need(tkhd, tkhd.body, tv1 ? 96 : 84);
    const id = dv.getUint32(tkhd.body + (tv1 ? 20 : 12));
    const enabled = buf[tkhd.body + 3]! & 0x1;
    const matrix = hex(buf.subarray(tkhd.end - 44, tkhd.end - 8));
    const volume = hex(buf.subarray(tkhd.end - 48, tkhd.end - 46));
    const size = hex(buf.subarray(tkhd.end - 8, tkhd.end));
    const mdhd = child(buf, dv, mdia, "mdhd");
    const hdlr = child(buf, dv, mdia, "hdlr");
    const minf = child(buf, dv, mdia, "minf");
    const stbl = minf && child(buf, dv, minf, "stbl");
    if (!hdlr || !stbl || !mdhd) throw new Bad("track without mdhd, hdlr or stbl");
    need(hdlr, hdlr.body, 12);
    need(mdhd, mdhd.body, 24);
    const timescale = dv.getUint32(mdhd.body + (buf[mdhd.body] === 1 ? 20 : 12));
    if (timescale === 0) throw new Bad("zero timescale");
    const handler = fourcc(buf, hdlr.body + 8);
    // Samples kept in another file can change without this file changing.
    const dinf = minf && child(buf, dv, minf, "dinf");
    const dref = dinf && child(buf, dv, dinf, "dref");
    if (dref) for (const d of children(buf, dv, dref.body + 8, dref.end)) if (d.end - d.body < 4 || !(buf[d.body + 3]! & 0x1)) throw new Bad("external data reference");
    const stsd = child(buf, dv, stbl, "stsd");
    let codec = "?";
    if (stsd && stsd.body + 16 <= stsd.end) codec = fourcc(buf, stsd.body + 12);
    const setup = [movie, `enabled:${enabled}`, `matrix:${matrix}`, handler === "vide" ? `size:${size}` : "", handler === "soun" ? `volume:${volume}` : "", stsd ? stsdKey(buf, dv, stsd, handler) : ""].join("|");
    let edits: Edit[] | undefined;
    const edts = child(buf, dv, trak, "edts");
    const elst = edts && child(buf, dv, edts, "elst");
    if (elst) {
      need(elst, elst.body, 8);
      const v1 = buf[elst.body] === 1;
      const n = dv.getUint32(elst.body + 4);
      const w = v1 ? 20 : 12;
      need(elst, elst.body + 8, n * w);
      edits = [];
      for (let i = 0; i < n; i++) {
        const at = elst.body + 8 + i * w;
        edits.push(
          v1
            ? { duration: Number(dv.getBigUint64(at)), mediaTime: Number(dv.getBigInt64(at + 8)), rate: dv.getInt32(at + 16) }
            : { duration: dv.getUint32(at), mediaTime: dv.getInt32(at + 4), rate: dv.getInt32(at + 8) },
        );
      }
    }
    const t: Track = { id, handler, codec, timescale, movieTimescale, setup, edits, samples: tableSamples(buf, dv, stbl, budget) };
    if (tracks.has(id)) throw new Bad("duplicate track id");
    tracks.set(id, t);
    order.push(t);
  }
  const trex = new Map<number, Trex>();
  const mvex = child(buf, dv, moov, "mvex");
  if (mvex) {
    for (const b of children(buf, dv, mvex.body, mvex.end)) {
      if (b.type !== "trex") continue;
      need(b, b.body, 24);
      trex.set(dv.getUint32(b.body + 4), { sdi: dv.getUint32(b.body + 8), dur: dv.getUint32(b.body + 12), size: dv.getUint32(b.body + 16), flags: dv.getUint32(b.body + 20) });
    }
  }
  for (const b of top) if (b.type === "moof") fragmentSamples(buf, dv, b, tracks, trex, budget);
  return order;
}

const KIND: Record<string, TrackSummary["kind"]> = { vide: "video", soun: "audio", text: "text", sbtl: "text", subt: "text" };

const us = (v: number, timescale: number) => Math.round((v * 1e6) / timescale);

/**
 * When a track's second sample is shown, in seconds on the movie's clock: the
 * leading empty edits plus the sample's place after the first edit's start.
 * The second sample, because muxers treat the first differently (encoder
 * priming that one file shows and another hides, and FFmpeg's fragmented MP4,
 * which lengthens the first frame instead of writing an edit list). Two files
 * with the same samples keep video and audio in sync when these times differ
 * by the same amount on every track.
 */
function anchor(t: Track): { at: number; delay: number } | undefined {
  if (t.samples.length === 0 || t.timescale === 0 || t.movieTimescale === 0) return undefined;
  const shown: number[] = [];
  let dts = 0;
  for (const s of t.samples) {
    shown.push(dts + s.cto);
    dts += s.dur;
  }
  shown.sort((a, b) => a - b);
  const at = shown[Math.min(1, shown.length - 1)]!;
  const e = t.edits ?? [];
  let empty = 0;
  let k = 0;
  for (; k < e.length && e[k]!.mediaTime === -1; k++) empty += e[k]!.duration;
  const from = k < e.length ? e[k]!.mediaTime : 0;
  // The first frame's wait for B-frames. Muxers show it (no edit list, as MP4Box's DASH), hide it with
  // the edit list, or (FFmpeg's HLS) hide it and then start the whole presentation that much later with an
  // empty edit. The wait is forgiven only in those forms: shown with no empty edit, or an empty edit as
  // long as the wait (to the millisecond) in front of an edit that skips it, half a second at most. Any
  // other empty edit, including one a little longer or shorter, still counts as a delay.
  const wait = Math.max(0, shown[0]!) / t.timescale;
  const emptyS = empty / t.movieTimescale;
  const shownWait = Math.max(0, shown[0]! - from) / t.timescale;
  const delay =
    wait > 0.5 ? 0 : empty === 0 ? shownWait : from === shown[0] && Math.abs(emptyS - wait) <= 0.001 ? wait : 0;
  return { at: emptyS + (at - from) / t.timescale, delay };
}

/**
 * A whole presentation that starts later than this keeps a lead in its timing
 * (seconds), on top of the video's own wait for B-frames: FFmpeg's HLS muxer
 * starts every track that much later, which at a low frame rate is a few
 * hundred milliseconds.
 */
const LEAD_ALLOWED = 0.25;

const ms = (v: number) => Math.round(v * 10000) / 10;

/**
 * Each track's start, for TrackSummary.start: other tracks relative to the
 * first video track (or the first track), and the reference itself by how late
 * the whole presentation starts, counted only past LEAD_ALLOWED. Audio tracks
 * also get their first packet's duration, since muxers show or hide it.
 */
function starts(tracks: Track[]): Map<Track, Pick<TrackSummary, "start" | "firstSampleMs">> {
  const out = new Map<Track, Pick<TrackSummary, "start" | "firstSampleMs">>();
  const av = tracks.filter((t) => t.handler === "vide" || t.handler === "soun");
  const ref = av.find((t) => t.handler === "vide") ?? av[0];
  const anchored = ref && anchor(ref);
  if (!ref || anchored === undefined) return out;
  const r = anchored.at;
  const first = (t: Track) => (t.handler === "soun" ? { firstSampleMs: ms(t.samples[0]!.dur / t.timescale) } : {});
  out.set(ref, { start: r > LEAD_ALLOWED + anchored.delay ? ms(r) : 0, ...first(ref) });
  for (const t of av) {
    if (t === ref) continue;
    const a = anchor(t);
    if (a !== undefined) out.set(t, { start: ms(a.at - r), ...first(t) });
  }
  return out;
}

/**
 * When and how fast each sample is shown, independent of the timescale: each
 * sample's duration and composition offset, in microseconds, and the part of
 * the track the edit list shows. Muxers write the ends of the same stream
 * differently (encoder priming, the last audio packet, and FFmpeg's fragmented
 * MP4, which has no edit list and lengthens the first frame instead), so the
 * first and last durations are left out while they stay within half a second or three typical
 * durations, and an edit list that hides no more than the first or last frame
 * shown counts as showing everything.
 */
function timing(t: Track): string {
  const n = t.samples.length;
  if (n === 0) return "";
  let dts = 0;
  let earliest = Infinity;
  let latest = -Infinity;
  let firstShown = 0;
  let lastShown = 0;
  let minCto = Infinity;
  for (const s of t.samples) {
    const p = dts + s.cto;
    if (p < earliest) [earliest, firstShown] = [p, s.dur];
    if (p + s.dur > latest) [latest, lastShown] = [p + s.dur, s.dur];
    minCto = Math.min(minCto, s.cto);
    dts += s.dur;
  }
  // The typical duration: the median of the samples between the first and last.
  let typical = Infinity;
  if (n > 2) {
    const mid = new Float64Array(n - 2);
    for (let i = 1; i < n - 1; i++) mid[i - 1] = t.samples[i]!.dur;
    mid.sort();
    typical = mid[(mid.length - 1) >> 1]!;
  }
  // FFmpeg's fragmented MP4 stretches the first sample by the other tracks' start
  // offset (several typical durations for AAC), so allow up to half a second more.
  const loose = Math.max(3 * typical, typical + t.timescale / 2);
  const slack = (dur: number) => Math.min(dur, loose);
  const h = createHash("sha256");
  t.samples.forEach((s, i) => {
    const end = i === 0 || i === n - 1;
    h.update(`${end && s.dur <= loose ? "-" : us(s.dur, t.timescale)} ${us(s.cto - minCto, t.timescale)}\n`);
  });
  const span = latest - earliest;
  let edit = "all";
  let e = t.edits ?? [];
  // A leading empty edit delays the track; that is measured against the other
  // tracks in TrackSummary.start, so it is left out here.
  while (e.length > 1 && e[0]!.mediaTime === -1) e = e.slice(1);
  const solid = e.filter((x) => x.mediaTime !== -1);
  if (e.length === 1 && solid.length === 1 && solid[0]!.rate === 0x10000) {
    const start = solid[0]!.mediaTime - earliest;
    const len = solid[0]!.duration === 0 ? span - start : (solid[0]!.duration * t.timescale) / t.movieTimescale;
    const from = start <= slack(firstShown) && start >= 0 ? 0 : start;
    const to = Math.abs(span - (start + len)) <= slack(lastShown) ? span : start + len;
    if (from !== 0 || to !== span) edit = `${Math.round(us(from, t.timescale) / 1000)}-${Math.round(us(to, t.timescale) / 1000)}ms`;
  } else if (e.length > 0) {
    edit = e.map((x) => `${Math.round((x.duration * 1000) / t.movieTimescale)}ms@${x.mediaTime === -1 ? "empty" : Math.round(us(x.mediaTime - earliest, t.timescale) / 1000)}x${x.rate}`).join(",");
  }
  h.update(`edit ${edit}\n`);
  return h.digest("hex");
}

/** Hex characters per sample in sampleHashes. */
const SAMPLE_HASH = 8;

/**
 * One summary per track, or undefined when the file has no movie box or its
 * tables can't be followed safely (then the caller hashes mdat instead).
 */
export function mp4Tracks(buf: Uint8Array): TrackSummary[] | undefined {
  let tracks: Track[] | undefined;
  try {
    tracks = readTracks(buf);
  } catch {
    return undefined;
  }
  if (!tracks || tracks.length === 0) return undefined;
  // Every sample must sit inside the file, and overlapping samples can't add up
  // to more than the file twice over, so a crafted table can't make hashing slow.
  let total = 0;
  for (const t of tracks)
    for (const s of t.samples) {
      if (s.size === 0) continue;
      if (s.offset < 0 || s.offset + s.size > buf.length) return undefined;
      total += s.size;
    }
  if (total > 2 * buf.length) return undefined;

  const start = starts(tracks);
  return tracks.map((t) => {
    const all = createHash("sha256");
    const keep = t.samples.length <= (t.handler === "soun" ? MAX_AUDIO_HASHES : MAX_SAMPLE_HASHES);
    const each: string[] = [];
    for (const s of t.samples) {
      const bytes = buf.subarray(s.offset, s.offset + s.size);
      all.update(`${s.sdi} ${s.size}\n`);
      all.update(bytes);
      if (keep) each.push(createHash("sha256").update(`${s.sdi}\n`).update(bytes).digest("hex").slice(0, SAMPLE_HASH));
    }
    const summary: TrackSummary = {
      id: t.id,
      kind: KIND[t.handler] ?? "other",
      handler: t.handler,
      codec: t.codec,
      samples: t.samples.length,
      sha256: all.digest("hex"),
      presentation: createHash("sha256").update(`${t.setup}\n${timing(t)}`).digest("hex"),
      setup: createHash("sha256").update(t.setup).digest("hex").slice(0, 16),
      ...start.get(t),
    };
    // Kept out of JSON reports: up to 800 KB per track, and only needed to compare two files.
    if (keep) Object.defineProperty(summary, "sampleHashes", { value: each.join(""), enumerable: false });
    return summary;
  });
}

/**
 * The tracks that are the video: video and audio when the file has any, since
 * muxers add, drop and rewrite chapter, timecode and data tracks on a plain remux.
 */
export function mediaTracks<T extends { kind: TrackSummary["kind"] }>(tracks: T[]): T[] {
  const av = tracks.filter((t) => t.kind === "video" || t.kind === "audio");
  return av.length ? av : tracks;
}

/** A hash of the video and audio tracks' samples and how they are shown, independent of track order and ids. When the tracks start relative to each other is compared separately (TrackSummary.start). */
export function tracksEssence(tracks: TrackSummary[]): string {
  const h = createHash("sha256");
  for (const line of mediaTracks(tracks).map((t) => `${t.kind}:${t.codec}:${t.sha256}:${t.presentation ?? ""}`).sort()) h.update(line + "\n");
  return h.digest("hex");
}

/**
 * Subtract `delta` from every absolute media offset at or past `from`: chunk
 * offsets (stco, co64), auxiliary information offsets in the movie box (saio),
 * explicit fragment base offsets (tfhd) and the fragment index (tfra). Used when a
 * box before the media data is removed. Throws on a table it can't follow, so
 * a caller never writes a file whose samples point at the wrong bytes.
 */
export function shiftMp4Offsets(buf: Uint8Array, from: number, delta: number): void {
  const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  const fail = (why: string): never => {
    throw new Error(`cannot update MP4 sample offsets: ${why}`);
  };
  try {
    const top = [...children(buf, dv, 0, buf.length)];
    for (const moov of top.filter((b) => b.type === "moov")) {
      for (const trak of children(buf, dv, moov.body, moov.end)) {
        if (trak.type !== "trak") continue;
        const mdia = child(buf, dv, trak, "mdia");
        const minf = mdia && child(buf, dv, mdia, "minf");
        const stbl = minf && child(buf, dv, minf, "stbl");
        if (!stbl) fail("a track has no sample table");
        // Sample auxiliary information (encryption data) in the movie box is found by absolute offset too.
        const saio = child(buf, dv, stbl!, "saio");
        if (saio) {
          need(saio, saio.body, 4);
          const v1 = buf[saio.body] === 1;
          let at = saio.body + 4 + (buf[saio.body + 3]! & 0x1 ? 8 : 0);
          need(saio, at, 4);
          const n = dv.getUint32(at);
          at += 4;
          const w = v1 ? 8 : 4;
          need(saio, at, n * w);
          for (let i = 0; i < n; i++, at += w) {
            if (w === 4) {
              const v = dv.getUint32(at);
              if (v >= from) dv.setUint32(at, v - delta);
            } else {
              const v = dv.getBigUint64(at);
              if (v >= BigInt(from)) dv.setBigUint64(at, v - BigInt(delta));
            }
          }
        }
        for (const type of ["stco", "co64"] as const) {
          const t = child(buf, dv, stbl!, type);
          if (!t) continue;
          need(t, t.body, 8);
          const n = dv.getUint32(t.body + 4);
          const w = type === "stco" ? 4 : 8;
          need(t, t.body + 8, n * w);
          for (let i = 0; i < n; i++) {
            const at = t.body + 8 + i * w;
            if (w === 4) {
              const v = dv.getUint32(at);
              if (v >= from) dv.setUint32(at, v - delta);
            } else {
              const v = dv.getBigUint64(at);
              if (v >= BigInt(from)) dv.setBigUint64(at, v - BigInt(delta));
            }
          }
        }
      }
    }
    for (const moof of top.filter((b) => b.type === "moof")) {
      for (const traf of children(buf, dv, moof.body, moof.end)) {
        if (traf.type !== "traf") continue;
        const tfhd = child(buf, dv, traf, "tfhd");
        if (!tfhd) fail("a fragment has no tfhd");
        need(tfhd!, tfhd!.body, 8);
        if (dv.getUint32(tfhd!.body) & 0x1) {
          need(tfhd!, tfhd!.body + 8, 8);
          const v = dv.getBigUint64(tfhd!.body + 8);
          if (v >= BigInt(from)) dv.setBigUint64(tfhd!.body + 8, v - BigInt(delta));
        }
      }
    }
    // A movie fragment random access box lists each moof by its absolute offset.
    for (const mfra of top.filter((b) => b.type === "mfra")) {
      for (const tfra of children(buf, dv, mfra.body, mfra.end)) {
        if (tfra.type !== "tfra") continue;
        need(tfra, tfra.body, 16);
        const v1 = buf[tfra.body] === 1;
        const sizes = dv.getUint32(tfra.body + 8);
        const n = dv.getUint32(tfra.body + 12);
        const w = v1 ? 8 : 4;
        const tail = (((sizes >> 4) & 3) + 1) + (((sizes >> 2) & 3) + 1) + ((sizes & 3) + 1);
        const entry = 2 * w + tail;
        need(tfra, tfra.body + 16, n * entry);
        for (let i = 0; i < n; i++) {
          const at = tfra.body + 16 + i * entry + w;
          if (v1) {
            const v = dv.getBigUint64(at);
            if (v >= BigInt(from)) dv.setBigUint64(at, v - BigInt(delta));
          } else {
            const v = dv.getUint32(at);
            if (v >= from) dv.setUint32(at, v - delta);
          }
        }
      }
    }
  } catch (e) {
    if (e instanceof Bad) fail(e.message);
    throw e;
  }
}
