import { createHash } from "node:crypto";
import type { CarrierReport, StructureUnit, TrackSummary } from "@provenancepath/core";
import { mpegFrameHeader, sha256Hex } from "@provenancepath/core";
import { id3Units, leadingId3, stripId3Stores } from "./id3.js";
import { inspectStore } from "./jumbf.js";
import { tracksEssence } from "./mp4.js";
import { provenanceFromXmp } from "./xmp.js";

/**
 * MP3, WAV and FLAC. Each file is summarised as one audio track, like an MP4
 * audio track: a hash of its coded audio (MPEG frames, the PCM data chunk or
 * FLAC frames) apart from tags and the manifest, a hash of how it is decoded,
 * and a short hash per frame so a trim without re-encoding reads as a cut.
 */

/** Hex characters per sample in sampleHashes, as for MP4 tracks. */
const SAMPLE_HASH = 8;
/**
 * Frames or blocks with a short hash each. Higher than for MP4, because audio
 * frames are short: two and three-quarter hours of WAV at 10 ms a block, about
 * seven hours of MP3. Longer files get no short hashes, so a cut reads as a change.
 */
export const MAX_AUDIO_HASHES = 1_000_000;

interface Frames {
  codec: string;
  /** Decoding settings that a trim keeps: codec, sample rate, channels, sample size. */
  setup: string;
  /** Anything else that changes how the frames play: encoder delay and padding, a declared length. */
  timing: string;
  frames: Array<{ offset: number; length: number }>;
  /** WAV: the size of a full block, so the track can say whether its last block is short. */
  block?: number;
}

function track(buf: Uint8Array, f: Frames): TrackSummary {
  const all = createHash("sha256");
  const keep = f.frames.length <= MAX_AUDIO_HASHES;
  const each: string[] = [];
  for (const s of f.frames) {
    const bytes = buf.subarray(s.offset, s.offset + s.length);
    all.update(`1 ${s.length}\n`);
    all.update(bytes);
    if (keep) each.push(createHash("sha256").update("1\n").update(bytes).digest("hex").slice(0, SAMPLE_HASH));
  }
  const summary: TrackSummary = {
    id: 1,
    kind: "audio",
    handler: "soun",
    codec: f.codec,
    samples: f.frames.length,
    sha256: all.digest("hex"),
    presentation: createHash("sha256").update(`${f.setup}\n${f.timing}`).digest("hex"),
    setup: createHash("sha256").update(f.setup).digest("hex").slice(0, 16),
  };
  if (keep) Object.defineProperty(summary, "sampleHashes", { value: each.join(""), enumerable: false });
  if (f.block !== undefined) {
    const last = f.frames[f.frames.length - 1];
    Object.defineProperty(summary, "shortLastBlock", { value: !!last && last.length < f.block, enumerable: false });
  }
  return summary;
}

function report(
  format: "mp3" | "wav" | "flac",
  buf: Uint8Array,
  structure: StructureUnit[],
  problems: string[],
  frames: Frames | undefined,
  stores: Array<{ unit: StructureUnit; bytes: Uint8Array }>,
  xmp: Uint8Array[],
  unreadable?: string,
): CarrierReport {
  const labels: string[] = [];
  for (const s of stores) {
    const info = inspectStore(s.bytes);
    labels.push(...info.manifestLabels);
    problems.push(...info.problems);
  }
  if (stores.length > 1) problems.push(`${stores.length} C2PA stores found; only one is allowed`);
  const store = stores[0];
  const tracks = frames && frames.frames.length ? [track(buf, frames)] : undefined;
  let provenanceUrl: string | undefined;
  for (const x of xmp) provenanceUrl ??= provenanceFromXmp(Buffer.from(x).toString("utf8"));
  return {
    format,
    size: buf.length,
    fileSha256: sha256Hex(buf),
    essenceSha256: tracks ? tracksEssence(tracks) : null,
    wellFormed: problems.length === 0,
    problems,
    structure,
    ...(tracks ? { tracks } : {}),
    c2pa: {
      present: !!store,
      ranges: store ? [{ offset: store.unit.offset, length: store.unit.length }] : [],
      ...(store ? { storeSha256: sha256Hex(store.bytes), storeLength: store.bytes.length } : {}),
      manifestLabels: store ? inspectStore(store.bytes).manifestLabels : [],
      ...(!store && unreadable ? { unreadable } : {}),
    },
    xmp: { present: xmp.length > 0, ...(provenanceUrl ? { provenanceUrl } : {}) },
  };
}

// ---------------------------------------------------------------- MP3

/** Tags at the end of an MP3: ID3v1 (with an optional enhanced block), Lyrics3v2 and APEv2, in any order. */
function trailers(buf: Uint8Array, start: number): { end: number; units: StructureUnit[] } {
  const units: StructureUnit[] = [];
  let end = buf.length;
  const at = (p: number, s: string) => p >= start && p + s.length <= end && Buffer.from(buf.subarray(p, p + s.length)).toString("latin1") === s;
  for (let guard = 0; guard < 8; guard++) {
    if (at(end - 128, "TAG")) {
      units.unshift({ id: "ID3v1", offset: end - 128, length: 128 });
      end -= 128;
      if (at(end - 227, "TAG+")) {
        units.unshift({ id: "ID3v1+", offset: end - 227, length: 227 });
        end -= 227;
      }
      continue;
    }
    if (at(end - 32, "APETAGEX")) {
      const dv = new DataView(buf.buffer, buf.byteOffset + end - 32, 32);
      const size = dv.getUint32(12, true);
      const header = dv.getUint32(20, true) & 0x80000000 ? 32 : 0;
      const len = size + header;
      if (len < 32 || end - len < start) break;
      units.unshift({ id: "APE", offset: end - len, length: len });
      end -= len;
      continue;
    }
    if (at(end - 9, "LYRICS200")) {
      const digits = Buffer.from(buf.subarray(end - 15, end - 9)).toString("latin1");
      const len = /^\d{6}$/.test(digits) ? Number(digits) + 15 : 0;
      if (!len || !at(end - len, "LYRICSBEGIN")) break;
      units.unshift({ id: "Lyrics3", offset: end - len, length: len });
      end -= len;
      continue;
    }
    break;
  }
  return { end, units };
}

/**
 * Where the Xing/Info or VBRI header sits in a frame. LAME and FFmpeg put
 * Xing/Info straight after the side information and ignore the CRC, but
 * some writers leave room for it, so both places are tried.
 */
function vbrHeaderAt(buf: Uint8Array, p: number, h: NonNullable<ReturnType<typeof mpegFrameHeader>>): { kind: "xing" | "vbri"; at: number } | undefined {
  if (h.layer !== 3) return undefined;
  const side = h.version === 1 ? (h.channels === 1 ? 17 : 32) : h.channels === 1 ? 9 : 17;
  const tag = (q: number) => Buffer.from(buf.subarray(q, q + 4)).toString("latin1");
  for (const x of h.crc ? [p + 4 + side, p + 6 + side] : [p + 4 + side]) if (tag(x) === "Xing" || tag(x) === "Info") return { kind: "xing", at: x };
  if (tag(p + 36) === "VBRI") return { kind: "vbri", at: p + 36 };
  return undefined;
}

/** Encoder delay and padding from a LAME tag, which follows the Xing header at `x`. */
function lameGap(buf: Uint8Array, p: number, x: number, h: NonNullable<ReturnType<typeof mpegFrameHeader>>): string {
  let q = x + 4;
  const flags = ((buf[q]! << 24) | (buf[q + 1]! << 16) | (buf[q + 2]! << 8) | buf[q + 3]!) >>> 0;
  q += 4;
  if (flags & 1) q += 4; // frames
  if (flags & 2) q += 4; // bytes
  if (flags & 4) q += 100; // seek table
  if (flags & 8) q += 4; // quality
  // The LAME extension: 9 bytes of encoder version, then 12 bytes, then delay and padding as two 12-bit numbers.
  const g = q + 21;
  if (g + 3 > p + h.length) return "";
  const delay = (buf[g]! << 4) | (buf[g + 1]! >> 4);
  const padding = ((buf[g + 1]! & 0x0f) << 8) | buf[g + 2]!;
  return `delay ${delay} padding ${padding}`;
}

function mp3Frames(buf: Uint8Array, start: number, end: number, problems: string[]): Frames | undefined {
  const frames: Array<{ offset: number; length: number }> = [];
  let p = start;
  let setup: string | undefined;
  let timing = "";
  let skipped = 0;
  let mixed = false;
  while (p + 4 <= end) {
    const h = mpegFrameHeader(buf, p);
    if (!h || h.length < 4 || p + h.length > end) {
      // Not a frame: look for the next header that is followed by another.
      let q = p + 1;
      for (; q + 4 <= end; q++) {
        const n = mpegFrameHeader(buf, q);
        if (n && n.length >= 4 && (q + n.length === end || mpegFrameHeader(buf, q + n.length))) break;
      }
      if (h && p + h.length > end && q + 4 > end) {
        // A last frame cut short: keep it, players decode what is there.
        problems.push(`the last MPEG audio frame is cut short (${end - p} of ${h.length} bytes)`);
        frames.push({ offset: p, length: end - p });
        p = end;
        break;
      }
      skipped += q - p;
      p = q;
      continue;
    }
    const s = `mpeg${h.version === 25 ? "2.5" : h.version} layer ${h.layer} ${h.sampleRate} Hz ${h.channels} ch`;
    const vbr = frames.length === 0 && !setup ? vbrHeaderAt(buf, p, h) : undefined;
    if (vbr) {
      // The Xing/Info or VBRI frame is silent and holds an index and the encoder's delay and padding.
      // Muxers rewrite it on a copy, so it is presentation, not audio.
      timing = vbr.kind === "xing" ? lameGap(buf, p, vbr.at, h) : "vbri";
      setup = s;
      p += h.length;
      continue;
    }
    if (setup && s !== setup) mixed = true;
    setup ??= s;
    frames.push({ offset: p, length: h.length });
    p += h.length;
  }
  if (skipped > end - start - 4 && frames.length === 0) {
    problems.push("no MPEG audio frames found");
    return undefined;
  }
  if (skipped) problems.push(`${skipped} bytes between MPEG audio frames are not audio`);
  if (mixed) problems.push("the MPEG audio frames change sample rate, channels or layer part way through");
  if (!setup) return undefined;
  const layer = setup.match(/layer (\d)/)![1];
  return { codec: layer === "3" ? "mp3" : layer === "2" ? "mp2" : "mp1", setup, timing, frames };
}

export function inspectMp3(buf: Uint8Array): CarrierReport {
  const { tags, end: audioStart } = leadingId3(buf);
  const id3 = id3Units(buf, tags);
  const problems = [...id3.problems];
  const tail = trailers(buf, audioStart);
  const frames = mp3Frames(buf, audioStart, tail.end, problems);
  const structure: StructureUnit[] = [...id3.units, { id: "audio", offset: audioStart, length: tail.end - audioStart }, ...tail.units];
  return report("mp3", buf, structure, problems, frames, id3.stores, id3.xmp, id3.unreadable);
}

export function extractMp3Store(buf: Uint8Array): Uint8Array | undefined {
  const { tags } = leadingId3(buf);
  const s = id3Units(buf, tags).stores[0];
  return s ? new Uint8Array(s.bytes) : undefined;
}

/** Remove the C2PA frame from the ID3 tag, keeping every other frame and all audio. */
export function stripMp3(buf: Uint8Array): Uint8Array {
  return stripId3Stores(buf);
}

/** Flip one bit in the main data of a frame in the middle. Frame lengths are in the headers, so the file still plays. */
export function tamperMp3(buf: Uint8Array): Uint8Array {
  const out = new Uint8Array(buf);
  const r = inspectMp3(out);
  const audio = r.structure.find((u) => u.id === "audio");
  const problems: string[] = [];
  const f = audio && mp3Frames(out, audio.offset, audio.offset + audio.length, problems);
  const frame = f?.frames[Math.floor(f.frames.length / 2)];
  if (!frame || frame.length < 64) throw new Error("no MPEG audio frame to tamper with");
  const i = frame.offset + frame.length - Math.floor(frame.length / 4);
  out[i] = out[i]! ^ 0x01;
  return out;
}

// ---------------------------------------------------------------- WAV

interface Chunk {
  id: string;
  offset: number;
  length: number;
  dataOffset: number;
  dataLength: number;
}

/** The chunks of a RIFF file, and where the RIFF container ends (anything after it is kept but not read). */
function riffChunks(buf: Uint8Array, problems: string[]): { chunks: Chunk[]; end: number } {
  const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  const chunks: Chunk[] = [];
  const riffSize = dv.getUint32(4, true);
  // Writers that stream to a pipe can't go back to fill in sizes, and leave 0 or 0xFFFFFFFF.
  const streamed = riffSize === 0 || riffSize === 0xffffffff;
  if (streamed) problems.push("the RIFF size was not filled in (written as a stream)");
  else if (8 + riffSize !== buf.length) problems.push(`RIFF size ${riffSize} does not match file length ${buf.length}`);
  const end = streamed ? buf.length : Math.min(buf.length, 8 + riffSize);
  let p = 12;
  while (p + 8 <= end) {
    const id = Buffer.from(buf.subarray(p, p + 4)).toString("latin1");
    let len = dv.getUint32(p + 4, true);
    if (streamed && id === "data" && (len === 0 || len === 0xffffffff)) len = end - p - 8;
    if (p + 8 + len > end) {
      problems.push(`chunk ${JSON.stringify(id)} at offset ${p} overruns the RIFF container`);
      len = end - p - 8;
    }
    chunks.push({ id, offset: p, length: Math.min(end - p, 8 + len + (len & 1)), dataOffset: p + 8, dataLength: len });
    p += 8 + len + (len & 1);
  }
  return { chunks, end: Math.min(end, Math.max(12, p)) };
}

const WAVE_CODECS: Record<number, string> = { 1: "pcm", 3: "float", 6: "alaw", 7: "ulaw", 0x11: "adpcm", 0x55: "mp3" };

/** Bytes of PCM per sample hash: 10 ms of audio, so a trim on a 10 ms boundary reads as a cut. */
function wavBlock(fmt: Uint8Array | undefined): { codec: string; setup: string; block: number } {
  if (!fmt || fmt.length < 16) return { codec: "wav", setup: "no fmt chunk", block: 4096 };
  const dv = new DataView(fmt.buffer, fmt.byteOffset, fmt.byteLength);
  let tag = dv.getUint16(0, true);
  // WAVE_FORMAT_EXTENSIBLE: the codec is the first two bytes of the sub-format GUID.
  if (tag === 0xfffe && fmt.length >= 26) tag = dv.getUint16(24, true);
  const channels = dv.getUint16(2, true);
  const rate = dv.getUint32(4, true);
  const align = dv.getUint16(12, true);
  const bits = dv.getUint16(14, true);
  const codec = WAVE_CODECS[tag] ?? `wav-0x${tag.toString(16).padStart(4, "0")}`;
  const block = align > 0 && rate > 0 ? align * Math.max(1, Math.round(rate / 100)) : 4096;
  return { codec, setup: `${codec} ${rate} Hz ${channels} ch ${bits} bit align ${align} fmt ${Buffer.from(fmt).toString("hex")}`, block };
}

function wavParts(buf: Uint8Array) {
  const problems: string[] = [];
  const { chunks, end: riffEnd } = riffChunks(buf, problems);
  const units: StructureUnit[] = [];
  const stores: Array<{ unit: StructureUnit; bytes: Uint8Array }> = [];
  const xmp: Uint8Array[] = [];
  let fmt: Uint8Array | undefined;
  let data: Chunk | undefined;
  for (const c of chunks) {
    const body = buf.subarray(c.dataOffset, c.dataOffset + c.dataLength);
    const unit: StructureUnit = { id: c.id.trimEnd() || c.id, offset: c.offset, length: c.length };
    if (c.id === "C2PA" && inspectStore(body).isC2paStore) {
      unit.c2pa = true;
      stores.push({ unit, bytes: body });
    }
    if (c.id === "_PMX" || c.id === "XMP ") {
      unit.xmp = true;
      xmp.push(body);
    }
    if (c.id === "fmt ") fmt ??= body;
    if (c.id === "data") {
      if (data) problems.push("more than one data chunk");
      data ??= c;
    }
    units.push(unit);
  }
  if (!fmt) problems.push("no fmt chunk");
  if (!data) problems.push("no data chunk");
  if (riffEnd < buf.length) units.push({ id: "after RIFF", offset: riffEnd, length: buf.length - riffEnd });
  return { problems, chunks, units, stores, xmp, fmt, data, riffEnd };
}

export function inspectWav(buf: Uint8Array): CarrierReport {
  const w = wavParts(buf);
  let frames: Frames | undefined;
  if (w.data) {
    const { codec, setup, block } = wavBlock(w.fmt);
    const list: Array<{ offset: number; length: number }> = [];
    for (let p = 0; p < w.data.dataLength; p += block) list.push({ offset: w.data.dataOffset + p, length: Math.min(block, w.data.dataLength - p) });
    // A fact chunk says how many samples a compressed WAV holds; for PCM it is redundant.
    const fact = w.chunks.find((c) => c.id === "fact");
    const timing = fact && codec !== "pcm" && codec !== "float" ? `fact ${Buffer.from(buf.subarray(fact.dataOffset, fact.dataOffset + fact.dataLength)).toString("hex")}` : "";
    frames = { codec, setup, timing, frames: list, block };
  }
  return report("wav", buf, w.units, w.problems, frames, w.stores, w.xmp);
}

export function extractWavStore(buf: Uint8Array): Uint8Array | undefined {
  const s = wavParts(buf).stores[0];
  return s ? new Uint8Array(s.bytes) : undefined;
}

export function stripWav(buf: Uint8Array): Uint8Array {
  const w = wavParts(buf);
  const parts: Uint8Array[] = [buf.subarray(0, 12)];
  for (const c of w.chunks) if (!(c.id === "C2PA" && w.stores.some((s) => s.unit.offset === c.offset))) parts.push(buf.subarray(c.offset, c.offset + c.length));
  const riff = Buffer.concat(parts);
  riff.writeUInt32LE(riff.length - 8, 4);
  // Keep anything after the RIFF container, such as an ID3 tag some taggers append.
  return Buffer.concat([riff, buf.subarray(w.riffEnd)]);
}

/** Flip one bit in the middle of the PCM data. WAV has no checksum, so the file still plays. */
export function tamperWav(buf: Uint8Array): Uint8Array {
  const out = new Uint8Array(buf);
  const d = wavParts(out).data;
  if (!d || d.dataLength < 16) throw new Error("no WAV data to tamper with");
  const i = d.dataOffset + Math.floor(d.dataLength / 2);
  out[i] = out[i]! ^ 0x01;
  return out;
}

// ---------------------------------------------------------------- FLAC

const FLAC_BLOCKS = ["STREAMINFO", "PADDING", "APPLICATION", "SEEKTABLE", "VORBIS_COMMENT", "CUESHEET", "PICTURE"];

function crc8(buf: Uint8Array, from: number, to: number): number {
  let c = 0;
  for (let i = from; i < to; i++) {
    c ^= buf[i]!;
    for (let k = 0; k < 8; k++) c = c & 0x80 ? ((c << 1) ^ 0x07) & 0xff : (c << 1) & 0xff;
  }
  return c;
}

const CRC16 = (() => {
  const t = new Uint16Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n << 8;
    for (let k = 0; k < 8; k++) c = c & 0x8000 ? ((c << 1) ^ 0x8005) & 0xffff : (c << 1) & 0xffff;
    t[n] = c;
  }
  return t;
})();
const crc16Step = (c: number, b: number) => ((c << 8) & 0xffff) ^ CRC16[((c >> 8) ^ b) & 0xff]!;

/** The length of a FLAC frame header at `p`, when its sync code and CRC-8 check out. */
function flacHeader(buf: Uint8Array, p: number, end: number): number | undefined {
  if (p + 6 > end || buf[p] !== 0xff || (buf[p + 1]! & 0xfe) !== 0xf8) return undefined;
  const bs = buf[p + 2]! >> 4;
  const sr = buf[p + 2]! & 0x0f;
  if (bs === 0 || sr === 15 || (buf[p + 3]! >> 4) >= 11 || (buf[p + 3]! & 0x01) !== 0) return undefined;
  let q = p + 4;
  // The frame or sample number, UTF-8 style: the first byte says how many follow.
  const b0 = buf[q]!;
  let extra = 0;
  if (b0 >= 0xc0) for (let m = 0x40; b0 & m && extra < 6; m >>= 1) extra++;
  else if (b0 >= 0x80) return undefined;
  q += 1 + extra;
  if (bs === 6) q += 1;
  else if (bs === 7) q += 2;
  if (sr === 12) q += 1;
  else if (sr === 13 || sr === 14) q += 2;
  if (q + 1 > end) return undefined;
  return crc8(buf, p, q) === buf[q] ? q + 1 - p : undefined;
}

/**
 * FLAC frames carry no length: a frame ends where the next valid header
 * starts and its own CRC-16 (its last two bytes) checks out. The CRC is kept
 * running as the scan moves forward, so a false sync costs nothing extra and
 * the scan is linear.
 */
function flacFrames(buf: Uint8Array, start: number, end: number, problems: string[]): Array<{ offset: number; length: number }> {
  const frames: Array<{ offset: number; length: number }> = [];
  let p = start;
  if (!flacHeader(buf, p, end)) {
    problems.push(`no FLAC frame where the metadata ends (offset ${start})`);
    return frames;
  }
  while (p < end) {
    const h = flacHeader(buf, p, end)!;
    // A frame's CRC-16 over its own bytes, checksum included, is zero.
    let crc = 0;
    for (let i = p; i < p + h; i++) crc = crc16Step(crc, buf[i]!);
    let found = -1;
    for (let q = p + h; q < end; q++) {
      crc = crc16Step(crc, buf[q]!);
      if (crc === 0 && q + 1 >= p + h + 3 && (q + 1 === end || flacHeader(buf, q + 1, end))) {
        found = q + 1;
        break;
      }
    }
    if (found < 0) {
      problems.push(`the FLAC frame at offset ${p} does not end with a valid checksum`);
      frames.push({ offset: p, length: end - p });
      break;
    }
    frames.push({ offset: p, length: found - p });
    p = found;
  }
  return frames;
}

function flacParts(buf: Uint8Array) {
  const { tags, end: at } = leadingId3(buf);
  const id3 = id3Units(buf, tags);
  const problems = [...id3.problems];
  const units: StructureUnit[] = [...id3.units];
  let p = at;
  let streaminfo: Uint8Array | undefined;
  if (Buffer.from(buf.subarray(p, p + 4)).toString("latin1") !== "fLaC") {
    problems.push("no fLaC marker");
    return { problems, units, id3, streaminfo, audio: undefined as number | undefined, end: buf.length };
  }
  units.push({ id: "fLaC", offset: p, length: 4 });
  p += 4;
  for (let last = false; !last; ) {
    if (p + 4 > buf.length) {
      problems.push("the FLAC metadata runs past the end of the file");
      return { problems, units, id3, streaminfo, audio: undefined, end: buf.length };
    }
    last = (buf[p]! & 0x80) !== 0;
    const type = buf[p]! & 0x7f;
    const len = (buf[p + 1]! << 16) | (buf[p + 2]! << 8) | buf[p + 3]!;
    if (p + 4 + len > buf.length) {
      problems.push(`FLAC metadata block at offset ${p} overruns the file`);
      return { problems, units, id3, streaminfo, audio: undefined, end: buf.length };
    }
    if (type === 0) streaminfo ??= buf.subarray(p + 4, p + 4 + len);
    units.push({ id: FLAC_BLOCKS[type] ?? `BLOCK${type}`, offset: p, length: 4 + len });
    p += 4 + len;
  }
  if (!streaminfo || streaminfo.length < 34) problems.push("no STREAMINFO block");
  // An ID3v1 tag at the end is not audio.
  let end = buf.length;
  if (end - 128 >= p && Buffer.from(buf.subarray(end - 128, end - 125)).toString("latin1") === "TAG") end -= 128;
  return { problems, units, id3, streaminfo, audio: p, end };
}

export function inspectFlac(buf: Uint8Array): CarrierReport {
  const f = flacParts(buf);
  let frames: Frames | undefined;
  if (f.audio !== undefined) {
    const list = flacFrames(buf, f.audio, f.end, f.problems);
    const si = f.streaminfo && f.streaminfo.length >= 34 ? f.streaminfo : undefined;
    // STREAMINFO: block sizes, frame sizes, then 20 bits rate, 3 channels-1, 5 bits-1, 36 total samples, 128 MD5.
    const rate = si ? (si[10]! << 12) | (si[11]! << 4) | (si[12]! >> 4) : 0;
    const channels = si ? ((si[12]! >> 1) & 7) + 1 : 0;
    const bits = si ? (((si[12]! & 1) << 4) | (si[13]! >> 4)) + 1 : 0;
    const setup = si ? `flac ${rate} Hz ${channels} ch ${bits} bit blocks ${Buffer.from(si.subarray(0, 4)).toString("hex")}` : "flac";
    // Total samples and the MD5 of the decoded audio: the same frames decode to the same audio, so these only differ if a tool rewrote them.
    const timing = si ? `total ${Buffer.from(si.subarray(13, 18)).toString("hex")} md5 ${Buffer.from(si.subarray(18, 34)).toString("hex")}` : "";
    frames = { codec: "flac", setup, timing, frames: list };
    f.units.push({ id: "audio", offset: f.audio, length: f.end - f.audio });
    if (f.end < buf.length) f.units.push({ id: "ID3v1", offset: f.end, length: buf.length - f.end });
  }
  return report("flac", buf, f.units, f.problems, frames, f.id3.stores, f.id3.xmp, f.id3.unreadable);
}

export function extractFlacStore(buf: Uint8Array): Uint8Array | undefined {
  const s = flacParts(buf).id3.stores[0];
  return s ? new Uint8Array(s.bytes) : undefined;
}

export function stripFlac(buf: Uint8Array): Uint8Array {
  return stripId3Stores(buf);
}

/**
 * Flip one bit inside a frame in the middle and fix that frame's CRC-16, so the
 * frame is still found and FFmpeg decodes it quietly. The reference decoder
 * (`flac -t`) still reports the frame as damaged, because the flipped bit
 * changes how the rest of the frame is read.
 */
export function tamperFlac(buf: Uint8Array): Uint8Array {
  const out = new Uint8Array(buf);
  const f = flacParts(out);
  if (f.audio === undefined) throw new Error("no FLAC audio to tamper with");
  const frames = flacFrames(out, f.audio, f.end, []);
  const frame = frames[Math.floor(frames.length / 2)];
  if (!frame || frame.length < 64) throw new Error("no FLAC frame to tamper with");
  const i = frame.offset + Math.floor(frame.length / 2);
  out[i] = out[i]! ^ 0x01;
  let crc = 0;
  for (let k = frame.offset; k < frame.offset + frame.length - 2; k++) crc = crc16Step(crc, out[k]!);
  out[frame.offset + frame.length - 2] = crc >> 8;
  out[frame.offset + frame.length - 1] = crc & 0xff;
  return out;
}

// ---------------------------------------------------------------- trimming

/**
 * A cut without re-encoding, for test fixtures: the first `fraction` of an
 * MP3's frames (with no tags, Xing header or manifest), or of a WAV's PCM data
 * (with only its fmt and data chunks).
 */
export function trimAudio(bytes: Uint8Array, fraction: number): Uint8Array {
  if (bytes.length >= 12 && Buffer.from(bytes.subarray(0, 4)).toString("latin1") === "RIFF") {
    const w = wavParts(bytes);
    const fmt = w.chunks.find((c) => c.id === "fmt ");
    if (!fmt || !w.data || !w.fmt) throw new Error("no WAV fmt and data chunks to trim");
    const align = Math.max(1, new DataView(w.fmt.buffer, w.fmt.byteOffset, w.fmt.byteLength).getUint16(12, true));
    const keep = Math.floor((w.data.dataLength * fraction) / align) * align;
    const head = Buffer.alloc(8);
    head.write("data", 0, "latin1");
    head.writeUInt32LE(keep, 4);
    const out = Buffer.concat([bytes.subarray(0, 12), bytes.subarray(fmt.offset, fmt.offset + fmt.length), head, bytes.subarray(w.data.dataOffset, w.data.dataOffset + keep), Buffer.alloc(keep & 1)]);
    out.writeUInt32LE(out.length - 8, 4);
    return out;
  }
  const { end: start } = leadingId3(bytes);
  const tail = trailers(bytes, start);
  const f = mp3Frames(bytes, start, tail.end, []);
  if (!f || f.frames.length < 2) throw new Error("no MPEG audio frames to trim");
  const kept = f.frames.slice(0, Math.max(1, Math.floor(f.frames.length * fraction)));
  return Buffer.concat(kept.map((x) => bytes.subarray(x.offset, x.offset + x.length)));
}
