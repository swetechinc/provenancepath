import { createHash } from "node:crypto";
import type { TrackSummary } from "@provenancepath/core";

/**
 * MP4 (and MOV) track samples. A remux, a "fast start" rewrite or a switch to
 * fragmented MP4 moves the coded video and audio around, or splits mdat, while
 * every sample stays byte for byte the same. Hashing each track's samples in
 * decode order, found through the sample tables (or the fragments' trun
 * boxes), tells those container changes apart from a re-encode, and the
 * per-keyframe groups tell a cut (a trim without re-encoding) from both.
 */

/** Past this many samples in a file, the tables are not followed (the caller hashes mdat instead). */
const MAX_SAMPLES = 2_000_000;
/** Group hashes kept per track, for recognising a cut. Longer tracks keep none. */
export const MAX_GROUPS = 4096;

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

interface Sample {
  offset: number;
  size: number;
  sync: boolean;
}

interface Track {
  id: number;
  handler: string;
  codec: string;
  samples: Sample[];
}

function need(box: Box, at: number, n: number) {
  if (at + n > box.end) throw new Bad("table overruns its box");
}

/** Samples of a regular (non-fragmented) track, from stsz/stz2, stco/co64, stsc and stss. */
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
  const runs = dv.getUint32(stsc.body + 4);
  need(stsc, stsc.body + 8, runs * 12);
  const perChunk: Array<[number, number]> = [];
  for (let i = 0; i < runs; i++) perChunk.push([dv.getUint32(stsc.body + 8 + i * 12), dv.getUint32(stsc.body + 12 + i * 12)]);

  let sync: Set<number> | undefined;
  const stss = child(buf, dv, stbl, "stss");
  if (stss) {
    need(stss, stss.body, 8);
    const n = dv.getUint32(stss.body + 4);
    need(stss, stss.body + 8, n * 4);
    sync = new Set();
    for (let i = 0; i < n; i++) sync.add(dv.getUint32(stss.body + 8 + i * 4));
  }

  const out: Sample[] = [];
  let s = 0;
  let r = -1;
  for (let c = 0; c < chunks.length && s < sizes.length; c++) {
    // The run that covers chunk c+1 (stsc counts chunks from 1, runs in order).
    while (r + 1 < perChunk.length && perChunk[r + 1]![0] <= c + 1) r++;
    const n = r >= 0 ? perChunk[r]![1] : 0;
    let offset = chunks[c]!;
    for (let k = 0; k < n && s < sizes.length; k++, s++) {
      out.push({ offset, size: sizes[s]!, sync: sync ? sync.has(s + 1) : true });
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

/** Samples in movie fragments (moof/traf/trun), appended to their tracks in file order. */
function fragmentSamples(buf: Uint8Array, dv: DataView, moof: Box, tracks: Map<number, Track>, trex: Map<number, { size: number; flags: number }>, budget: { left: number }) {
  for (const traf of children(buf, dv, moof.body, moof.end)) {
    if (traf.type !== "traf") continue;
    const tfhd = child(buf, dv, traf, "tfhd");
    if (!tfhd) throw new Bad("traf without tfhd");
    need(tfhd, tfhd.body, 8);
    const flags = dv.getUint32(tfhd.body) & 0xffffff;
    const id = dv.getUint32(tfhd.body + 4);
    let at = tfhd.body + 8;
    let base = moof.start;
    if (flags & 0x1) {
      need(tfhd, at, 8);
      base = Number(dv.getBigUint64(at));
      at += 8;
    }
    if (flags & 0x2) at += 4;
    if (flags & 0x8) at += 4;
    const defaults = trex.get(id) ?? { size: 0, flags: 0 };
    let defSize = defaults.size;
    let defFlags = defaults.flags;
    if (flags & 0x10) {
      need(tfhd, at, 4);
      defSize = dv.getUint32(at);
      at += 4;
    }
    if (flags & 0x20) {
      need(tfhd, at, 4);
      defFlags = dv.getUint32(at);
    }
    const track = tracks.get(id);
    if (!track) throw new Bad("fragment for an unknown track");
    let next = base;
    for (const trun of children(buf, dv, traf.body, traf.end)) {
      if (trun.type !== "trun") continue;
      need(trun, trun.body, 8);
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
      let firstFlags: number | undefined;
      if (tf & 0x4) {
        need(trun, q, 4);
        firstFlags = dv.getUint32(q);
        q += 4;
      }
      const per = ((tf & 0x100 ? 4 : 0) + (tf & 0x200 ? 4 : 0) + (tf & 0x400 ? 4 : 0) + (tf & 0x800 ? 4 : 0)) as number;
      need(trun, q, count * per);
      for (let i = 0; i < count; i++) {
        if (tf & 0x100) q += 4;
        let size = defSize;
        if (tf & 0x200) {
          size = dv.getUint32(q);
          q += 4;
        }
        let sflags = i === 0 && firstFlags !== undefined ? firstFlags : defFlags;
        if (tf & 0x400) {
          sflags = dv.getUint32(q);
          q += 4;
        }
        if (tf & 0x800) q += 4;
        // sample_is_non_sync_sample is bit 16 of the sample flags.
        track.samples.push({ offset, size, sync: (sflags & 0x10000) === 0 });
        offset += size;
      }
      next = offset;
    }
  }
}

function readTracks(buf: Uint8Array): Track[] | undefined {
  const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  const top = [...children(buf, dv, 0, buf.length)];
  const moov = top.find((b) => b.type === "moov");
  if (!moov) return undefined;
  const budget = { left: MAX_SAMPLES };
  const tracks = new Map<number, Track>();
  const order: Track[] = [];
  for (const trak of children(buf, dv, moov.body, moov.end)) {
    if (trak.type !== "trak") continue;
    const tkhd = child(buf, dv, trak, "tkhd");
    const mdia = child(buf, dv, trak, "mdia");
    if (!tkhd || !mdia) throw new Bad("track without tkhd or mdia");
    need(tkhd, tkhd.body, 24);
    const id = dv.getUint32(tkhd.body + (buf[tkhd.body] === 1 ? 20 : 12));
    const hdlr = child(buf, dv, mdia, "hdlr");
    const stbl = (() => {
      const minf = child(buf, dv, mdia, "minf");
      return minf && child(buf, dv, minf, "stbl");
    })();
    if (!hdlr || !stbl) throw new Bad("track without hdlr or stbl");
    need(hdlr, hdlr.body, 12);
    const stsd = child(buf, dv, stbl, "stsd");
    let codec = "?";
    if (stsd && stsd.body + 16 <= stsd.end) codec = fourcc(buf, stsd.body + 12);
    const t: Track = { id, handler: fourcc(buf, hdlr.body + 8), codec, samples: tableSamples(buf, dv, stbl, budget) };
    if (tracks.has(id)) throw new Bad("duplicate track id");
    tracks.set(id, t);
    order.push(t);
  }
  const trex = new Map<number, { size: number; flags: number }>();
  const mvex = child(buf, dv, moov, "mvex");
  if (mvex) {
    for (const b of children(buf, dv, mvex.body, mvex.end)) {
      if (b.type !== "trex") continue;
      need(b, b.body, 24);
      trex.set(dv.getUint32(b.body + 4), { size: dv.getUint32(b.body + 16), flags: dv.getUint32(b.body + 20) });
    }
  }
  for (const b of top) if (b.type === "moof") fragmentSamples(buf, dv, b, tracks, trex, budget);
  return order;
}

const KIND: Record<string, TrackSummary["kind"]> = { vide: "video", soun: "audio", text: "text", sbtl: "text", subt: "text" };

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

  return tracks.map((t) => {
    const all = createHash("sha256");
    const groups: string[] = [];
    let group: ReturnType<typeof createHash> | undefined;
    for (const s of t.samples) {
      const bytes = buf.subarray(s.offset, s.offset + s.size);
      all.update(`${s.size}\n`);
      all.update(bytes);
      if (s.sync || !group) {
        if (group) groups.push(group.digest("hex").slice(0, 16));
        group = createHash("sha256");
      }
      group.update(`${s.size}\n`);
      group.update(bytes);
    }
    if (group) groups.push(group.digest("hex").slice(0, 16));
    const summary: TrackSummary = {
      id: t.id,
      kind: KIND[t.handler] ?? "other",
      handler: t.handler,
      codec: t.codec,
      samples: t.samples.length,
      sha256: all.digest("hex"),
    };
    // Groups start at each sync sample (a keyframe). Audio samples are all sync,
    // so a group is one sample and the list would be long and of little use.
    if (summary.kind === "video" && groups.length <= MAX_GROUPS) summary.groups = groups;
    return summary;
  });
}

/** A hash of every track's samples, independent of track order and ids. */
export function tracksEssence(tracks: TrackSummary[]): string {
  const h = createHash("sha256");
  for (const line of tracks.map((t) => `${t.kind}:${t.codec}:${t.sha256}`).sort()) h.update(line + "\n");
  return h.digest("hex");
}

/**
 * Subtract `delta` from every absolute media offset at or past `from`: chunk
 * offsets (stco, co64) and explicit fragment base offsets (tfhd). Used when a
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
