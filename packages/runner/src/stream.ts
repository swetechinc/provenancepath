/**
 * Streaming packagers (HLS and DASH) write an init segment and many media
 * segments. A player fetches the init segment and then each media segment in
 * playlist order, and decodes them as one fragmented MP4. This module reads the
 * playlist a packager wrote and puts that file back together, so the rest of
 * ProvenancePath can verify and compare it like any other video.
 */
import { readFile, stat } from "node:fs/promises";
import { isAbsolute, join, relative, resolve, sep } from "node:path";

/** The C2PA box's extended type (a uuid box), as bytes. Also used for the per-segment Merkle proofs. */
const C2PA_UUID = Uint8Array.from([0xd8, 0xfe, 0xc3, 0xd6, 0x1b, 0x0e, 0x48, 0x3c, 0x92, 0x97, 0x58, 0x28, 0x87, 0x7e, 0xc4, 0x81]);

/** At most this many segments are read from one playlist. */
export const MAX_SEGMENTS = 20_000;

export class StreamError extends Error {
  override name = "StreamError";
}

/** One piece of the stream on disk: a whole file, or a byte range of one. */
interface Piece {
  file: string;
  offset?: number;
  length?: number;
}

export interface Reassembled {
  bytes: Uint8Array;
  details: Record<string, string | number>;
}

/** Read a packager's output directory back into the file a player would decode. */
export async function reassemble(dir: string, playlist: string, options: { rendition?: string | number; maxBytes: number }): Promise<Reassembled> {
  const path = inside(dir, playlist);
  const text = await readFile(path, "utf8").catch(() => {
    throw new StreamError(`the packager did not write ${playlist}`);
  });
  const isDash = /<MPD[\s>]/.test(text);
  const isHls = /^#EXTM3U/m.test(text);
  if (!isDash && !isHls) throw new StreamError(`${playlist} is neither an HLS playlist nor a DASH manifest`);
  const plan = isDash ? await dashPlan(dir, path, text, options.rendition) : await hlsPlan(dir, path, text, options.rendition);
  const { init, segments } = plan;
  if (segments.length === 0) throw new StreamError(`${playlist} lists no media segments`);

  const parts: Uint8Array[] = [];
  let total = 0;
  const read = async (p: Piece): Promise<Uint8Array> => {
    const whole = await readFile(p.file).catch(() => {
      throw new StreamError(`${relative(dir, p.file)} is listed in ${playlist} but was not written`);
    });
    if (p.offset === undefined) return new Uint8Array(whole);
    const end = p.offset + (p.length ?? whole.length - p.offset);
    if (end > whole.length) throw new StreamError(`a byte range in ${playlist} runs past the end of ${relative(dir, p.file)}`);
    return new Uint8Array(whole.subarray(p.offset, end));
  };
  const add = (b: Uint8Array) => {
    total += b.length;
    if (total > options.maxBytes) throw new StreamError(`the stream is larger than ${options.maxBytes} bytes`);
    parts.push(b);
  };

  let initBytes: Uint8Array | undefined;
  if (init) {
    initBytes = await read(init);
    add(initBytes);
  }
  let withProof = 0;
  let first: Uint8Array | undefined;
  for (const s of segments) {
    const b = await read(s);
    first ??= b;
    if (hasC2paBox(b)) withProof++;
    add(b);
  }
  // MPEG-TS packets are 188 bytes, each starting with the sync byte 0x47.
  if (first && first[0] === 0x47 && (first.length <= 188 || first[188] === 0x47))
    throw new StreamError(
      "the packager wrote MPEG-TS segments, which cannot carry a C2PA manifest; package as fragmented MP4 (CMAF) to keep a credential",
    );
  if (!init) throw new StreamError(`${playlist} names no init segment; ProvenancePath reads fragmented MP4 (CMAF) streams`);

  const out = new Uint8Array(total);
  let at = 0;
  for (const p of parts) {
    out.set(p, at);
    at += p.length;
  }
  return {
    bytes: out,
    details: {
      stream: isDash ? "dash" : "hls",
      renditions: plan.renditions,
      ...(plan.chosen ? { rendition: plan.chosen } : {}),
      segments: segments.length,
      initCredential: initBytes && hasC2paBox(initBytes) ? "yes" : "no",
      segmentsWithC2paBox: withProof,
      ...(plan.note ? { note: plan.note } : {}),
    },
  };
}

interface Plan {
  init?: Piece;
  segments: Piece[];
  renditions: number;
  chosen?: string;
  note?: string;
}

/** A path from a playlist, which must stay inside the packager's output directory. */
function inside(dir: string, ref: string, base = dir): string {
  if (/^[a-z][a-z0-9+.-]*:/i.test(ref)) throw new StreamError(`segment ${ref} is not a relative path; ProvenancePath reads the packager's local output only`);
  let decoded: string;
  try {
    decoded = decodeURIComponent(ref.split(/[?#]/)[0]!);
  } catch {
    throw new StreamError(`segment ${ref} is not a valid path`);
  }
  if (isAbsolute(decoded)) throw new StreamError(`segment ${ref} is an absolute path`);
  const full = resolve(base, decoded);
  const rel = relative(resolve(dir), full);
  if (rel === ".." || rel.startsWith(`..${sep}`) || isAbsolute(rel)) throw new StreamError(`segment ${ref} is outside the packager's output`);
  return full;
}

function pickRendition<T extends { id: string }>(all: T[], want: string | number | undefined, what: string): T {
  if (want === undefined) return all[0]!;
  const found = typeof want === "number" ? all[want] : all.find((r) => r.id === want);
  if (!found) throw new StreamError(`no ${what} ${JSON.stringify(want)}; the playlist has ${all.map((r) => r.id).join(", ")}`);
  return found;
}

// ---------------------------------------------------------------- HLS

function hlsAttrs(s: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const m of s.matchAll(/([A-Z0-9-]+)=("([^"]*)"|[^,]*)/g)) out[m[1]!] = m[3] ?? m[2]!;
  return out;
}

const lines = (text: string) =>
  text
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean);

async function hlsPlan(dir: string, path: string, text: string, rendition: string | number | undefined): Promise<Plan> {
  if (/^#EXT-X-STREAM-INF/m.test(text)) {
    const ls = lines(text);
    const variants: Array<{ id: string; uri: string }> = [];
    ls.forEach((l, i) => {
      if (l.startsWith("#EXT-X-STREAM-INF")) {
        const uri = ls.slice(i + 1).find((x) => !x.startsWith("#"));
        if (uri) variants.push({ id: String(variants.length), uri });
      }
    });
    if (variants.length === 0) throw new StreamError("the master playlist lists no variant streams");
    const v = pickRendition(variants, rendition, "variant");
    const media = inside(dir, v.uri, join(path, ".."));
    const plan = await hlsPlan(dir, media, await readFile(media, "utf8").catch(() => {
      throw new StreamError(`the variant playlist ${v.uri} was not written`);
    }), undefined);
    const separateAudio = /^#EXT-X-MEDIA:.*TYPE=AUDIO.*URI=/m.test(text);
    return {
      ...plan,
      renditions: variants.length,
      chosen: v.uri,
      ...(separateAudio ? { note: "audio is a separate rendition; only the variant stream was read" } : {}),
    };
  }
  const base = join(path, "..");
  let init: Piece | undefined;
  const segments: Piece[] = [];
  let nextOffset = 0;
  let pendingRange: { length: number; offset?: number } | undefined;
  for (const l of lines(text)) {
    if (l.startsWith("#EXT-X-KEY")) {
      const method = hlsAttrs(l.slice(l.indexOf(":") + 1)).METHOD;
      if (method && method !== "NONE") throw new StreamError("the segments are encrypted; ProvenancePath reads clear streams only");
    } else if (l.startsWith("#EXT-X-MAP")) {
      const a = hlsAttrs(l.slice(l.indexOf(":") + 1));
      if (!a.URI) throw new StreamError("EXT-X-MAP has no URI");
      init = { file: inside(dir, a.URI, base), ...(a.BYTERANGE ? range(a.BYTERANGE, 0) : {}) };
    } else if (l.startsWith("#EXT-X-BYTERANGE")) {
      const [n, o] = l.slice(l.indexOf(":") + 1).split("@");
      pendingRange = { length: Number(n), ...(o !== undefined ? { offset: Number(o) } : {}) };
    } else if (!l.startsWith("#")) {
      const file = inside(dir, l, base);
      if (pendingRange) {
        const offset = pendingRange.offset ?? nextOffset;
        if (!Number.isSafeInteger(offset) || !Number.isSafeInteger(pendingRange.length)) throw new StreamError("bad EXT-X-BYTERANGE");
        segments.push({ file, offset, length: pendingRange.length });
        nextOffset = offset + pendingRange.length;
        pendingRange = undefined;
      } else segments.push({ file });
      if (segments.length > MAX_SEGMENTS) throw new StreamError(`more than ${MAX_SEGMENTS} segments`);
    }
  }
  return { ...(init ? { init } : {}), segments, renditions: 1 };
}

function range(spec: string, fallback: number): { offset: number; length: number } {
  const [n, o] = spec.split("@");
  const length = Number(n);
  const offset = o === undefined ? fallback : Number(o);
  if (!Number.isSafeInteger(length) || !Number.isSafeInteger(offset)) throw new StreamError(`bad byte range ${spec}`);
  return { offset, length };
}

// ---------------------------------------------------------------- DASH

interface Node {
  name: string;
  attrs: Record<string, string>;
  children: Node[];
  parent?: Node;
  /** Text directly inside the element, trimmed (DASH uses it only for BaseURL). */
  text?: string;
}

/** Enough of XML for a DASH manifest: elements, attributes and the text of leaf elements such as BaseURL. */
export function parseXml(text: string): Node {
  const root: Node = { name: "#root", attrs: {}, children: [] };
  let cur = root;
  const body = text.replace(/<!--[\s\S]*?-->/g, "").replace(/<\?[\s\S]*?\?>/g, "").replace(/<!\[CDATA\[[\s\S]*?\]\]>/g, "");
  let last = 0;
  for (const m of body.matchAll(/<(\/?)([A-Za-z_][\w.:-]*)((?:\s+[\w.:-]+\s*=\s*(?:"[^"]*"|'[^']*'))*)\s*(\/?)>/g)) {
    const [, close, name, attrText, selfClose] = m;
    const local = name!.replace(/^.*:/, "");
    const between = body.slice(last, m.index).trim();
    last = m.index! + m[0].length;
    if (between && cur !== root) cur.text = unescape((cur.text ?? "") + between);
    if (close) {
      if (cur.name === local && cur.parent) cur = cur.parent;
      continue;
    }
    const attrs: Record<string, string> = {};
    for (const a of attrText!.matchAll(/([\w.:-]+)\s*=\s*(?:"([^"]*)"|'([^']*)')/g)) attrs[a[1]!.replace(/^.*:/, "")] = unescape(a[2] ?? a[3] ?? "");
    const node: Node = { name: local, attrs, children: [], parent: cur };
    cur.children.push(node);
    if (!selfClose) cur = node;
  }
  return root;
}

const unescape = (s: string) => s.replace(/&(lt|gt|amp|quot|apos);/g, (_, e: string) => ({ lt: "<", gt: ">", amp: "&", quot: '"', apos: "'" })[e]!);
const kids = (n: Node, name: string) => n.children.filter((c) => c.name === name);
const kid = (n: Node | undefined, name: string) => n?.children.find((c) => c.name === name);

/** The SegmentTemplate, SegmentList or SegmentBase that applies to a Representation (its own, else the AdaptationSet's, else the Period's). */
function inherited(rep: Node, name: string): Node | undefined {
  for (let n: Node | undefined = rep; n && n.name !== "#root"; n = n.parent) {
    const found = kid(n, name);
    if (found) return found;
  }
  return undefined;
}

/** Resolve a relative reference against a base, as a URL would: a base that does not end in "/" names a file, so only its directory counts. */
function resolveRef(base: string, ref: string): string {
  if (ref === "") return base;
  if (/^[a-z][a-z0-9+.-]*:/i.test(ref) || ref.startsWith("/")) return ref;
  return base.slice(0, base.lastIndexOf("/") + 1) + ref;
}

/** Each level's BaseURL, resolved from the MPD down to the Representation. */
function baseUrl(rep: Node): string {
  const chain: string[] = [];
  for (let n: Node | undefined = rep; n && n.name !== "#root"; n = n.parent) {
    const b = kid(n, "BaseURL");
    if (b?.text) chain.unshift(b.text);
  }
  return chain.reduce(resolveRef, "");
}

function fill(template: string, vars: { RepresentationID: string; Bandwidth: string; Number?: number; Time?: number }): string {
  return template.replace(/\$(RepresentationID|Bandwidth|Number|Time|)(?:%0(\d+)d)?\$/g, (_, key: string, width: string | undefined) => {
    if (key === "") return "$";
    const v = vars[key as keyof typeof vars];
    if (v === undefined) throw new StreamError(`the segment template uses $${key}$, which this manifest gives no value for`);
    return width ? String(v).padStart(Number(width), "0") : String(v);
  });
}

async function exists(path: string): Promise<boolean> {
  return stat(path).then(
    (s) => s.isFile(),
    () => false,
  );
}

async function dashPlan(dir: string, path: string, text: string, rendition: string | number | undefined): Promise<Plan> {
  const mpd = kid(parseXml(text), "MPD");
  const periods = mpd ? kids(mpd, "Period") : [];
  if (periods.length === 0) throw new StreamError("the DASH manifest has no Period");
  const period = periods[0]!;
  const reps: Array<{ id: string; node: Node }> = [];
  for (const as of kids(period, "AdaptationSet")) for (const r of kids(as, "Representation")) reps.push({ id: r.attrs.id ?? String(reps.length), node: r });
  if (reps.length === 0) throw new StreamError("the DASH manifest has no Representation");
  // A Representation that carries both video and audio is what a player decodes on its own.
  const muxed = reps.find((r) => (r.node.attrs.codecs ?? r.node.parent?.attrs.codecs ?? "").includes(","));
  const chosen = rendition === undefined ? (muxed ?? reps[0]!) : pickRendition(reps, rendition, "Representation");
  const rep = chosen.node;
  const base = join(path, "..");
  const prefix = baseUrl(rep);
  const at = (ref: string) => inside(dir, resolveRef(prefix, ref), base);
  const vars = { RepresentationID: rep.attrs.id ?? "", Bandwidth: rep.attrs.bandwidth ?? "" };
  const notes: string[] = [];
  if (periods.length > 1) notes.push(`only the first of ${periods.length} periods was read`);
  if (reps.length > 1 && !(chosen === muxed && rendition === undefined)) notes.push(`${reps.length} representations; only "${chosen.id}" was read`);
  const note = notes.length ? notes.join("; ") : undefined;

  const template = inherited(rep, "SegmentTemplate");
  if (template) {
    const t = template.attrs;
    if (!t.media) throw new StreamError("the SegmentTemplate has no media attribute");
    const init = t.initialization ? { file: at(fill(t.initialization, vars)) } : undefined;
    const segments: Piece[] = [];
    const start = Number(t.startNumber ?? "1");
    const timeline = kid(template, "SegmentTimeline");
    if (timeline) {
      let time = 0;
      let n = start;
      for (const s of kids(timeline, "S")) {
        if (s.attrs.t !== undefined) time = Number(s.attrs.t);
        const d = Number(s.attrs.d);
        const r = Number(s.attrs.r ?? "0");
        if (!Number.isFinite(d) || r < 0) throw new StreamError("SegmentTimeline repeats to the end of the period, which ProvenancePath does not follow yet");
        for (let k = 0; k <= r; k++) {
          segments.push({ file: at(fill(t.media, { ...vars, Number: n++, Time: time })) });
          time += d;
          if (segments.length > MAX_SEGMENTS) throw new StreamError(`more than ${MAX_SEGMENTS} segments`);
        }
      }
    } else {
      if (/\$Time(%0\d+d)?\$/.test(t.media)) throw new StreamError("the SegmentTemplate uses $Time$ without a SegmentTimeline");
      // A static manifest's length decides how many numbered segments there are; on local output, read until the next number is missing.
      for (let n = start; ; n++) {
        const file = at(fill(t.media, { ...vars, Number: n }));
        if (!(await exists(file))) break;
        segments.push({ file });
        if (segments.length > MAX_SEGMENTS) throw new StreamError(`more than ${MAX_SEGMENTS} segments`);
      }
    }
    return { ...(init ? { init } : {}), segments, renditions: reps.length, chosen: chosen.id, ...(note ? { note } : {}) };
  }

  const list = inherited(rep, "SegmentList");
  if (list) {
    const initNode = kid(list, "Initialization");
    const init = initNode ? piece(at(initNode.attrs.sourceURL ?? ""), initNode.attrs.range) : undefined;
    const segments = kids(list, "SegmentURL").map((s) => piece(at(s.attrs.media ?? ""), s.attrs.mediaRange));
    return { ...(init ? { init } : {}), segments, renditions: reps.length, chosen: chosen.id, ...(note ? { note } : {}) };
  }

  // SegmentBase: one file holds the whole rendition (init, sidx and fragments), which is the stream as-is.
  const file = at("");
  if (relative(resolve(dir), file) === "" || !(await exists(file))) throw new StreamError("the manifest gives neither segments nor a media file");
  const whole = new Uint8Array(await readFile(file));
  const initRange = kid(inherited(rep, "SegmentBase"), "Initialization")?.attrs.range;
  const initEnd = initRange ? Number(initRange.split("-")[1]) + 1 : 0;
  return {
    init: { file, offset: 0, length: initEnd },
    segments: [{ file, offset: initEnd, length: whole.length - initEnd }],
    renditions: reps.length,
    chosen: chosen.id,
    note: ["one file per rendition (SegmentBase)", ...notes].join("; "),
  };
}

/** A DASH byte range is "first-last", inclusive. */
function piece(file: string, spec: string | undefined): Piece {
  if (!spec) return { file };
  const [a, b] = spec.split("-").map(Number);
  if (!Number.isSafeInteger(a) || !Number.isSafeInteger(b) || b! < a!) throw new StreamError(`bad byte range ${spec}`);
  return { file, offset: a!, length: b! - a! + 1 };
}

/** Whether a piece of a stream has a top-level C2PA uuid box (a manifest in the init segment, or a Merkle proof in a media segment). */
export function hasC2paBox(b: Uint8Array): boolean {
  const dv = new DataView(b.buffer, b.byteOffset, b.byteLength);
  let p = 0;
  while (p + 8 <= b.length) {
    let size = dv.getUint32(p);
    let header = 8;
    if (size === 1 && p + 16 <= b.length) {
      size = Number(dv.getBigUint64(p + 8));
      header = 16;
    } else if (size === 0) size = b.length - p;
    if (size < header || p + size > b.length) return false;
    if (b[p + 4] === 0x75 && b[p + 5] === 0x75 && b[p + 6] === 0x69 && b[p + 7] === 0x64 && p + header + 16 <= b.length) {
      if (C2PA_UUID.every((x, i) => b[p + header + i] === x)) return true;
    }
    p += size;
  }
  return false;
}
