/**
 * Streaming packagers (HLS and DASH) write an init segment and many media
 * segments. A player fetches the init segment and then each media segment in
 * playlist order, and decodes them as one fragmented MP4. This module reads the
 * playlist a packager wrote and puts that file back together, so the rest of
 * ProvenancePath can verify and compare it like any other video.
 *
 * The playlist comes from a packager, which may be any command the user runs,
 * so it is read as untrusted input: every file must resolve (symlinks included)
 * to a regular file inside the packager's output directory, and every count and
 * size is bounded before anything is read.
 */
import { lstat, open, readFile, realpath } from "node:fs/promises";
import { isAbsolute, join, relative, resolve, sep } from "node:path";

/** The C2PA box's extended type (a uuid box), as bytes. Also used for the per-segment Merkle proofs. */
const C2PA_UUID = Uint8Array.from([0xd8, 0xfe, 0xc3, 0xd6, 0x1b, 0x0e, 0x48, 0x3c, 0x92, 0x97, 0x58, 0x28, 0x87, 0x7e, 0xc4, 0x81]);

/** At most this many segments are read from one playlist. */
export const MAX_SEGMENTS = 20_000;
/** At most this many variants or representations are considered. */
const MAX_RENDITIONS = 1_000;
/** A playlist or manifest larger than this is refused. */
const MAX_PLAYLIST_BYTES = 4 * 1024 * 1024;
/** The widest `%0Nd` padding a DASH template may ask for. */
const MAX_PAD = 32;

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
  /** The init segment and every media segment, joined as the file a player decodes. */
  bytes: Uint8Array;
  /** The init segment, a view into `bytes`. */
  init: Uint8Array;
  /** The media segments in playlist order, views into `bytes`. */
  segments: Uint8Array[];
  details: Record<string, string | number>;
}

export interface ReassembleOptions {
  rendition?: string | number;
  maxBytes: number;
  signal?: AbortSignal;
}

/** Reads files only when they resolve, through any symlinks, to regular files inside the output directory. */
class Files {
  private constructor(
    readonly dir: string,
    private readonly root: string,
  ) {}

  static async at(dir: string): Promise<Files> {
    return new Files(resolve(dir), await realpath(dir));
  }

  /** The real path and size of a file the playlist names, or undefined when it doesn't exist. */
  async find(file: string): Promise<{ real: string; size: number } | undefined> {
    let real: string;
    try {
      real = await realpath(file);
    } catch {
      return undefined;
    }
    const rel = relative(this.root, real);
    if (rel === "" || rel === ".." || rel.startsWith(`..${sep}`) || isAbsolute(rel))
      throw new StreamError(`${relative(this.dir, file)} leads outside the stream's folder`);
    const st = await lstat(real);
    if (!st.isFile()) throw new StreamError(`${relative(this.dir, file)} is not a regular file`);
    return { real, size: st.size };
  }

  async text(file: string, missing: string): Promise<string> {
    const f = await this.find(file);
    if (!f) throw new StreamError(missing);
    if (f.size > MAX_PLAYLIST_BYTES) throw new StreamError(`${relative(this.dir, file)} is larger than ${MAX_PLAYLIST_BYTES} bytes`);
    return readFile(f.real, "utf8");
  }

  /** The bytes of a piece; `budget` is checked against the piece's length before anything is read. */
  async piece(p: Piece, playlist: string, budget: (n: number) => void): Promise<Uint8Array> {
    const f = await this.find(p.file);
    if (!f) throw new StreamError(`${relative(this.dir, p.file)} is listed in ${playlist} but is not there`);
    const offset = p.offset ?? 0;
    const length = p.length ?? f.size - offset;
    if (offset + length > f.size) throw new StreamError(`a byte range in ${playlist} runs past the end of ${relative(this.dir, p.file)}`);
    budget(length);
    const out = new Uint8Array(length);
    const h = await open(f.real, "r");
    try {
      let at = 0;
      while (at < length) {
        const { bytesRead } = await h.read(out, at, length - at, offset + at);
        if (bytesRead === 0) throw new StreamError(`${relative(this.dir, p.file)} changed while it was read`);
        at += bytesRead;
      }
    } finally {
      await h.close();
    }
    return out;
  }
}

/** Read a packager's output directory back into the file a player would decode. */
export async function reassemble(dir: string, playlist: string, options: ReassembleOptions): Promise<Reassembled> {
  const files = await Files.at(dir).catch(() => {
    throw new StreamError("the stream's folder is missing");
  });
  const path = inside(dir, playlist);
  const text = await files.text(path, `there is no ${playlist}`);
  const isDash = /<MPD[\s>]/.test(text);
  const isHls = /^#EXTM3U/m.test(text);
  if (!isDash && !isHls) throw new StreamError(`${playlist} is neither an HLS playlist nor a DASH manifest`);
  const plan = isDash ? await dashPlan(files, path, text, options.rendition) : await hlsPlan(files, path, text, options.rendition, false);
  const { init, segments } = plan;
  if (segments.length === 0) throw new StreamError(`${playlist} lists no media segments`);
  if (!init) {
    const first = await files.piece({ ...segments[0]!, length: Math.min(segments[0]!.length ?? 189, 189) }, playlist, () => {}).catch(() => new Uint8Array());
    // MPEG-TS packets are 188 bytes, each starting with the sync byte 0x47.
    if (first[0] === 0x47 && (first.length <= 188 || first[188] === 0x47))
      throw new StreamError("the stream has MPEG-TS segments, which cannot carry a C2PA manifest; package as fragmented MP4 (CMAF) to keep a credential");
    throw new StreamError(`${playlist} names no init segment; ProvenancePath reads fragmented MP4 (CMAF) streams`);
  }

  const parts: Uint8Array[] = [];
  let total = 0;
  const budget = (n: number) => {
    options.signal?.throwIfAborted();
    if (total + n > options.maxBytes) throw new StreamError(`the stream is larger than ${options.maxBytes} bytes`);
    total += n;
  };
  const initBytes = await files.piece(init, playlist, budget);
  parts.push(initBytes);
  let withProof = 0;
  for (const s of segments) {
    const b = await files.piece(s, playlist, budget);
    if (hasC2paBox(b)) withProof++;
    parts.push(b);
  }

  const out = new Uint8Array(total);
  const views: Uint8Array[] = [];
  let at = 0;
  for (const p of parts) {
    out.set(p, at);
    views.push(out.subarray(at, at + p.length));
    at += p.length;
  }
  return {
    bytes: out,
    init: views[0]!,
    segments: views.slice(1),
    details: {
      stream: isDash ? "dash" : "hls",
      renditions: plan.renditions,
      ...(plan.chosen ? { rendition: plan.chosen } : {}),
      ...(plan.kinds ? { kinds: plan.kinds } : {}),
      segments: segments.length,
      initCredential: hasC2paBox(initBytes) ? "yes" : "no",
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
  /** Set when video and audio are separate renditions and only one was read: "video" or "audio". */
  kinds?: string;
  note?: string;
}

/** A path from a playlist, which must stay inside the packager's output directory. */
function inside(dir: string, ref: string, base = dir): string {
  if (/^[a-z][a-z0-9+.-]*:/i.test(ref)) throw new StreamError(`segment ${ref} is not a relative path; ProvenancePath reads local files only`);
  let decoded: string;
  try {
    decoded = decodeURIComponent(ref.split(/[?#]/)[0]!);
  } catch {
    throw new StreamError(`segment ${ref} is not a valid path`);
  }
  if (isAbsolute(decoded)) throw new StreamError(`segment ${ref} is an absolute path`);
  const full = resolve(base, decoded);
  const rel = relative(resolve(dir), full);
  if (rel === ".." || rel.startsWith(`..${sep}`) || isAbsolute(rel)) throw new StreamError(`segment ${ref} is outside the stream's folder`);
  return full;
}

function pickRendition<T extends { id: string }>(all: T[], want: string | number | undefined, what: string): T {
  if (want === undefined) return all[0]!;
  const found = typeof want === "number" ? all[want] : all.find((r) => r.id === want);
  if (!found) throw new StreamError(`no ${what} ${JSON.stringify(want)}; the playlist has ${all.map((r) => r.id).join(", ")}`);
  return found;
}

/** A byte count or offset: a non-negative whole number. */
function count(s: string | undefined, what: string): number {
  if (s === undefined || !/^\s*\d+\s*$/.test(s)) throw new StreamError(`bad ${what} ${JSON.stringify(s)}`);
  const n = Number(s);
  if (!Number.isSafeInteger(n)) throw new StreamError(`bad ${what} ${JSON.stringify(s)}`);
  return n;
}

// ---------------------------------------------------------------- HLS

/**
 * An HLS attribute list (KEY=value,KEY="quoted, value",...). Each key is the run
 * of A-Z, 0-9 and "-" just before an "="; a value runs to its closing quote, or
 * else to the next comma. A scan rather than a regular expression, so a long run
 * of key characters with no "=" can't make it slow.
 * @internal Exported for tests.
 */
export function hlsAttrs(s: string): Record<string, string> {
  const out: Record<string, string> = {};
  const keyChar = (c: string) => (c >= "A" && c <= "Z") || (c >= "0" && c <= "9") || c === "-";
  let at = 0;
  for (;;) {
    const eq = s.indexOf("=", at);
    if (eq < 0) return out;
    let k = eq;
    while (k > at && keyChar(s[k - 1]!)) k--;
    if (k === eq) {
      at = eq + 1;
      continue;
    }
    const key = s.slice(k, eq);
    if (s[eq + 1] === '"') {
      const close = s.indexOf('"', eq + 2);
      if (close >= 0) {
        out[key] = s.slice(eq + 2, close);
        at = close + 1;
        continue;
      }
    }
    const comma = s.indexOf(",", eq + 1);
    const end = comma < 0 ? s.length : comma;
    out[key] = s.slice(eq + 1, end);
    at = end;
  }
}

const lines = (text: string) =>
  text
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean);

async function hlsPlan(files: Files, path: string, text: string, rendition: string | number | undefined, nested: boolean): Promise<Plan> {
  const dir = files.dir;
  if (/^#EXT-X-STREAM-INF/m.test(text)) {
    if (nested) throw new StreamError("a variant playlist is itself a master playlist");
    const variants: Array<{ id: string; uri: string; audioOnly: boolean }> = [];
    let pending: string | undefined;
    for (const l of lines(text)) {
      if (l.startsWith("#EXT-X-STREAM-INF")) pending = l;
      else if (!l.startsWith("#") && pending !== undefined) {
        const codecs = hlsAttrs(pending.slice(pending.indexOf(":") + 1)).CODECS ?? "";
        variants.push({ id: String(variants.length), uri: l, audioOnly: /^\s*mp4a[^,]*$/.test(codecs) });
        pending = undefined;
        if (variants.length > MAX_RENDITIONS) throw new StreamError(`more than ${MAX_RENDITIONS} variant streams`);
      }
    }
    if (variants.length === 0) throw new StreamError("the master playlist lists no variant streams");
    const v = pickRendition(variants, rendition, "variant");
    const media = inside(dir, v.uri, join(path, ".."));
    const plan = await hlsPlan(files, media, await files.text(media, `the variant playlist ${v.uri} was not written`), undefined, true);
    const separateAudio = /^#EXT-X-MEDIA:.*TYPE=AUDIO.*URI=/m.test(text);
    return {
      ...plan,
      renditions: variants.length,
      chosen: v.uri,
      ...(separateAudio ? { kinds: v.audioOnly ? "audio" : "video", note: "audio is a separate rendition; only the variant stream was read" } : {}),
    };
  }
  if (rendition !== undefined && rendition !== 0 && rendition !== "0") throw new StreamError("a rendition was chosen, but the playlist is not a master playlist");
  if (!/^#EXT-X-ENDLIST\b/m.test(text)) throw new StreamError("the playlist has no EXT-X-ENDLIST, so it is live or still being written; ProvenancePath reads complete (VOD) playlists");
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
      if (segments.length > 0) throw new StreamError("the playlist changes its init segment part way through, which ProvenancePath does not follow yet");
      const a = hlsAttrs(l.slice(l.indexOf(":") + 1));
      if (!a.URI) throw new StreamError("EXT-X-MAP has no URI");
      init = { file: inside(dir, a.URI, base), ...(a.BYTERANGE ? range(a.BYTERANGE) : {}) };
    } else if (l.startsWith("#EXT-X-BYTERANGE")) {
      pendingRange = range(l.slice(l.indexOf(":") + 1), true);
    } else if (!l.startsWith("#")) {
      const file = inside(dir, l, base);
      if (pendingRange) {
        const offset = pendingRange.offset ?? nextOffset;
        segments.push({ file, offset, length: pendingRange.length });
        nextOffset = offset + pendingRange.length;
        pendingRange = undefined;
      } else segments.push({ file });
      if (segments.length > MAX_SEGMENTS) throw new StreamError(`more than ${MAX_SEGMENTS} segments`);
    }
  }
  return { ...(init ? { init } : {}), segments, renditions: 1 };
}

/** An HLS byte range, "length[@offset]"; the offset may be left out only where the previous range continues. */
function range(spec: string, followOn = false): { length: number; offset?: number } {
  const [n, o] = spec.split("@");
  const length = count(n, "byte range length");
  if (length === 0) throw new StreamError(`empty byte range ${spec}`);
  if (o === undefined) {
    if (!followOn) throw new StreamError(`byte range ${spec} has no offset`);
    return { length };
  }
  return { length, offset: count(o, "byte range offset") };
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

/**
 * The text with comments, processing instructions and CDATA sections left out,
 * in one pass from the start: what one section leaves behind is never read as
 * the start of another, and an unclosed section drops the rest of the text.
 */
function dropMarkup(text: string): string {
  const sections: [string, string][] = [["<!--", "-->"], ["<?", "?>"], ["<![CDATA[", "]]>"]];
  // Where each kind of section next opens, found again only once the scan has passed it.
  const opens = sections.map(([open]) => text.indexOf(open));
  let out = "";
  let at = 0;
  for (;;) {
    let kind = -1;
    for (let k = 0; k < sections.length; k++) {
      if (opens[k]! >= 0 && opens[k]! < at) opens[k] = text.indexOf(sections[k]![0], at);
      if (opens[k]! >= 0 && (kind < 0 || opens[k]! < opens[kind]!)) kind = k;
    }
    if (kind < 0) return out + text.slice(at);
    const [open, close] = sections[kind]!;
    const start = opens[kind]!;
    out += text.slice(at, start);
    const end = text.indexOf(close, start + open.length);
    if (end < 0) return out;
    at = end + close.length;
  }
}

/** The name without its namespace prefix: "cenc:pssh" is "pssh". */
const localName = (name: string) => name.slice(name.lastIndexOf(":") + 1);

/**
 * The name="value" (or name='value') pairs in a tag's attribute text, which the
 * tag pattern has already checked has that shape. A scan rather than a regular
 * expression, so a long run of name characters can't make it slow.
 */
/** @internal Exported for tests. */
export function readAttributes(text: string): [string, string][] {
  const out: [string, string][] = [];
  const space = (c: string | undefined) => c === " " || c === "\t" || c === "\n" || c === "\r";
  let i = 0;
  while (i < text.length) {
    while (space(text[i])) i++;
    const eq = text.indexOf("=", i);
    if (eq < 0) break;
    const name = text.slice(i, eq).trim();
    let j = eq + 1;
    while (space(text[j])) j++;
    const quote = text[j];
    if (quote !== '"' && quote !== "'") break;
    const close = text.indexOf(quote, j + 1);
    if (close < 0) break;
    if (name) out.push([name, text.slice(j + 1, close)]);
    i = close + 1;
  }
  return out;
}

/** Enough of XML for a DASH manifest: elements, attributes and the text of leaf elements such as BaseURL. */
export function parseXml(text: string): Node {
  const root: Node = { name: "#root", attrs: {}, children: [] };
  let cur = root;
  const body = dropMarkup(text);
  let last = 0;
  for (const m of body.matchAll(/<(\/?)([A-Za-z_][\w.:-]*)((?:\s+[\w.:-]+\s*=\s*(?:"[^"]*"|'[^']*'))*)\s*(\/?)>/g)) {
    const [, close, name, attrText, selfClose] = m;
    const local = localName(name!);
    const between = body.slice(last, m.index).trim();
    last = m.index! + m[0].length;
    if (between && cur !== root) cur.text = unescape((cur.text ?? "") + between);
    if (close) {
      if (cur.name === local && cur.parent) cur = cur.parent;
      continue;
    }
    const attrs: Record<string, string> = {};
    for (const [attr, value] of readAttributes(attrText!)) attrs[localName(attr)] = unescape(value);
    const node: Node = { name: local, attrs, children: [], parent: cur };
    cur.children.push(node);
    if (!selfClose) cur = node;
  }
  return root;
}

const unescape = (s: string) => s.replace(/&(lt|gt|amp|quot|apos);/g, (_, e: string) => ({ lt: "<", gt: ">", amp: "&", quot: '"', apos: "'" })[e]!);
const kids = (n: Node, name: string) => n.children.filter((c) => c.name === name);
const kid = (n: Node | undefined, name: string) => n?.children.find((c) => c.name === name);

/**
 * The SegmentTemplate, SegmentList or SegmentBase that applies to a
 * Representation. DASH lets each level (Period, AdaptationSet, Representation)
 * give part of it, so attributes and child elements are merged, the deeper
 * level winning: MP4Box puts the SegmentTimeline on the AdaptationSet and the
 * media pattern on the Representation.
 */
function inherited(rep: Node, name: string): Node | undefined {
  const chain: Node[] = [];
  for (let n: Node | undefined = rep; n && n.name !== "#root"; n = n.parent) {
    const found = kid(n, name);
    if (found) chain.unshift(found);
  }
  if (chain.length === 0) return undefined;
  const merged: Node = { name, attrs: {}, children: [] };
  for (const n of chain) {
    Object.assign(merged.attrs, n.attrs);
    for (const childName of new Set(n.children.map((c) => c.name))) {
      merged.children = [...merged.children.filter((c) => c.name !== childName), ...kids(n, childName)];
    }
  }
  return merged;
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
    if (!width) return String(v);
    if (Number(width) > MAX_PAD) throw new StreamError(`the segment template pads to ${width} digits; at most ${MAX_PAD} are allowed`);
    return String(v).padStart(Number(width), "0");
  });
}

/** What a Representation carries, from its codecs or MIME type (its own or its AdaptationSet's). */
function kindOf(rep: Node): "muxed" | "video" | "audio" | "other" {
  const codecs = rep.attrs.codecs ?? rep.parent?.attrs.codecs ?? "";
  if (codecs.includes(",")) return "muxed";
  const mime = rep.attrs.mimeType ?? rep.parent?.attrs.mimeType ?? rep.parent?.attrs.contentType ?? "";
  if (/^(avc|hvc|hev|av01|vp0?9|vp08|mp4v|dvh|dva)/.test(codecs) || mime.startsWith("video")) return "video";
  if (/^(mp4a|ac-3|ec-3|opus|flac|alac)/.test(codecs) || mime.startsWith("audio")) return "audio";
  return "other";
}

async function dashPlan(files: Files, path: string, text: string, rendition: string | number | undefined): Promise<Plan> {
  const dir = files.dir;
  const mpd = kid(parseXml(text), "MPD");
  if (mpd?.attrs.type === "dynamic") throw new StreamError('the manifest is live (type="dynamic"); ProvenancePath reads complete (static) manifests');
  const periods = mpd ? kids(mpd, "Period") : [];
  if (periods.length === 0) throw new StreamError("the DASH manifest has no Period");
  const period = periods[0]!;
  const reps: Array<{ id: string; node: Node }> = [];
  for (const as of kids(period, "AdaptationSet"))
    for (const r of kids(as, "Representation")) {
      reps.push({ id: r.attrs.id ?? String(reps.length), node: r });
      if (reps.length > MAX_RENDITIONS) throw new StreamError(`more than ${MAX_RENDITIONS} representations`);
    }
  if (reps.length === 0) throw new StreamError("the DASH manifest has no Representation");
  // A Representation that carries both video and audio is what a player decodes on its own; otherwise read the video.
  const muxed = reps.find((r) => kindOf(r.node) === "muxed");
  const video = reps.find((r) => kindOf(r.node) === "video");
  const chosen = rendition === undefined ? (muxed ?? video ?? reps[0]!) : pickRendition(reps, rendition, "Representation");
  const rep = chosen.node;
  if (kid(rep, "ContentProtection") || kid(rep.parent, "ContentProtection"))
    throw new StreamError("the representation is encrypted (ContentProtection); ProvenancePath reads clear streams only");
  const kind = kindOf(rep);
  const hasOther = reps.some((r) => r !== chosen && kindOf(r.node) !== kind && kindOf(r.node) !== "other");
  const kinds = (kind === "video" || kind === "audio") && hasOther ? kind : undefined;
  const base = join(path, "..");
  const prefix = baseUrl(rep);
  const at = (ref: string) => inside(dir, resolveRef(prefix, ref), base);
  const vars = { RepresentationID: rep.attrs.id ?? "", Bandwidth: rep.attrs.bandwidth ?? "" };
  const notes: string[] = [];
  if (periods.length > 1) notes.push(`only the first of ${periods.length} periods was read`);
  if (reps.length > 1 && !(chosen === muxed && rendition === undefined)) notes.push(`${reps.length} representations; only "${chosen.id}" was read`);
  const extra = { renditions: reps.length, chosen: chosen.id, ...(kinds ? { kinds } : {}) };
  const withNote = (more: string[] = []) => {
    const all = [...more, ...notes];
    return all.length ? { note: all.join("; ") } : {};
  };

  const template = inherited(rep, "SegmentTemplate");
  if (template) {
    const t = template.attrs;
    if (!t.media) throw new StreamError("the SegmentTemplate has no media attribute");
    const init = t.initialization ? { file: at(fill(t.initialization, vars)) } : undefined;
    const segments: Piece[] = [];
    const start = t.startNumber === undefined ? 1 : count(t.startNumber, "startNumber");
    const timeline = kid(template, "SegmentTimeline");
    const add = (file: string) => {
      segments.push({ file });
      if (segments.length > MAX_SEGMENTS) throw new StreamError(`more than ${MAX_SEGMENTS} segments`);
    };
    if (timeline) {
      let time = 0;
      let n = start;
      for (const s of kids(timeline, "S")) {
        if (s.attrs.t !== undefined) time = count(s.attrs.t, "SegmentTimeline t");
        const d = count(s.attrs.d, "SegmentTimeline d");
        if (s.attrs.r !== undefined && /^\s*-/.test(s.attrs.r)) throw new StreamError("SegmentTimeline repeats to the end of the period, which ProvenancePath does not follow yet");
        const r = s.attrs.r === undefined ? 0 : count(s.attrs.r, "SegmentTimeline r");
        if (r >= MAX_SEGMENTS) throw new StreamError(`more than ${MAX_SEGMENTS} segments`);
        for (let k = 0; k <= r; k++) {
          add(at(fill(t.media, { ...vars, Number: n++, Time: time })));
          time += d;
        }
      }
    } else {
      if (/\$Time(%0\d+d)?\$/.test(t.media)) throw new StreamError("the SegmentTemplate uses $Time$ without a SegmentTimeline");
      // A static manifest's length decides how many numbered segments there are; on local output, read until the next number is missing.
      for (let n = start; ; n++) {
        const file = at(fill(t.media, { ...vars, Number: n }));
        if (!(await files.find(file))) break;
        add(file);
      }
    }
    return { ...(init ? { init } : {}), segments, ...extra, ...withNote() };
  }

  const list = inherited(rep, "SegmentList");
  if (list) {
    const initNode = kid(list, "Initialization");
    const init = initNode ? piece(at(initNode.attrs.sourceURL ?? ""), initNode.attrs.range) : undefined;
    const urls = kids(list, "SegmentURL");
    if (urls.length > MAX_SEGMENTS) throw new StreamError(`more than ${MAX_SEGMENTS} segments`);
    const segments = urls.map((s) => piece(at(s.attrs.media ?? ""), s.attrs.mediaRange));
    return { ...(init ? { init } : {}), segments, ...extra, ...withNote() };
  }

  // SegmentBase: one file holds the whole rendition (init, sidx and fragments), which is the stream as-is.
  const file = at("");
  const found = relative(resolve(dir), file) === "" ? undefined : await files.find(file);
  if (!found) throw new StreamError("the manifest gives neither segments nor a media file");
  const initRange = kid(inherited(rep, "SegmentBase"), "Initialization")?.attrs.range;
  const initPiece = initRange ? piece(file, initRange) : undefined;
  if (initPiece && initPiece.offset !== 0) throw new StreamError("the SegmentBase init range does not start the file");
  const initEnd = initPiece?.length ?? 0;
  if (initEnd >= found.size) throw new StreamError("the SegmentBase init range covers the whole file");
  return {
    init: { file, offset: 0, length: initEnd },
    segments: [{ file, offset: initEnd, length: found.size - initEnd }],
    ...extra,
    ...withNote(["one file per rendition (SegmentBase)"]),
  };
}

/** A DASH byte range is "first-last", inclusive. */
function piece(file: string, spec: string | undefined): Piece {
  if (!spec) return { file };
  const m = /^\s*(\d+)-(\d+)\s*$/.exec(spec);
  const a = m ? Number(m[1]) : NaN;
  const b = m ? Number(m[2]) : NaN;
  if (!Number.isSafeInteger(a) || !Number.isSafeInteger(b) || b < a) throw new StreamError(`bad byte range ${spec}`);
  return { file, offset: a, length: b - a + 1 };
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
