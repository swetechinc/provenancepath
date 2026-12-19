import { execFile } from "node:child_process";
import { mkdtemp, rm } from "node:fs/promises";
import { arch, platform, tmpdir } from "node:os";
import { join } from "node:path";
import { promisify } from "node:util";
import sharp from "sharp";
import type { Cause, MediaFormat, Verdict } from "@provenancepath/core";
import { generateFixtures, KNOWN_FORMATS, type FixtureFormat } from "@provenancepath/fixtures";
import { parseConfig } from "./config.js";
import { findImageMagick } from "./adapters.js";
import { run } from "./runner.js";
import type { CaseResult } from "./report.js";

const execFileAsync = promisify(execFile);

/**
 * The compatibility matrix: what each image, video and audio tool installed on this machine does
 * to a Content Credential, measured with the reference engine on freshly
 * signed fixtures (a small store and one larger than a JPEG segment).
 */

export type Outcome = "kept" | "removed" | "broken" | "unreadable" | "re-signed" | "replaced" | "error" | "other";

export interface CompatOperation {
  id: string;
  label: string;
  formats: FixtureFormat[];
  /** A pipeline step, as it would appear in provenancepath.yml. */
  step: Record<string, unknown>;
}

export interface CompatTool {
  id: string;
  name: string;
  /** Returns the version string, or undefined when the tool is not installed. */
  probe(): Promise<string | undefined>;
  operations(): Promise<CompatOperation[]>;
}

export interface CompatCell {
  tool: string;
  operation: string;
  label: string;
  format: MediaFormat;
  /** Fixture case: "captured" (small store), "large-manifest" (store split across JPEG segments) or "remote" (the file holds only a link to its manifest). */
  fixture: string;
  outcome: Outcome;
  cause?: Cause;
  verdict?: Verdict;
  detail?: string;
  /** For the soft-binding fixture: how the output scores against the input's ISCC soft binding, and whether a lookup would find the manifest. */
  findable?: { score: number; matches: boolean; imageNote?: "undecodable" | "featureless"; contentNote?: "undecodable" | "featureless" };
}

export interface CompatReport {
  schema: "provenancepath.compat/v1";
  generatedAt: string;
  platform: string;
  node: string;
  engine: string;
  tools: Array<{ id: string; name: string; version?: string; available: boolean }>;
  cells: CompatCell[];
}

async function version(file: string, args: string[], pattern: RegExp): Promise<string | undefined> {
  try {
    const { stdout, stderr } = await execFileAsync(file, args, { timeout: 15_000 });
    return pattern.exec(`${stdout}\n${stderr}`)?.[1];
  } catch (e) {
    // Some tools print their version and exit non-zero (jpegtran -version on older builds).
    const err = e as { stdout?: string; stderr?: string; code?: unknown };
    if (err.code === "ENOENT") return undefined;
    return pattern.exec(`${err.stdout ?? ""}\n${err.stderr ?? ""}`)?.[1];
  }
}

const ALL: FixtureFormat[] = ["jpeg", "png", "webp"];
/** ALL plus AVIF, for tools that read AVIF (a C2PA store there is a uuid box, as in HEIC and MP4). */
const WITH_AVIF: FixtureFormat[] = [...ALL, "avif"];
/** MP4 and QuickTime MOV. */
const VIDEO: FixtureFormat[] = ["mp4", "mov"];
/** WITH_AVIF plus video, for tools that read both images and video. */
const WITH_MP4: FixtureFormat[] = [...WITH_AVIF, ...VIDEO];
/** MP3, WAV, FLAC and M4A. */
const AUDIO: FixtureFormat[] = ["mp3", "wav", "flac", "m4a"];
/** Video and audio. */
const TIMED: FixtureFormat[] = [...VIDEO, ...AUDIO];
/** Tools that edit a file in place: copy it to {output} first, then run the tool there. */
const inPlace = (run: string) => cmd(["sh", "-c", `cp "$1" "$2" && ${run} "$2"`, "sh", "{input}", "{output}"]);
const MUTAGEN_TITLE = "import sys,mutagen;f=mutagen.File(sys.argv[1],easy=True);f['title']='ProvenancePath';f.save()";
const FF = ["ffmpeg", "-nostdin", "-loglevel", "error", "-y", "-i", "{input}"];
const cmd = (run: string[], outputExt?: string) => ({ use: "command", with: { run, ...(outputExt ? { outputExt } : {}) } });
const PILLOW_RESIZE = "import sys;from PIL import Image;im=Image.open(sys.argv[1]);im.resize((max(1,im.width//2),max(1,im.height//2))).save(sys.argv[2])";

export const COMPAT_TOOLS: CompatTool[] = [
  {
    id: "control",
    name: "Byte copy (control)",
    probe: async () => "-",
    operations: async () => [{ id: "copy", label: "copy", formats: [...WITH_MP4, ...AUDIO], step: { use: "copy" } }],
  },
  {
    id: "sharp",
    name: "sharp",
    probe: async () => `${sharp.versions.sharp ?? "?"} (libvips ${sharp.versions.vips})`,
    operations: async () => [
      { id: "reencode", label: "re-encode", formats: WITH_AVIF, step: { use: "sharp", with: {} } },
      { id: "resize", label: "resize", formats: WITH_AVIF, step: { use: "sharp", with: { resize: { width: 96 } } } },
      { id: "resize-keep", label: "resize, keepMetadata()", formats: WITH_AVIF, step: { use: "sharp", with: { resize: { width: 96 }, keepMetadata: true } } },
      { id: "to-avif", label: "to AVIF, keepMetadata()", formats: ["jpeg", "png"], step: { use: "sharp", with: { format: "avif", keepMetadata: true } } },
    ],
  },
  {
    id: "imagemagick",
    name: "ImageMagick",
    probe: async () => {
      try {
        return await version(await findImageMagick(), ["-version"], /ImageMagick ([\d.]+-?\d*)/);
      } catch {
        return undefined;
      }
    },
    operations: async () => [
      { id: "reencode", label: "re-encode", formats: WITH_AVIF, step: { use: "imagemagick", with: { args: [] } } },
      { id: "resize", label: "-resize 50%", formats: WITH_AVIF, step: { use: "imagemagick", with: { args: ["-resize", "50%"] } } },
    ],
  },
  {
    id: "vips",
    name: "libvips CLI",
    probe: () => version("vips", ["--version"], /vips-([\d.]+)/),
    operations: async () => [{ id: "resize", label: "vips resize 0.5", formats: ALL, step: cmd(["vips", "resize", "{input}", "{output}", "0.5"]) }],
  },
  {
    id: "pillow",
    name: "Pillow",
    probe: () => version("python3", ["-I", "-c", "import PIL;print(PIL.__version__)"], /^(\d[\w.]*)/m),
    operations: async () => [{ id: "resize", label: "resize and save", formats: ALL, step: cmd(["python3", "-I", "-c", PILLOW_RESIZE, "{input}", "{output}"]) }],
  },
  {
    id: "ffmpeg",
    name: "FFmpeg",
    probe: () => version("ffmpeg", ["-version"], /ffmpeg version (\S+)/),
    operations: async () => [
      { id: "resize", label: "scale=iw/2", formats: ALL, step: cmd([...FF, "-vf", "scale=iw/2:-2", "-frames:v", "1", "{output}"]) },
      { id: "remux", label: "-c copy (remux)", formats: TIMED, step: cmd([...FF, "-map", "0", "-c", "copy", "{output}"]) },
      { id: "faststart", label: "-c copy -movflags +faststart", formats: VIDEO, step: cmd([...FF, "-map", "0", "-c", "copy", "-movflags", "+faststart", "{output}"]) },
      {
        id: "fragment",
        label: "-c copy, fragmented MP4",
        formats: ["mp4"],
        step: cmd([...FF, "-map", "0", "-c", "copy", "-movflags", "frag_keyframe+empty_moov+default_base_moof", "{output}"]),
      },
      { id: "cut", label: "-t 1 -c copy (cut)", formats: TIMED, step: cmd([...FF, "-map", "0", "-t", "1", "-c", "copy", "{output}"]) },
      { id: "to-mp3", label: "to MP3 (libmp3lame)", formats: AUDIO, step: cmd([...FF, "-c:a", "libmp3lame", "-b:a", "96k", "{output}"], "mp3") },
      { id: "drop-audio", label: "-an -c copy (drop audio)", formats: VIDEO, step: cmd([...FF, "-an", "-c", "copy", "{output}"]) },
      { id: "transcode", label: "re-encode video, copy audio", formats: VIDEO, step: cmd([...FF, "-map", "0", "-c:v", "libx264", "-preset", "veryfast", "-c:a", "copy", "{output}"]) },
      { id: "to-mp4", label: "MOV to MP4, -c copy", formats: ["mov"], step: cmd([...FF, "-map", "0", "-c", "copy", "{output}"], "mp4") },
      { id: "hls", label: "HLS, fMP4 segments (-c copy)", formats: VIDEO, step: { use: "package", with: { packager: "ffmpeg-hls", segmentSeconds: 1 } } },
    ],
  },
  {
    id: "qt-faststart",
    name: "qt-faststart",
    // It has no version flag; it prints its usage, and ships with FFmpeg.
    probe: async () => ((await version("qt-faststart", [], /(usage)/i)) ? ((await version("ffmpeg", ["-version"], /ffmpeg version (\S+)/)) ?? "?") : undefined),
    operations: async () => [{ id: "faststart", label: "move moov to the front", formats: VIDEO, step: cmd(["qt-faststart", "{input}", "{output}"]) }],
  },
  {
    id: "mp4box",
    name: "MP4Box (GPAC)",
    probe: () => version("MP4Box", ["-version"], /GPAC version ([\w.]+)/),
    operations: async () => [
      { id: "remux", label: "-add -new (remux)", formats: [...VIDEO, "m4a"], step: cmd(["MP4Box", "-quiet", "-add", "{input}", "-new", "{output}"]) },
      { id: "interleave", label: "-inter 250", formats: [...VIDEO, "m4a"], step: cmd(["MP4Box", "-quiet", "-inter", "250", "{input}", "-out", "{output}"]) },
      { id: "fragment", label: "-frag 500", formats: ["mp4"], step: cmd(["MP4Box", "-quiet", "-frag", "500", "{input}", "-out", "{output}"]) },
      { id: "dash", label: "DASH, 1 s segments", formats: VIDEO, step: { use: "package", with: { packager: "mp4box-dash", segmentSeconds: 1 } } },
    ],
  },
  {
    id: "jpegtran",
    name: "jpegtran",
    probe: () => version("jpegtran", ["-version"], /version ([\w.]+)/i),
    operations: async () => [
      { id: "optimize", label: "-copy all -optimize (lossless)", formats: ["jpeg"], step: cmd(["jpegtran", "-copy", "all", "-optimize", "-outfile", "{output}", "{input}"]) },
      { id: "copy-none", label: "-copy none", formats: ["jpeg"], step: cmd(["jpegtran", "-copy", "none", "-outfile", "{output}", "{input}"]) },
    ],
  },
  {
    id: "cwebp",
    name: "cwebp",
    probe: () => version("cwebp", ["-version"], /^([\d.]+)/m),
    operations: async () => [
      { id: "to-webp", label: "to WebP, -metadata all", formats: ["jpeg", "png"], step: cmd(["cwebp", "-quiet", "-metadata", "all", "{input}", "-o", "{output}"], "webp") },
    ],
  },
  {
    id: "exiftool",
    name: "ExifTool",
    probe: () => version("exiftool", ["-ver"], /^([\d.]+)/m),
    operations: async () => [
      { id: "edit-tag", label: "set one tag", formats: [...WITH_MP4, ...AUDIO], step: cmd(["exiftool", "-q", "-o", "{output}", "-Artist=ProvenancePath", "{input}"]) },
      { id: "strip-all", label: "-all=", formats: [...WITH_MP4, ...AUDIO], step: cmd(["exiftool", "-q", "-all=", "-o", "{output}", "{input}"]) },
    ],
  },
  {
    id: "lame",
    name: "LAME",
    probe: () => version("lame", ["--version"], /LAME \S+ version ([\d.]+)/),
    operations: async () => [{ id: "reencode", label: "--mp3input re-encode", formats: ["mp3"], step: cmd(["lame", "--quiet", "--mp3input", "-b", "96", "{input}", "{output}"]) }],
  },
  {
    id: "sox",
    name: "SoX",
    probe: () => version("sox", ["--version"], /SoX v([\d.]+)/),
    operations: async () => [
      { id: "rewrite", label: "read and write", formats: ["mp3", "wav", "flac"], step: cmd(["sox", "{input}", "{output}"]) },
      { id: "trim", label: "trim 0 1", formats: ["mp3", "wav", "flac"], step: cmd(["sox", "{input}", "{output}", "trim", "0", "1"]) },
    ],
  },
  {
    id: "id3v2",
    name: "id3v2",
    probe: () => version("id3v2", ["--version"], /id3v2 ([\d.]+)/),
    operations: async () => [{ id: "edit-tag", label: "-t (set title)", formats: ["mp3"], step: inPlace("id3v2 -t ProvenancePath") }],
  },
  {
    id: "eyed3",
    name: "eyeD3",
    probe: () => version("eyeD3", ["--version"], /^([\d.]+)/m),
    operations: async () => [{ id: "edit-tag", label: "--title", formats: ["mp3"], step: inPlace("eyeD3 -Q --title ProvenancePath") }],
  },
  {
    id: "mutagen",
    name: "Mutagen",
    probe: () => version("python3", ["-I", "-c", "import mutagen;print(mutagen.version_string)"], /^(\d[\w.]*)/m),
    operations: async () => [{ id: "edit-tag", label: "set the title", formats: ["mp3", "flac", "m4a"], step: inPlace(`python3 -I -c "${MUTAGEN_TITLE}"`) }],
  },
  {
    id: "mp3gain",
    name: "MP3Gain",
    probe: () => version("mp3gain", ["-v"], /version ([\d.]+)/),
    operations: async () => [
      { id: "apply", label: "-r (apply track gain)", formats: ["mp3"], step: inPlace("mp3gain -q -r -c") },
      { id: "analyse", label: "-s i (write gain tags only)", formats: ["mp3"], step: inPlace("mp3gain -q -s i") },
    ],
  },
  {
    id: "flac",
    name: "FLAC tools",
    probe: () => version("flac", ["--version"], /flac ([\d.]+)/),
    operations: async () => [
      { id: "edit-tag", label: "metaflac --set-tag", formats: ["flac"], step: inPlace("metaflac --set-tag=TITLE=ProvenancePath") },
      { id: "reencode", label: "flac -8 (re-encode)", formats: ["flac"], step: cmd(["flac", "-s", "-f", "-8", "{input}", "-o", "{output}"]) },
    ],
  },
  {
    id: "optipng",
    name: "OptiPNG",
    probe: () => version("optipng", ["-v"], /OptiPNG version ([\d.]+)/),
    operations: async () => [{ id: "optimize", label: "optimize (lossless)", formats: ["png"], step: cmd(["optipng", "-quiet", "-out", "{output}", "{input}"]) }],
  },
  {
    id: "avifenc",
    name: "avifenc (libavif)",
    probe: () => version("avifenc", ["--version"], /Version: ([\d.]+)/),
    operations: async () => [{ id: "to-avif", label: "to AVIF", formats: ["jpeg", "png"], step: cmd(["avifenc", "-q", "60", "{input}", "{output}"], "avif") }],
  },
  {
    id: "heif-enc",
    name: "heif-enc (libheif)",
    probe: () => version("heif-enc", ["--version"], /^([\d.]+)/m),
    operations: async () => [
      { id: "to-heic", label: "to HEIC", formats: ["jpeg", "png"], step: cmd(["heif-enc", "-q", "60", "{input}", "-o", "{output}"], "heic") },
      { id: "to-avif", label: "to AVIF", formats: ["jpeg", "png"], step: cmd(["heif-enc", "-A", "-q", "60", "{input}", "-o", "{output}"], "avif") },
    ],
  },
];

export function outcomeOf(c: CaseResult): Pick<CompatCell, "outcome" | "cause" | "verdict" | "detail"> {
  const step = c.steps[0];
  if (c.status === "error" || !step || step.error) return { outcome: "error", detail: (step?.error ?? c.error ?? "").slice(0, 200) };
  const cause = step.diagnosis?.cause;
  const base = { ...(cause ? { cause } : {}), ...(step.verdict ? { verdict: step.verdict } : {}) };
  switch (cause) {
    case "unchanged":
    case "preserved":
      return { outcome: "kept", ...base };
    case "stripped-container-only":
    case "stripped-lossless":
    case "stripped-and-reencoded":
    case "stripped-and-edited":
      return { outcome: "removed", ...base };
    case "carried-reencoded":
    case "carried-edited":
    case "carried-lossless":
    case "carried-container-rewritten":
    case "carried-modified":
      return { outcome: step.observation?.carrier.c2pa.unreadable ? "unreadable" : "broken", ...base };
    case "re-signed":
      return { outcome: "re-signed", ...base };
    case "replaced":
      return { outcome: "replaced", ...base };
    default:
      return { outcome: "other", ...base };
  }
}

export interface CompatOptions {
  /** Only these tool ids. */
  tools?: string[];
  formats?: FixtureFormat[];
  onTool?: (tool: CompatTool, version: string | undefined) => void;
}

export async function runCompat(options: CompatOptions = {}): Promise<CompatReport> {
  const dir = await mkdtemp(join(tmpdir(), "provenancepath-compat-"));
  try {
    await generateFixtures({ outDir: join(dir, "fixtures"), cases: ["captured", "large-manifest", "remote", "soft-binding"], formats: options.formats ?? KNOWN_FORMATS });
    const tools = COMPAT_TOOLS.filter((t) => !options.tools || options.tools.includes(t.id));
    const report: CompatReport = {
      schema: "provenancepath.compat/v1",
      generatedAt: new Date().toISOString(),
      platform: `${platform()} ${arch()}`,
      node: process.version,
      engine: "",
      tools: [],
      cells: [],
    };
    for (const tool of tools) {
      const v = await tool.probe();
      options.onTool?.(tool, v);
      report.tools.push({ id: tool.id, name: tool.name, ...(v ? { version: v } : {}), available: !!v });
      if (!v) continue;
      for (const op of await tool.operations()) {
        const formats = op.formats.filter((f) => !options.formats || options.formats.includes(f));
        if (!formats.length) continue;
        const loaded = parseConfig(
          {
            version: 1,
            inputs: [{ fixtures: "fixtures", formats }],
            pipelines: [{ name: `${tool.id}-${op.id}`, steps: [{ name: op.id, ...op.step }] }],
          },
          dir,
        );
        const r = await run(loaded);
        report.engine ||= `${r.engine.name} ${r.engine.version}`;
        for (const c of r.cases) {
          const sb = c.steps[0]?.softBinding;
          report.cells.push({
            tool: tool.id,
            operation: op.id,
            label: op.label,
            format: c.input.format,
            fixture: c.input.fixtureCase ?? c.input.id,
            ...outcomeOf(c),
            ...(sb ? { findable: { score: sb.score, matches: sb.matches, ...(sb.imageNote ? { imageNote: sb.imageNote } : {}), ...(sb.contentNote ? { contentNote: sb.contentNote } : {}) } } : {}),
          });
        }
      }
    }
    return report;
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}

const SYMBOL: Record<Outcome, string> = {
  kept: "✅ kept",
  removed: "➖ removed",
  broken: "⚠️ kept, now invalid",
  unreadable: "⚠️ kept, unreadable",
  "re-signed": "🔁 re-signed",
  replaced: "🔁 replaced",
  error: "❌ error",
  other: "other",
};

const PLAIN: Record<Outcome, string> = {
  kept: "kept",
  removed: "removed",
  broken: "KEPT BUT INVALID",
  unreadable: "KEPT BUT UNREADABLE",
  "re-signed": "re-signed",
  replaced: "replaced",
  error: "error",
  other: "other",
};

/** Words for a remote manifest, where what a tool keeps or removes is the link. */
const REMOTE_SYMBOL: Record<Outcome, string> = { ...SYMBOL, kept: "✅ link kept, valid", removed: "➖ link removed", broken: "⚠️ link kept, now invalid" };
const REMOTE_PLAIN: Record<Outcome, string> = { ...PLAIN, kept: "link kept", removed: "link removed", broken: "LINK KEPT BUT INVALID" };

const isRemote = (c: CompatCell) => c.fixture === "remote";
const isSoftBinding = (c: CompatCell) => c.fixture === "soft-binding";

/** Whether a lookup by fingerprint would still find the manifest, with the score. */
const findText = (c: CompatCell | undefined, plain = false): string =>
  !c
    ? "·"
    : c.outcome === "error" || !c.findable
      ? (plain ? "error" : "❌ error")
      : (c.findable.imageNote === "undecodable" || c.findable.contentNote === "undecodable") && !c.findable.matches
        ? `${plain ? "not decoded here" : "❔ not decoded here"} (${c.findable.score})`
        : c.findable.matches ? `${plain ? "found" : "🔎 found"} (${c.findable.score})` : `${plain ? "NOT FOUND" : "✖ not found"} (${c.findable.score})`;

function cellText(cells: CompatCell[], words: Record<Outcome, string> = SYMBOL): string {
  cells = cells.filter((c) => !isRemote(c) && !isSoftBinding(c));
  if (!cells.length) return "·";
  const small = cells.find((c) => c.fixture === "captured");
  const large = cells.find((c) => c.fixture === "large-manifest");
  if (small && large && small.outcome !== large.outcome) return `${words[small.outcome]}; > 64 KB store: ${words[large.outcome]}`;
  return words[(small ?? large ?? cells[0]!).outcome];
}

const COLUMN: Array<[FixtureFormat, string]> = [
  ["jpeg", "JPEG"],
  ["png", "PNG"],
  ["webp", "WebP"],
  ["avif", "AVIF"],
  ["mp4", "MP4"],
  ["mov", "MOV"],
  ["mp3", "MP3"],
  ["wav", "WAV"],
  ["flac", "FLAC"],
  ["m4a", "M4A"],
];
/** A column for every format that was measured; the three core image formats always, unless the run measured only video or audio. */
const columnsOf = (r: CompatReport) => {
  const measured = (f: FixtureFormat) => r.cells.some((c) => c.format === f);
  const images = r.cells.length === 0 || r.cells.some((c) => !(TIMED as MediaFormat[]).includes(c.format));
  return COLUMN.filter(([f]) => measured(f) || (images && (f === "jpeg" || f === "png" || f === "webp")));
};

export function renderCompatMarkdown(r: CompatReport): string {
  const columns = columnsOf(r);
  const formats = columns.map(([f]) => f);
  const name = new Map(r.tools.map((t) => [t.id, t]));
  const lines = [
    `| Tool | Operation | ${columns.map(([, h]) => h).join(" | ")} |`,
    `|---|---|${columns.map(() => "---|").join("")}`,
  ];
  const ops = [...new Map(r.cells.map((c) => [`${c.tool}/${c.operation}`, c])).values()];
  for (const op of ops) {
    const t = name.get(op.tool)!;
    const row = formats.map((f) => cellText(r.cells.filter((c) => c.tool === op.tool && c.operation === op.operation && c.format === f)));
    lines.push(`| ${t.name}${t.version && t.version !== "-" ? ` ${t.version}` : ""} | ${op.label.replaceAll("|", "\\|")} | ${row.join(" | ")} |`);
  }
  // The same operations on a file whose manifest is remote: the file holds only a link (XMP dcterms:provenance).
  const remote = r.cells.filter(isRemote);
  const remoteLines: string[] = [];
  if (remote.length) {
    const rc = columns.filter(([f]) => remote.some((c) => c.format === f));
    remoteLines.push(
      "",
      "With a remote manifest, where the file holds only a link to it (XMP `dcterms:provenance`):",
      "",
      `| Tool | Operation | ${rc.map(([, h]) => h).join(" | ")} |`,
      `|---|---|${rc.map(() => "---|").join("")}`,
    );
    for (const op of [...new Map(remote.map((c) => [`${c.tool}/${c.operation}`, c])).values()]) {
      const t = name.get(op.tool)!;
      const row = rc.map(([f]) => {
        const cell = remote.find((c) => c.tool === op.tool && c.operation === op.operation && c.format === f);
        return cell ? REMOTE_SYMBOL[cell.outcome] : "·";
      });
      remoteLines.push(`| ${t.name}${t.version && t.version !== "-" ? ` ${t.version}` : ""} | ${op.label.replaceAll("|", "\\|")} | ${row.join(" | ")} |`);
    }
  }
  // The same operations on a file whose manifest carries an ISCC soft binding: would a lookup by fingerprint find it again?
  const soft = r.cells.filter(isSoftBinding);
  const softLines: string[] = [];
  if (soft.length) {
    const sc = columns.filter(([f]) => soft.some((c) => c.format === f));
    softLines.push(
      "",
      "Found again by fingerprint: the same operations on a file whose manifest carries an ISCC soft binding (`io.iscc.v0`), scored against that binding (IEP-0020, threshold 80):",
      "",
      `| Tool | Operation | ${sc.map(([, h]) => h).join(" | ")} |`,
      `|---|---|${sc.map(() => "---|").join("")}`,
    );
    for (const op of [...new Map(soft.map((c) => [`${c.tool}/${c.operation}`, c])).values()]) {
      const t = name.get(op.tool)!;
      const row = sc.map(([f]) => findText(soft.find((c) => c.tool === op.tool && c.operation === op.operation && c.format === f)));
      softLines.push(`| ${t.name}${t.version && t.version !== "-" ? ` ${t.version}` : ""} | ${op.label.replaceAll("|", "\\|")} | ${row.join(" | ")} |`);
    }
    softLines.push(
      "",
      `🔎 a lookup by fingerprint would still find the manifest, even where the tool removed it · ✖ it would not${soft.some((c) => c.findable?.imageNote === "undecodable") ? " · ❔ this machine could not decode the output's image, so only its bytes were compared" : ""}${soft.some((c) => c.findable?.contentNote === "undecodable") ? " · ❔ this machine could not decode the output's audio or video (fpcalc or FFmpeg missing), so only its bytes were compared" : ""}. The score is out of 100.`,
    );
  }
  const missing = r.tools.filter((t) => !t.available).map((t) => t.name);
  return [
    `Measured ${r.generatedAt.slice(0, 10)} on ${r.platform}, Node ${r.node}, verified with ${r.engine}.`,
    "",
    ...lines,
    "",
    "✅ the credential still validates · ➖ it was removed · ⚠️ it is still there but fails validation or cannot be read, so the file looks tampered · · not applicable",
    ...remoteLines,
    ...(remote.length ? ["", "A remote manifest's hash covers the whole file, so a tool that keeps the link but changes anything leaves the file pointing at a manifest it no longer matches."] : []),
    ...softLines,
    ...(missing.length ? ["", `Not installed here: ${missing.join(", ")}.`] : []),
    "",
  ].join("\n");
}

export function renderCompatTerminal(r: CompatReport): string {
  const out: string[] = [];
  for (const t of r.tools) {
    out.push(`${t.name}${t.version === "-" ? "" : ` ${t.version ?? "(not installed)"}`}`);
    const ops = [...new Set(r.cells.filter((c) => c.tool === t.id).map((c) => c.operation))];
    for (const op of ops) {
      const cells = r.cells.filter((c) => c.tool === t.id && c.operation === op);
      const per = columnsOf(r).map(([f]) => f)
        .map((f) => [f, cellText(cells.filter((c) => c.format === f), PLAIN)] as const)
        .filter(([, s]) => s !== "·")
        .map(([f, s]) => `${f}: ${s}`);
      out.push(`  ${cells[0]!.label.padEnd(32)} ${per.join("  ")}`);
      const remote = cells.filter(isRemote);
      if (remote.length) out.push(`    remote manifest: ${remote.map((c) => `${c.format}: ${REMOTE_PLAIN[c.outcome]}`).join("  ")}`);
      const soft = cells.filter(isSoftBinding);
      if (soft.length) out.push(`    found by fingerprint: ${soft.map((c) => `${c.format}: ${findText(c, true)}`).join("  ")}`);
      const err = cells.find((c) => c.outcome === "error");
      if (err?.detail) out.push(`    error: ${err.detail}`);
      const causes = [...new Set(cells.filter((c) => c.outcome === "broken" || c.outcome === "unreadable").map((c) => c.cause))];
      if (causes.length) out.push(`    why: ${causes.join(", ")}`);
    }
  }
  return out.join("\n") + "\n";
}
