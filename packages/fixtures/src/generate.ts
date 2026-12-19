import { randomBytes } from "node:crypto";
import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import sharp from "sharp";
import type { Integrity, MediaFormat, Presence, Trust, Verdict } from "@provenancepath/core";
import { sha256Hex, sniffFormat } from "@provenancepath/core";
import { replaceBmffEssence, replaceWebpEssence, stripC2pa, tamperEssence, trimAudio } from "@provenancepath/forensics";
import { signCreated, signDerived, signDetached, type SourceType } from "./sign.js";
import { createTestCa, type TestCa } from "./testCa.js";
import { createRequire } from "node:module";
import { type WatermarkTool, WatermarkError, fingerprint, isccSoftBindingAssertion, watermarkSoftBindingAssertion } from "@provenancepath/softbinding";

const VERSION = (createRequire(import.meta.url)("../package.json") as { version: string }).version;

export type FixtureFormat = "jpeg" | "png" | "webp" | "avif" | "mp4" | "mov" | "mp3" | "wav" | "flac" | "m4a";
/** The video fixture formats. */
export type VideoFixtureFormat = "mp4" | "mov";
export const VIDEO_FORMATS: FixtureFormat[] = ["mp4", "mov"];
const isVideo = (f: FixtureFormat): f is VideoFixtureFormat => VIDEO_FORMATS.includes(f);
/** The audio fixture formats. */
export type AudioFixtureFormat = "mp3" | "wav" | "flac" | "m4a";
export const AUDIO_FORMATS: FixtureFormat[] = ["mp3", "wav", "flac", "m4a"];
const isAudio = (f: FixtureFormat): f is AudioFixtureFormat => AUDIO_FORMATS.includes(f);
type ImageFixtureFormat = Exclude<FixtureFormat, VideoFixtureFormat | AudioFixtureFormat>;

export type FixtureCase =
  | "unsigned"
  | "ai-generated"
  | "ai-edited"
  | "captured"
  | "untrusted-signer"
  | "tampered"
  | "stripped"
  | "derived"
  | "large-manifest"
  | "remote"
  | "sidecar"
  | "fragmented"
  | "soft-binding"
  | "watermark";

export const ALL_CASES: FixtureCase[] = [
  "unsigned",
  "ai-generated",
  "ai-edited",
  "captured",
  "untrusted-signer",
  "tampered",
  "stripped",
  "derived",
  "large-manifest",
];
/** Cases made only for video: fragmented is MP4 only. */
export const VIDEO_CASES: FixtureCase[] = ["fragmented"];
/**
 * Cases whose manifest is kept outside the file: a remote manifest the file
 * links to, and a sidecar next to it. Made only when asked for, because a
 * platform has to choose to store credentials that way.
 */
export const DETACHED_CASES: FixtureCase[] = ["remote", "sidecar"];
/**
 * Cases that carry a soft binding: an ISCC fingerprint (io.iscc.v0) of the
 * content in a c2pa.soft-binding assertion, so the manifest can be found again
 * after a pipeline strips it. Images only, made only when asked for.
 */
export const SOFT_BINDING_CASES: FixtureCase[] = ["soft-binding"];
/**
 * Cases that carry an invisible watermark, embedded by an outside encoder
 * (GenerateOptions.watermark, such as TrustMark) before signing, and recorded
 * in a c2pa.soft-binding assertion. Images only, made only when asked for and
 * only with an encoder.
 */
export const WATERMARK_CASES: FixtureCase[] = ["watermark"];
/** The cases made when none are named. */
export const DEFAULT_CASES: FixtureCase[] = [...ALL_CASES, ...VIDEO_CASES];
/** Every case fixtures can be made in. */
export const KNOWN_CASES: FixtureCase[] = [...ALL_CASES, ...VIDEO_CASES, ...DETACHED_CASES, ...SOFT_BINDING_CASES, ...WATERMARK_CASES];
/** The image formats, made by default. */
export const ALL_FORMATS: FixtureFormat[] = ["jpeg", "png", "webp", "avif"];
/** Every format fixtures can be made in. Video (MP4 and QuickTime MOV) and audio (MP3, WAV, FLAC and M4A) are made only when asked for. */
export const KNOWN_FORMATS: FixtureFormat[] = [...ALL_FORMATS, ...VIDEO_FORMATS, ...AUDIO_FORMATS];

export interface FixtureExpectation {
  presence: Presence;
  integrity: Integrity;
  trust: Trust;
  /** Verdict when the file is checked on its own (no pipeline history). */
  verdict: Verdict;
}

export interface FixtureRecord {
  id: string;
  format: FixtureFormat;
  case: FixtureCase;
  file: string;
  sha256: string;
  size: number;
  sourceType?: SourceType;
  /** For derived fixtures: the fixture id of the parent. */
  parent?: string;
  /** For a manifest kept outside the file: the manifest's path, relative to the index. */
  manifest?: string;
  /** For a remote manifest: the URL the file links to. */
  remoteUrl?: string;
  /** For a soft-binding fixture: the binding its manifest carries (value in base64). */
  softBinding?: { alg: string; value: string };
  description: string;
  expected: FixtureExpectation;
}

export interface FixtureIndex {
  schema: "provenancepath.fixtures/v1";
  generatedAt: string;
  generator: { name: string; version: string };
  /** Path (relative to the index) of the PEM file to use as the trust policy. */
  trustAnchors: string;
  /** Test signer that chains to trustAnchors, for pipelines that re-sign (paths relative to the index). TEST ONLY. */
  testSigner?: { chain: string; key: string };
  /** URL prefixes of the remote fixtures' manifests, mapped to the folder that holds them (relative to the index). */
  remoteManifests?: Record<string, string>;
  warning: string;
  fixtures: FixtureRecord[];
  /** Cases that were asked for but not made, and why (such as a watermark case with no encoder). */
  skipped?: Array<{ case: FixtureCase; format?: FixtureFormat; reason: string }>;
}

export interface GenerateOptions {
  outDir: string;
  formats?: FixtureFormat[];
  cases?: FixtureCase[];
  /** Changes the synthetic image content. Same seed, same pixels. */
  seed?: number;
  width?: number;
  height?: number;
  /** Supply your own CAs (e.g. to reuse them across runs). Created fresh otherwise. */
  trustedCa?: TestCa;
  untrustedCa?: TestCa;
  /** The watermark encoder for the watermark case. Without one, that case is skipped with a reason. */
  watermark?: WatermarkTool;
}

const EXT: Record<FixtureFormat, string> = { jpeg: "jpg", png: "png", webp: "webp", avif: "avif", mp4: "mp4", mov: "mov", mp3: "mp3", wav: "wav", flac: "flac", m4a: "m4a" };

/**
 * Where the remote fixtures say their manifests live. The .example name is
 * reserved and never resolves, so nothing is fetched by accident: runs read
 * the manifests from the fixture folder instead (index.remoteManifests). Each
 * set of fixtures gets its own folder under it, so two fixture folders used in
 * one run never answer for each other's links.
 */
export const REMOTE_MANIFEST_BASE = "https://manifests.provenancepath.example/";

const WARNING =
  "These files are signed with throwaway TEST certificates generated by ProvenancePath. " +
  "They prove nothing about real content and must never be trusted outside a test trust policy.";

/**
 * The unsigned MP4 every video fixture starts from: two seconds of a test
 * pattern and a tone, 160x120 at 15 fps, H.264 with a keyframe every 10 frames
 * and AAC audio. Made once with ffmpeg (see assets/README.md) and kept in the
 * package, so making fixtures needs no video encoder. Seed and size don't apply.
 */
export async function baseVideo(format: VideoFixtureFormat = "mp4", fragmented = false): Promise<Buffer> {
  const name = format === "mov" ? "base.mov" : fragmented ? "base-fragmented.mp4" : "base.mp4";
  return readFile(new URL(`../assets/${name}`, import.meta.url));
}

/**
 * The unsigned audio every audio fixture starts from: two seconds of a 440 Hz
 * tone, joined by a 660 Hz tone after one second. MP3, FLAC and M4A are made
 * once with ffmpeg (see assets/README.md) and kept in the package; WAV is
 * written here, and its seed changes the pitch.
 */
export async function baseAudio(format: AudioFixtureFormat, seed = 1): Promise<Buffer> {
  if (format === "wav") return syntheticWav(seed);
  return readFile(new URL(`../assets/base.${format}`, import.meta.url));
}

/** Two seconds of 16-bit mono PCM at 16 kHz in a plain RIFF WAVE file. */
export function syntheticWav(seed = 1, seconds = 2, rate = 16000): Buffer {
  const n = seconds * rate;
  const out = Buffer.alloc(44 + n * 2);
  out.write("RIFF", 0, "latin1");
  out.writeUInt32LE(36 + n * 2, 4);
  out.write("WAVEfmt ", 8, "latin1");
  out.writeUInt32LE(16, 16);
  out.writeUInt16LE(1, 20); // PCM
  out.writeUInt16LE(1, 22); // mono
  out.writeUInt32LE(rate, 24);
  out.writeUInt32LE(rate * 2, 28);
  out.writeUInt16LE(2, 32);
  out.writeUInt16LE(16, 34);
  out.write("data", 36, "latin1");
  out.writeUInt32LE(n * 2, 40);
  const f = 440 + ((seed - 1) % 12) * 20;
  for (let i = 0; i < n; i++) {
    const t = i / rate;
    const v = 0.4 * Math.sin(2 * Math.PI * f * t) + (t > 1 ? 0.2 * Math.sin(2 * Math.PI * f * 1.5 * t) : 0);
    out.writeInt16LE(Math.round(v * 32767), 44 + i * 2);
  }
  return out;
}

/** Deterministic synthetic image: smooth gradients plus a seeded pattern, so encoders have real work to do. */
export async function syntheticImage(format: ImageFixtureFormat, seed = 1, width = 320, height = 240): Promise<Buffer> {
  const raw = Buffer.alloc(width * height * 3);
  let s = (seed * 2654435761) >>> 0;
  const rnd = () => {
    s ^= s << 13;
    s ^= s >>> 17;
    s ^= s << 5;
    return (s >>> 0) / 0xffffffff;
  };
  const cx = rnd() * width;
  const cy = rnd() * height;
  for (let y = 0; y < height; y++) {
    for (let x = 0; x < width; x++) {
      const i = (y * width + x) * 3;
      const d = Math.hypot(x - cx, y - cy);
      raw[i] = (x * 255) / width;
      raw[i + 1] = (y * 255) / height;
      raw[i + 2] = 128 + 127 * Math.sin(d / 9 + seed);
    }
  }
  const img = sharp(raw, { raw: { width, height, channels: 3 } });
  switch (format) {
    case "jpeg":
      return img.jpeg({ quality: 90 }).toBuffer();
    case "png":
      return img.png().toBuffer();
    case "webp":
      return img.webp({ quality: 85 }).toBuffer();
    case "avif":
      return img.avif({ quality: 60, effort: 2 }).toBuffer();
  }
}

async function resize(bytes: Uint8Array, format: ImageFixtureFormat): Promise<Buffer> {
  const img = sharp(bytes).resize({ width: 160 });
  switch (format) {
    case "jpeg":
      return img.jpeg({ quality: 85 }).toBuffer();
    case "png":
      return img.png().toBuffer();
    case "webp":
      return img.webp({ quality: 80 }).toBuffer();
    case "avif":
      return img.avif({ quality: 50, effort: 2 }).toBuffer();
  }
}

/** A large but deterministic assertion, so the store exceeds one 64 KiB JPEG APP11 segment. */
function bulkAssertion(kib: number) {
  const words = ["provenance", "pipeline", "credential", "fixture", "segment", "manifest", "ingredient", "binding"];
  const parts: string[] = [];
  let n = 0;
  while (parts.join(" ").length < kib * 1024) parts.push(`${words[n % words.length]}-${n++}`);
  return { label: "org.provenancepath.fixture.bulk", data: { note: "Padding to force a multi-segment store.", text: parts.join(" ") } };
}

const EXPECT = {
  verified: { presence: "embedded", integrity: "valid", trust: "trusted", verdict: "verified" },
  remote: { presence: "remote", integrity: "valid", trust: "trusted", verdict: "verified" },
  untrusted: { presence: "embedded", integrity: "valid", trust: "untrusted", verdict: "untrusted" },
  broken: { presence: "embedded", integrity: "invalid", trust: "not-applicable", verdict: "broken" },
  missing: { presence: "none", integrity: "not-applicable", trust: "not-applicable", verdict: "missing" },
} satisfies Record<string, FixtureExpectation>;

/**
 * Generate a fixture matrix with a fresh test CA. Writes the files, the trust
 * anchor PEM, an index.json describing every fixture and its expected result,
 * and a README with the warning that these are test credentials.
 */
export async function generateFixtures(options: GenerateOptions): Promise<FixtureIndex> {
  const formats = options.formats ?? ALL_FORMATS;
  const cases = new Set(options.cases ?? DEFAULT_CASES);
  const remoteBase = `${REMOTE_MANIFEST_BASE}${randomBytes(6).toString("hex")}/`;
  const seed = options.seed ?? 1;
  const trustedCa = options.trustedCa ?? (await createTestCa("ProvenancePath Test Root CA"));
  const untrustedCa = options.untrustedCa ?? (await createTestCa("ProvenancePath Untrusted Test CA"));
  const signer = await trustedCa.issueSigner("ProvenancePath Test Signer");
  await mkdir(join(options.outDir, "trust"), { recursive: true });
  await writeFile(join(options.outDir, "trust", "test-signer-chain.pem"), signer.certChainPem);
  await writeFile(join(options.outDir, "trust", "test-signer-key.pem"), signer.privateKeyPem, { mode: 0o600 });
  const stranger = await untrustedCa.issueSigner("ProvenancePath Untrusted Signer");

  await mkdir(join(options.outDir, "trust"), { recursive: true });
  await writeFile(join(options.outDir, "trust", "anchors.pem"), trustedCa.certPem);

  const records: FixtureRecord[] = [];
  const skipped: NonNullable<FixtureIndex["skipped"]> = [];
  if (cases.has("watermark") && !options.watermark?.canEncode) {
    skipped.push({ case: "watermark", reason: "no watermark encoder is configured (--watermark-encoder, or watermark.encode in a config)" });
  }
  const write = async (rec: Omit<FixtureRecord, "file" | "sha256" | "size" | "id">, bytes: Uint8Array, manifest?: { path: string; bytes: Uint8Array }) => {
    const id = `${rec.format}-${rec.case}`;
    const file = join(rec.format, `${rec.case}.${EXT[rec.format]}`);
    await mkdir(join(options.outDir, rec.format), { recursive: true });
    await writeFile(join(options.outDir, file), bytes);
    if (manifest) {
      await mkdir(join(options.outDir, manifest.path, ".."), { recursive: true });
      await writeFile(join(options.outDir, manifest.path), manifest.bytes);
    }
    records.push({ id, file, sha256: sha256Hex(bytes), size: bytes.length, ...rec, ...(manifest ? { manifest: manifest.path } : {}) });
  };

  for (const format of formats) {
    const base = isVideo(format) ? await baseVideo(format) : isAudio(format) ? await baseAudio(format, seed) : await syntheticImage(format, seed, options.width, options.height);
    const captured = await signCreated(base, { signer, sourceType: "captured", title: `captured.${EXT[format]}` });
    const aiGenerated = await signCreated(base, { signer, sourceType: "ai-generated", title: `ai-generated.${EXT[format]}` });

    if (cases.has("unsigned"))
      await write({ format, case: "unsigned", description: "Never signed.", expected: EXPECT.missing }, base);
    if (cases.has("captured"))
      await write(
        { format, case: "captured", sourceType: "captured", description: "Signed by the trusted test CA as a device capture.", expected: EXPECT.verified },
        captured,
      );
    if (cases.has("ai-generated"))
      await write(
        { format, case: "ai-generated", sourceType: "ai-generated", description: "Signed by the trusted test CA as generated by a trained model.", expected: EXPECT.verified },
        aiGenerated,
      );
    if (cases.has("ai-edited")) {
      const bytes = await signCreated(base, { signer, sourceType: "ai-edited", title: `ai-edited.${EXT[format]}` });
      await write(
        { format, case: "ai-edited", sourceType: "ai-edited", description: "Signed by the trusted test CA as a composite that includes AI-generated elements.", expected: EXPECT.verified },
        bytes,
      );
    }
    if (cases.has("untrusted-signer")) {
      const bytes = await signCreated(base, { signer: stranger, sourceType: "captured", title: `untrusted.${EXT[format]}` });
      await write(
        { format, case: "untrusted-signer", sourceType: "captured", description: "Validly signed, but by a CA that is not in the trust policy.", expected: EXPECT.untrusted },
        bytes,
      );
    }
    if (cases.has("tampered"))
      await write(
        {
          format,
          case: "tampered",
          sourceType: "captured",
          description: `The captured fixture with its coded ${isVideo(format) ? "video" : isAudio(format) ? "audio" : "image data"} changed after signing. It still decodes, so pipelines can process it${format === "flac" ? " (FFmpeg decodes it quietly; the reference `flac` decoder reports the damaged frame)" : ""}.`,
          expected: EXPECT.broken,
        },
        // A flipped bit in a lossy WebP or AV1 bitstream usually makes it undecodable, so swap in another encode of the same size instead.
        isVideo(format) || isAudio(format)
          ? tamperEssence(captured)
          : format === "webp"
          ? replaceWebpEssence(captured, await syntheticImage(format, seed + 1000, options.width, options.height))
          : format === "avif"
            ? replaceBmffEssence(captured, await syntheticImage(format, seed + 1000, options.width, options.height))
            : tamperEssence(captured),
      );
    if (cases.has("stripped"))
      await write(
        { format, case: "stripped", description: "The captured fixture with its C2PA carrier removed and nothing else changed.", expected: EXPECT.missing },
        stripC2pa(captured),
      );
    // MP3 and WAV are cut to their first half without re-encoding, frame by frame or sample by sample.
    if (cases.has("derived") && (format === "mp3" || format === "wav")) {
      const bytes = await signDerived(trimAudio(stripC2pa(aiGenerated), 0.5), aiGenerated, {
        signer,
        title: `derived.${EXT[format]}`,
        parentTitle: `ai-generated.${EXT[format]}`,
        actions: ["c2pa.edited"],
      });
      await write(
        {
          format,
          case: "derived",
          parent: `${format}-ai-generated`,
          description: "The AI-generated fixture cut to its first second without re-encoding and re-signed with the original as its parent ingredient.",
          expected: EXPECT.verified,
        },
        bytes,
      );
    }
    // A derived video, FLAC or M4A needs an encoder to make the new copy, so those formats have no derived fixture.
    if (cases.has("derived") && !isVideo(format) && !isAudio(format)) {
      const small = await resize(stripC2pa(aiGenerated), format);
      const bytes = await signDerived(small, aiGenerated, {
        signer,
        title: `derived.${EXT[format]}`,
        parentTitle: `ai-generated.${EXT[format]}`,
        actions: ["c2pa.resized"],
      });
      await write(
        {
          format,
          case: "derived",
          parent: `${format}-ai-generated`,
          description: "The AI-generated fixture resized to half width and re-signed with the original as its parent ingredient.",
          expected: EXPECT.verified,
        },
        bytes,
      );
    }
    if (cases.has("remote")) {
      const url = `${remoteBase}${format}/remote.c2pa`;
      const { asset, manifest } = await signDetached(base, { signer, sourceType: "captured", title: `remote.${EXT[format]}`, url });
      await write(
        {
          format,
          case: "remote",
          sourceType: "captured",
          remoteUrl: url,
          description: `Signed by the trusted test CA with the manifest kept out of the file: the file links to it (XMP dcterms:provenance), and the manifest is in manifests/${format}/remote.c2pa, which index.remoteManifests maps the link to.`,
          expected: EXPECT.remote,
        },
        asset,
        { path: join("manifests", format, "remote.c2pa"), bytes: manifest },
      );
    }
    if (cases.has("sidecar")) {
      const { asset, manifest } = await signDetached(base, { signer, sourceType: "captured", title: `sidecar.${EXT[format]}` });
      await write(
        {
          format,
          case: "sidecar",
          sourceType: "captured",
          description: "Signed by the trusted test CA as a sidecar: the file is unchanged and its manifest is sidecar.c2pa next to it. Nothing in the file points to the manifest.",
          expected: EXPECT.remote,
        },
        asset,
        { path: join(format, "sidecar.c2pa"), bytes: manifest },
      );
    }
    if (cases.has("soft-binding") && !isVideo(format) && !isAudio(format)) {
      // The fingerprint is of the file as it is before signing, as a signing tool computes it (IEP-0020).
      const fp = await fingerprint(base, format);
      const bytes = await signCreated(base, {
        signer,
        sourceType: "captured",
        title: `soft-binding.${EXT[format]}`,
        extraAssertions: [isccSoftBindingAssertion(fp, { name: "provenancepath-fixtures", version: VERSION })],
      });
      await write(
        {
          format,
          case: "soft-binding",
          sourceType: "captured",
          softBinding: { alg: "io.iscc.v0", value: fp.base64 },
          description: "Signed by the trusted test CA with an ISCC soft binding (io.iscc.v0) of the image, so the manifest can be found again by fingerprint if a pipeline strips it.",
          expected: EXPECT.verified,
        },
        bytes,
      );
    }
    if (cases.has("watermark") && options.watermark?.canEncode && !isVideo(format) && !isAudio(format)) {
      // The encoder marks the unsigned image; the signature then covers the marked pixels and records the mark.
      const tmp = await mkdtemp(join(tmpdir(), "provenancepath-wm-"));
      let marked: Uint8Array;
      let mark: { alg: string; value: string };
      try {
        await writeFile(join(tmp, `input.${EXT[format]}`), base);
        mark = await options.watermark.encodeFile(join(tmp, `input.${EXT[format]}`), join(tmp, `output.${EXT[format]}`));
        marked = new Uint8Array(await readFile(join(tmp, `output.${EXT[format]}`)).catch(() => {
          throw new WatermarkError(`the watermark encoder did not write its output for ${format}`);
        }));
      } finally {
        await rm(tmp, { recursive: true, force: true });
      }
      if (sniffFormat(marked) !== format) {
        skipped.push({ case: "watermark", format, reason: `the watermark encoder wrote ${sniffFormat(marked)}, not ${format}` });
      } else {
        const bytes = await signCreated(marked, {
          signer,
          sourceType: "captured",
          title: `watermark.${EXT[format]}`,
          extraAssertions: [watermarkSoftBindingAssertion(mark)],
        });
        await write(
          {
            format,
            case: "watermark",
            sourceType: "captured",
            softBinding: { alg: mark.alg, value: mark.value },
            description: `Watermarked by the configured encoder (${mark.alg}) and signed by the trusted test CA, with the watermark recorded as a soft binding, so the manifest can be found again by decoding it if a pipeline strips it.`,
            expected: EXPECT.verified,
          },
          bytes,
        );
      }
    }
    if (cases.has("large-manifest")) {
      const bytes = await signCreated(base, { signer, sourceType: "captured", title: `large.${EXT[format]}`, extraAssertions: [bulkAssertion(160)] });
      await write(
        {
          format,
          case: "large-manifest",
          sourceType: "captured",
          description: "A store larger than 64 KiB; in JPEG it must span several APP11 segments.",
          expected: EXPECT.verified,
        },
        bytes,
      );
    }
  }

  // Fragmented MP4 is what streaming packagers start from: the movie box holds no samples, and each fragment (moof + mdat) carries its own.
  if (cases.has("fragmented") && formats.includes("mp4")) {
    const bytes = await signCreated(await baseVideo("mp4", true), { signer, sourceType: "captured", title: "fragmented.mp4" });
    await write(
      {
        format: "mp4",
        case: "fragmented",
        sourceType: "captured",
        description: "A fragmented MP4 (an empty movie box, then movie fragments) signed by the trusted test CA as one file.",
        expected: EXPECT.verified,
      },
      bytes,
    );
  }

  const index: FixtureIndex = {
    schema: "provenancepath.fixtures/v1",
    generatedAt: new Date().toISOString(),
    generator: { name: "@provenancepath/fixtures", version: VERSION },
    trustAnchors: "trust/anchors.pem",
    testSigner: { chain: "trust/test-signer-chain.pem", key: "trust/test-signer-key.pem" },
    ...(records.some((r) => r.case === "remote") ? { remoteManifests: { [remoteBase]: "manifests" } } : {}),
    warning: WARNING,
    fixtures: records,
    ...(skipped.length ? { skipped } : {}),
  };
  await writeFile(join(options.outDir, "index.json"), JSON.stringify(index, null, 2) + "\n");
  await writeFile(
    join(options.outDir, "README.md"),
    `# ProvenancePath test fixtures\n\n${WARNING}\n\nUse \`trust/anchors.pem\` as the trust anchor when verifying. \`index.json\` lists every file with its expected result. \`trust/test-signer-*.pem\` is a throwaway test key for pipelines that re-sign; never use it for real content.\n${
      records.some((r) => r.case === "remote" || r.case === "sidecar")
        ? `\nThe \`remote\` files hold only a link to their manifest, under ${remoteBase}, which does not exist: the manifests are in \`manifests/\`, and \`index.json\` maps the address to that folder (\`--remote-dir ${remoteBase}=manifests\` on the command line). The \`sidecar\` files have no link; their manifest is the \`.c2pa\` file next to them.\n`
        : ""
    }`,
  );
  return index;
}
