import { execFileSync, spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { sniffFormat } from "@provenancepath/core";
import {
  ContentSubType,
  DEFAULT_THRESHOLD,
  MainType,
  compareSeqs,
  ffmpegBinary,
  fingerprint,
  fpcalcBinary,
  matchIscc,
  readMp7Signature,
  simhash,
  softBindingCheck,
  softHashAudio,
  softHashVideo,
  unitFromString,
  unitToString,
  wtaHash,
  type IsccUnit,
} from "../src/index.js";

const dir = new URL("./vectors/", import.meta.url);
const vectors = JSON.parse(readFileSync(new URL("iscc-vectors.json", dir), "utf8"));
const av = JSON.parse(readFileSync(new URL("av/iscc-av-vectors.json", dir), "utf8"));
const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
const unit = (subType: number, bits: number, body: Uint8Array) => unitToString({ mainType: MainType.CONTENT, subType, version: 0, bits, body });

/** Same generator as lcg_bytes in scripts/iscc-vectors.py. */
function lcgBytes(seed: number, n: number): Uint8Array {
  const out = new Uint8Array(n);
  let x = BigInt(seed);
  for (let i = 0; i < n; i++) {
    x = (x * 1103515245n + 12345n) % 2n ** 31n;
    out[i] = Number(x >> 23n);
  }
  return out;
}

/** Same as lcg_int32 in scripts/iscc-vectors.py. */
function lcgInt32(seed: number, n: number): number[] {
  const raw = lcgBytes(seed, 4 * n);
  const view = new DataView(raw.buffer);
  return Array.from({ length: n }, (_, i) => view.getInt32(4 * i));
}

describe("Audio-Code and Video-Code hashes (iscc-core)", () => {
  it("Audio-Code conformance vectors", () => {
    for (const [name, t] of Object.entries<any>(vectors.conformance.gen_audio_code_v0)) {
      const [cv, bits] = t.inputs;
      expect(unit(ContentSubType.AUDIO, bits, softHashAudio(cv, bits)), name).toBe(t.outputs.iscc);
    }
  });

  it("Video-Code conformance vectors", () => {
    for (const [name, t] of Object.entries<any>(vectors.conformance.gen_video_code_v0)) {
      const [frames, bits] = t.inputs;
      expect(unit(ContentSubType.VIDEO, bits, softHashVideo(frames, bits)), name).toBe(t.outputs.iscc);
    }
  });

  it("simhash matches alg_simhash, ties included", () => {
    for (const v of vectors.simhash) {
      const raw = lcgBytes(v.seed, v.count * v.size);
      const digests = Array.from({ length: v.count }, (_, i) => raw.subarray(i * v.size, (i + 1) * v.size));
      expect(hex(simhash(digests)), `seed ${v.seed}`).toBe(v.simhash);
    }
  });

  it("the Audio-Code hash matches soft_hash_audio_v0 for short, uneven and long vectors", () => {
    for (const v of vectors.audio) {
      const cv = lcgInt32(v.seed, v.length);
      for (const bits of [64, 128, 256]) expect(hex(softHashAudio(cv, bits)), `length ${v.length}, ${bits} bits`).toBe(v[`hash${bits}`]);
    }
  });

  it("the WTA hash matches alg_wtahash, ties going to the first value", () => {
    for (const v of vectors.wtahash) {
      const vec = Array.from(lcgBytes(v.seed, 380), (b) => b % v.mod);
      expect(hex(wtaHash(vec, 64))).toBe(v.hash64);
      expect(hex(wtaHash(vec, 256))).toBe(v.hash256);
    }
  });

  it("the Video-Code hash matches soft_hash_video_v0, repeated frames counting once", () => {
    for (const v of vectors.video) {
      const frames: number[][] = [];
      for (let i = 0; i < v.frames; i++) {
        const f = Array.from(lcgBytes(v.seed * 100 + i, 380), (b) => b % 3);
        for (let r = 0; r < v.repeat; r++) frames.push(f);
      }
      expect(hex(softHashVideo(frames, 64))).toBe(v.hash64);
      expect(hex(softHashVideo(frames, 256))).toBe(v.hash256);
    }
  });

  it("rejects what iscc-core cannot hash", () => {
    expect(() => softHashVideo([])).toThrow(/at least one frame/);
    expect(() => softHashAudio([2 ** 31])).toThrow(/signed 32-bit/);
    expect(() => softHashAudio([1], 32)).toThrow(/multiple of 32/);
  });
});

describe("features extracted by iscc-sdk", () => {
  for (const f of av.files) {
    it(`${f.file}: the stored ${f.kind === "audio" ? "Chromaprint vector" : "MPEG-7 signature"} gives iscc-sdk's code`, () => {
      if (f.kind === "audio") expect(unit(ContentSubType.AUDIO, 256, softHashAudio(f.chromaprint))).toBe(f.iscc);
      else {
        const frames = readMp7Signature(Buffer.from(f.mp7sig, "base64"));
        expect(frames).toHaveLength(f.frames);
        expect(frames.every((fr) => fr.vector.length === 380 && fr.vector.every((v) => v <= 2))).toBe(true);
        expect(frames[1]!.elapsed).toBeCloseTo(0.2, 3);
        expect(unit(ContentSubType.VIDEO, 256, softHashVideo(frames.map((fr) => fr.vector)))).toBe(f.iscc);
      }
    });
  }

  it("a truncated signature is an error, not a shorter list", () => {
    const sig = Buffer.from(av.files.find((f: any) => f.kind === "video").mp7sig, "base64");
    expect(() => readMp7Signature(sig.subarray(0, sig.length - 40))).toThrow(/ends early/);
  });
});

describe("matching audio and video units", () => {
  const u = (mainType: number, subType: number, fill: number): IsccUnit => ({ mainType, subType, version: 0, bits: 256, body: new Uint8Array(32).fill(fill) });

  it("pairs Audio-Codes with Audio-Codes and Video-Codes with Video-Codes only", () => {
    const audio = u(MainType.CONTENT, ContentSubType.AUDIO, 0x0f);
    const video = u(MainType.CONTENT, ContentSubType.VIDEO, 0x0f);
    const cmp = compareSeqs([audio, u(MainType.DATA, 0, 0)], [video, u(MainType.DATA, 0, 0xff)]);
    expect(cmp.pairs.map((p) => p.subType)).toEqual([0]);
    expect(cmp.score).toBe(0);
    const same = compareSeqs([audio], [{ ...audio, body: audio.body.map((b, i) => (i === 0 ? b ^ 1 : b)) }]);
    expect(same).toMatchObject({ score: 99, pairs: [{ subType: ContentSubType.AUDIO, differingBits: 1 }] });
  });

  it("does not treat a sparse Audio-Code or Video-Code as a featureless image", () => {
    const sparse = u(MainType.CONTENT, ContentSubType.VIDEO, 0);
    expect(compareSeqs([sparse], [sparse]).pairs).toHaveLength(1);
  });
});

describe("fingerprint without the tools", () => {
  const bytes = readFileSync(new URL("av/video.mp4", dir));

  it("leaves the Video-Code out, says why and still gives the Data-Code and Instance-Code", async () => {
    const fp = await fingerprint(bytes, "mp4", { env: { PROVENANCEPATH_FFMPEG: join(tmpdir(), "no-such-ffmpeg") } });
    expect(fp.units.map((x) => x.mainType)).toEqual([MainType.DATA, MainType.INSTANCE]);
    expect(fp.contentNote).toBe("undecodable");
    expect(fp.contentDetail).toMatch(/command not found/);
    expect(fp.imageNote).toBeUndefined();
    expect(softBindingCheck(fp.seq, fp)).toMatchObject({ score: 100, contentNote: "undecodable" });
  });

  it("runs no tool for an image or with skipMedia", async () => {
    const env = { PROVENANCEPATH_FFMPEG: join(tmpdir(), "no-such-ffmpeg"), PROVENANCEPATH_FPCALC: join(tmpdir(), "no-such-fpcalc") };
    const fp = await fingerprint(bytes, "mp4", { env, skipMedia: true });
    expect(fp.contentNote).toBeUndefined();
    expect(fp.units).toHaveLength(2);
  });
});

const has = (bin: string, args: string[]) => spawnSync(bin, args).error === undefined;
const hasFpcalc = has(fpcalcBinary(), ["-version"]);
const hasSignature = has(ffmpegBinary(), ["-version"]) && /\bsignature\b/.test(spawnSync(ffmpegBinary(), ["-hide_banner", "-filters"]).stdout?.toString() ?? "");
const firstLine = (bin: string, args: string[]) => {
  try {
    return execFileSync(bin, args, { encoding: "utf8" }).split("\n")[0]!.trim();
  } catch {
    return "";
  }
};
/** The vectors are exact only with the tool versions that made them; others may decode a little differently. */
const sameTools = firstLine(ffmpegBinary(), ["-version"]) === av.tools.ffmpeg && firstLine(fpcalcBinary(), ["-version"]) === av.tools.fpcalc;

describe("fingerprint with fpcalc and FFmpeg", () => {
  for (const f of av.files) {
    const ok = f.kind === "audio" ? hasFpcalc && (f.file.endsWith(".mp4") ? hasSignature : true) : hasSignature;
    it.skipIf(!ok)(`${f.file} gives iscc-sdk's ${f.kind === "audio" ? "Audio" : "Video"}-Code${sameTools ? " bit for bit" : " (other tool versions: close)"}`, async () => {
      const bytes = new Uint8Array(readFileSync(new URL(`av/${f.file}`, dir)));
      const fp = await fingerprint(bytes, sniffFormat(bytes));
      expect(fp.contentNote).toBeUndefined();
      expect(fp.units).toHaveLength(3);
      if (sameTools) expect(fp.codes[0]).toBe(f.iscc);
      else expect(compareSeqs([unitFromString(f.iscc)], [fp.units[0]!]).score).toBeGreaterThanOrEqual(DEFAULT_THRESHOLD);
    });
  }
});

describe("tool failures", () => {
  it.skipIf(!hasSignature)("reads video when TMPDIR is a relative path", async () => {
    const bytes = new Uint8Array(readFileSync(new URL("av/video.mp4", dir)));
    const saved = process.env.TMPDIR;
    const rel = mkdtempSync("pp-reltmp-");
    process.env.TMPDIR = rel;
    try {
      const fp = await fingerprint(bytes, "mp4");
      expect(fp.contentNote).toBeUndefined();
      expect(fp.units[0]!.subType).toBe(ContentSubType.VIDEO);
    } finally {
      if (saved === undefined) delete process.env.TMPDIR;
      else process.env.TMPDIR = saved;
      rmSync(rel, { recursive: true, force: true });
    }
  });

  it("calls a tool that is stopped by a signal unavailable, not a verdict on the file", async () => {
    const bytes = new Uint8Array(readFileSync(new URL("av/audio.wav", dir)));
    const fp = await fingerprint(bytes, "wav", { env: { ...process.env, PROVENANCEPATH_FPCALC: join(import.meta.dirname, "kill-self.sh") } });
    expect(fp.contentNote).toBe("undecodable");
  });
});

/** Similarity scores seen in the transcode checks, printed once at the end for the record. */
const seen: string[] = [];
afterAll(() => {
  if (seen.length) console.log(`soft binding scores:\n  ${seen.join("\n  ")}`);
});

describe.skipIf(!hasFpcalc || !hasSignature)("transcodes still match, unrelated files do not", () => {
  const work = mkdtempSync(join(tmpdir(), "provenancepath-av-"));
  afterAll(() => rmSync(work, { recursive: true, force: true }));
  const ffmpeg = (...args: string[]) => {
    execFileSync(ffmpegBinary(), ["-nostdin", "-loglevel", "error", "-y", ...args]);
  };
  const fpOf = async (path: string) => {
    const bytes = new Uint8Array(readFileSync(path));
    return fingerprint(bytes, sniffFormat(bytes));
  };
  const vector = (name: string) => new URL(`av/${name}`, dir).pathname;

  const check = async (label: string, original: string, changed: string, expected: boolean) => {
    const before = await fpOf(original);
    const after = await fpOf(changed);
    const m = matchIscc(before.seq, after);
    seen.push(`${label}: ${m.score} (content ${m.contentSimilarity ?? "-"})`);
    expect(m.identical).toBe(false);
    expect(m.matches, `${label} scored ${m.score}`).toBe(expected);
    if (expected) expect(m.contentSimilarity).toBeGreaterThanOrEqual(DEFAULT_THRESHOLD);
    return m;
  };

  it("WAV to MP3 at 128 kbit/s", async () => {
    const out = join(work, "audio-128k.mp3");
    ffmpeg("-i", vector("audio.wav"), "-c:a", "libmp3lame", "-b:a", "128k", out);
    await check("wav -> mp3 128k", vector("audio.wav"), out, true);
  });

  it("FLAC to AAC at 48 kbit/s, resampled to 8 kHz", async () => {
    const out = join(work, "audio-48k.m4a");
    ffmpeg("-i", vector("audio.flac"), "-ar", "8000", "-c:a", "aac", "-b:a", "48k", out);
    await check("flac -> m4a 48k 8 kHz", vector("audio.flac"), out, true);
  });

  it("an unrelated sound", async () => {
    const out = join(work, "other.wav");
    ffmpeg("-f", "lavfi", "-i", "aevalsrc=0.6*sin(2*PI*t*(200+300*mod(t*1.7\\,1)))+0.2*sin(2*PI*t*1250)*gt(mod(t*2\\,1)\\,0.5):s=11025:d=5", "-c:a", "pcm_s16le", out);
    await check("unrelated audio", vector("audio.wav"), out, false);
  });

  it("MP4 re-encoded smaller at a lower bitrate", async () => {
    const out = join(work, "video-small.mp4");
    ffmpeg("-i", vector("video.mp4"), "-vf", "scale=96:72", "-c:v", "libx264", "-b:v", "40k", "-c:a", "aac", "-b:a", "32k", out);
    await check("mp4 -> 96x72 at 40 kbit/s", vector("video.mp4"), out, true);
  });

  it("MP4 to QuickTime in another codec at 10 fps", async () => {
    const out = join(work, "video-mpeg4.mov");
    ffmpeg("-i", vector("video.mp4"), "-r", "10", "-c:v", "mpeg4", "-q:v", "12", "-an", out);
    await check("mp4 -> mov mpeg4 10 fps", vector("video.mp4"), out, true);
  });

  it("an unrelated video", async () => {
    const out = join(work, "other.mp4");
    ffmpeg("-f", "lavfi", "-i", "mandelbrot=size=160x120:rate=15", "-t", "4", "-c:v", "libx264", "-pix_fmt", "yuv420p", out);
    await check("unrelated video", vector("video.mp4"), out, false);
  });

  it("audio too short to fingerprint is featureless, not undecodable", async () => {
    const out = join(work, "short.wav");
    ffmpeg("-f", "lavfi", "-i", "sine=frequency=440:duration=0.5:sample_rate=11025", out);
    const fp = await fpOf(out);
    expect(fp.contentNote).toBe("featureless");
    expect(fp.units).toHaveLength(2);
  });
});
