/** Round 10: MP4 video. Sample-level hashes tell a remux from a cut from a re-encode. */
import { spawnSync } from "node:child_process";
import { mkdtemp, readFile, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { beforeAll, describe, expect, it } from "vitest";
import { compareTracks, diagnose, formatTrackChanges, type Observation, type TrackSummary } from "@provenancepath/core";
import { generateFixtures } from "@provenancepath/fixtures";
import { inspect, MAX_SAMPLE_HASHES, mp4Tracks, parseBmff, shiftMp4Offsets, stripBmff, stripC2pa, tracksEssence } from "@provenancepath/forensics";
import { observe, parseConfig, run } from "@provenancepath/runner";
import { C2paVerifier } from "@provenancepath/verifier-c2pa";

const enc = (s: string) => new TextEncoder().encode(s);
const cat = (...a: Uint8Array[]) => new Uint8Array(Buffer.concat(a));
const u16 = (v: number) => { const b = Buffer.alloc(2); b.writeUInt16BE(v); return b; };
const u32 = (v: number) => { const b = Buffer.alloc(4); b.writeUInt32BE(v); return b; };
const box = (type: string, ...payload: Uint8Array[]) => { const body = cat(...payload); return cat(u32(8 + body.length), enc(type), body); };
const full = (type: string, version: number, flags: number, ...payload: Uint8Array[]) => box(type, u32((version << 24) | flags), ...payload);
const C2PA_UUID = Buffer.from("d8fec3d61b0e483c92975828877ec481", "hex");
const c2paBox = box("uuid", C2PA_UUID, u32(0), enc("manifest\0"), Buffer.alloc(8), Buffer.alloc(40));

const hasFfmpeg = spawnSync("ffmpeg", ["-version"]).error === undefined;
const hasMp4Box = spawnSync("MP4Box", ["-version"]).error === undefined;
const ffmpeg = (args: string[]) => {
  const r = spawnSync("ffmpeg", ["-nostdin", "-loglevel", "error", "-y", ...args]);
  if (r.status !== 0) throw new Error(`ffmpeg failed: ${r.stderr}`);
};

/** A one-track movie whose samples live in a trailing mdat; `table` builds the sample table from the mdat's offset. */
function movie(samples: Uint8Array[], table: (mdatData: number) => Uint8Array[], handler = "vide", codec = "avc1", before: Uint8Array[] = []): Uint8Array {
  const ftyp = box("ftyp", enc("isom"), u32(0), enc("isom"));
  const build = (off: number) => {
    const stbl = box("stbl", full("stsd", 0, 0, u32(1), box(codec, Buffer.alloc(8))), ...table(off));
    const trak = box(
      "trak",
      full("tkhd", 0, 3, u32(0), u32(0), u32(1), Buffer.alloc(68)),
      box("mdia", full("mdhd", 0, 0, u32(0), u32(0), u32(1000), u32(0), u32(0)), full("hdlr", 0, 0, u32(0), enc(handler), Buffer.alloc(13)), box("minf", stbl)),
    );
    return box("moov", full("mvhd", 0, 0, u32(0), u32(0), u32(1000), u32(0), Buffer.alloc(80)), trak);
  };
  const probe = build(0);
  const head = cat(ftyp, ...before, probe);
  const moov = build(head.length + 8);
  return cat(ftyp, ...before, moov, box("mdat", ...samples));
}

const stsc1 = (perChunk: number) => full("stsc", 0, 0, u32(1), u32(1), u32(perChunk), u32(1));
const stsz = (sizes: number[]) => full("stsz", 0, 0, u32(0), u32(sizes.length), ...sizes.map(u32));
const stco = (offs: number[]) => full("stco", 0, 0, u32(offs.length), ...offs.map(u32));

describe("MP4 sample tables", () => {
  const a = enc("AAAA");
  const b = enc("BBBBBB");
  const plain = (extra: Uint8Array[] = []) => movie([a, b], (off) => [stsc1(2), stsz([4, 6]), stco([off]), ...extra]);

  it("reads a track's samples, codec and a short hash per sample", () => {
    const t = mp4Tracks(plain())!;
    expect(t).toHaveLength(1);
    expect(t[0]).toMatchObject({ id: 1, kind: "video", handler: "vide", codec: "avc1", samples: 2 });
    expect(t[0]!.sampleHashes).toHaveLength(16);
    expect(t[0]!.presentation).toMatch(/^[0-9a-f]{64}$/);
    // The per-sample hashes stay out of JSON reports.
    expect(JSON.stringify(t[0])).not.toMatch(/sampleHashes/);
  });

  it("hashes the same samples the same way whatever the layout", () => {
    const tables = mp4Tracks(plain())!;
    // Two chunks, one sample each, with a 4-byte gap of junk between them.
    const gapped = movie([a, enc("junk"), b], (off) => [stsc1(1), stsz([4, 6]), stco([off, off + 8])]);
    const compact = full("stz2", 0, 0, u32(8), u32(2), Buffer.from([4, 6]));
    const stz2 = movie([a, b], (off) => [stsc1(2), compact, stco([off])]);
    const co64 = movie([a, b], (off) => [stsc1(2), stsz([4, 6]), full("co64", 0, 0, u32(1), u32(0), u32(off))]);
    for (const f of [gapped, stz2, co64]) expect(mp4Tracks(f)![0]!.sha256).toBe(tables[0]!.sha256);
    // A changed byte in a sample changes it; a changed byte in the gap does not.
    const g = new Uint8Array(gapped);
    const junk = Buffer.from(g).indexOf("junk");
    g[junk] ^= 1;
    expect(mp4Tracks(g)![0]!.sha256).toBe(tables[0]!.sha256);
    g[junk - 1] ^= 1;
    expect(mp4Tracks(g)![0]!.sha256).not.toBe(tables[0]!.sha256);
  });

  it("gives the same essence however tracks are numbered or ordered", () => {
    const t = (id: number, kind: TrackSummary["kind"], sha256: string): TrackSummary => ({ id, kind, handler: "", codec: "x", samples: 1, sha256 });
    expect(tracksEssence([t(1, "video", "aa"), t(2, "audio", "bb")])).toBe(tracksEssence([t(7, "audio", "bb"), t(3, "video", "aa")]));
    expect(tracksEssence([t(1, "video", "aa")])).not.toBe(tracksEssence([t(1, "audio", "aa")]));
  });

  it("falls back to the media data hash for tables it cannot trust", () => {
    const oob = movie([a, b], (off) => [stsc1(2), stsz([4, 6000]), stco([off])]);
    const huge = movie([a, b], (off) => [stsc1(2), full("stsz", 0, 0, u32(0), u32(0xffffffff)), stco([off])]);
    // Every sample is the whole mdat, so the samples add up to more than twice the file.
    const n = 1000;
    const overlap = movie([a, b], (off) => [stsc1(1), full("stsz", 0, 0, u32(10), u32(n)), stco(Array(n).fill(off))]);
    const stz2odd = movie([a, b], (off) => [stsc1(2), full("stz2", 0, 0, u32(12), u32(2), Buffer.from([4, 6])), stco([off])]);
    const noStbl = cat(box("ftyp", enc("isom"), u32(0)), box("moov", box("trak", box("mdia", box("minf")))), box("mdat", a));
    for (const [name, f] of Object.entries({ oob, huge, overlap, stz2odd, noStbl })) {
      expect([name, mp4Tracks(f)]).toEqual([name, undefined]);
      const started = Date.now();
      const r = inspect(f);
      expect(r.tracks).toBeUndefined();
      expect(r.essenceSha256).toMatch(/^[0-9a-f]{64}$/);
      expect(Date.now() - started).toBeLessThan(500);
    }
  });

  it("keeps no per-sample hashes for very long tracks", () => {
    const n = MAX_SAMPLE_HASHES + 1;
    const f = movie([Buffer.alloc(n, 1)], (off) => [full("stsc", 0, 0, u32(1), u32(1), u32(n), u32(1)), full("stsz", 0, 0, u32(1), u32(n)), stco([off])]);
    const t = mp4Tracks(f)![0]!;
    expect(t.samples).toBe(n);
    expect(t.sampleHashes).toBeUndefined();
  });

  it("refuses samples kept in another file", () => {
    const f = movie([a, b], (off) => [stsc1(2), stsz([4, 6]), stco([off])]);
    const dinf = box("dinf", full("dref", 0, 0, u32(1), full("url ", 0, 0, enc("http://x/y\0"))));
    const at = Buffer.from(f).indexOf("minf") + 4;
    const grown = Buffer.from(cat(f.subarray(0, at), dinf, f.subarray(at)));
    // Grow the boxes that now hold dinf.
    for (const t of ["moov", "trak", "mdia", "minf"]) {
      const p = grown.indexOf(t) - 4;
      grown.writeUInt32BE(grown.readUInt32BE(p) + dinf.length, p);
    }
    expect(mp4Tracks(new Uint8Array(grown))).toBeUndefined();
    expect(mp4Tracks(f)).toBeDefined();
  });

  it("strips the credential from a movie and moves its chunk offsets", () => {
    const signed = movie([a, b], (off) => [stsc1(2), stsz([4, 6]), stco([off])], "vide", "avc1", [c2paBox]);
    const before = mp4Tracks(signed)!;
    const out = stripBmff(signed);
    expect(parseBmff(out).boxes.map((x) => x.type)).toEqual(["ftyp", "moov", "mdat"]);
    expect(mp4Tracks(out)).toEqual(before);
    // Encryption data found by absolute offset (saio) moves too.
    const saioFile = movie([a, b], (off) => [stsc1(2), stsz([4, 6]), stco([off]), full("saio", 0, 0, u32(1), u32(off + 4))], "vide", "avc1", [c2paBox]);
    const moved = Buffer.from(stripBmff(saioFile));
    expect(moved.readUInt32BE(moved.indexOf("saio") + 12)).toBe(moved.readUInt32BE(moved.indexOf("stco") + 12) + 4);
    // A table that runs past its box is refused rather than half-updated.
    const bad = movie([a, b], (off) => [stsc1(2), stsz([4, 6]), full("stco", 0, 0, u32(5), u32(off))], "vide", "avc1", [c2paBox]);
    expect(() => stripBmff(bad)).toThrow(/sample offsets/);
  });

  it("moves explicit fragment base offsets and the random access index", () => {
    // tfhd with an explicit base offset, and a v1 tfra entry pointing at the moof.
    const head = cat(box("ftyp", enc("isom"), u32(0)), c2paBox);
    const moofAt = head.length + 8; // after an 8-byte moov
    const tfhd = full("tfhd", 0, 0x1, u32(1), u32(0), u32(moofAt + 100));
    const moof = box("moof", box("traf", tfhd));
    const tfra = full("tfra", 1, 0, u32(1), u32(0), u32(1), u32(0), u32(0), u32(0), u32(moofAt), Buffer.from([1, 1, 1]));
    const file = cat(head, box("moov"), moof, box("mfra", tfra));
    const out = stripBmff(file);
    const dv = Buffer.from(out);
    const shift = c2paBox.length;
    expect(Number(dv.readBigUInt64BE(dv.indexOf("tfhd") + 12))).toBe(moofAt + 100 - shift);
    expect(Number(dv.readBigUInt64BE(dv.indexOf("tfra") + 28))).toBe(moofAt - shift);
  });
});

describe("track comparison", () => {
  const h = (...ids: number[]) => ids.map((i) => i.toString(16).padStart(8, "0")).join("");
  const tr = (kind: TrackSummary["kind"], ids: number[], extra: Partial<TrackSummary> = {}): TrackSummary => {
    const t: TrackSummary = { id: 1, kind, handler: kind === "video" ? "vide" : "soun", codec: kind === "video" ? "avc1" : "mp4a", samples: ids.length, sha256: ids.join(","), presentation: "p", setup: "s", ...extra };
    Object.defineProperty(t, "sampleHashes", { value: h(...ids), enumerable: false, configurable: true });
    return t;
  };
  const video = tr("video", [1, 2, 3, 4, 5, 6]);
  const audio = tr("audio", [11, 12, 13, 14, 15, 16, 17, 18]);
  const changes = (after: TrackSummary[]) => compareTracks([video, audio], after).map((t) => `${t.kind}:${t.change}`);

  it("names a cut, a dropped track, a re-encode, a new track and a presentation change", () => {
    expect(changes([tr("video", [2, 3, 4]), tr("audio", [12, 13, 14, 15])])).toEqual(["video:cut", "audio:cut"]);
    expect(changes([video])).toEqual(["video:same", "audio:removed"]);
    expect(changes([tr("video", [7, 8, 9]), audio])).toEqual(["video:changed", "audio:same"]);
    expect(changes([video, audio, tr("audio", [99])])).toEqual(["video:same", "audio:same", "audio:added"]);
    expect(changes([tr("video", [1, 2, 3, 4, 5, 6], { presentation: "rotated" }), audio])).toEqual(["video:presentation", "audio:same"]);
    expect(formatTrackChanges(compareTracks([video, audio], [tr("video", [2, 3, 4]), tr("audio", [11, 12, 13, 14, 15, 16, 17, 18], { presentation: "x" })]))).toBe(
      "video cut 6 → 3 (avc1), audio shown differently (mp4a)",
    );
  });

  it("does not call new content, reordered samples or new codec settings a cut", () => {
    expect(changes([tr("video", [3, 1]), audio])).toEqual(["video:changed", "audio:same"]);
    expect(changes([tr("video", [1, 2, 99]), audio])).toEqual(["video:changed", "audio:same"]);
    expect(changes([tr("video", [2, 3], { setup: "cropped" }), audio])).toEqual(["video:changed", "audio:same"]);
    // A run must start on a whole sample hash, not in the middle of one.
    const shifted = tr("video", [1]);
    Object.defineProperty(shifted, "sampleHashes", { value: h(1, 2).slice(4, 12) });
    expect(changes([shifted, audio])).toEqual(["video:changed", "audio:same"]);
  });
});

describe.skipIf(!hasFfmpeg)("MP4 with real tools", () => {
  let dir: string;
  let verifier: C2paVerifier;
  let signed: Uint8Array;
  let before: Observation;
  const file = (n: string) => join(dir, n);
  const observeFile = async (n: string) => observe(n, new Uint8Array(await readFile(file(n))), verifier);

  beforeAll(async () => {
    dir = await mkdtemp(join(tmpdir(), "pp-r10-"));
    await generateFixtures({ outDir: join(dir, "fixtures"), formats: ["mp4"] });
    verifier = new C2paVerifier({ trustAnchors: [await readFile(join(dir, "fixtures", "trust", "anchors.pem"), "utf8")] });
    signed = new Uint8Array(await readFile(join(dir, "fixtures", "mp4", "captured.mp4")));
    await writeFile(file("in.mp4"), signed);
    before = await observeFile("in.mp4");
  }, 60_000);

  it("signs every fixture case and each gets the verdict it promises", async () => {
    const r = await run(parseConfig({ version: 1, inputs: [{ fixtures: "fixtures" }], pipelines: [{ name: "copy", steps: [{ name: "copy", use: "copy" }] }] }, dir));
    expect(r.cases.length).toBe(8);
    for (const c of r.cases) expect([c.input.id, c.original?.verdict]).toEqual([c.input.id, c.input.expectedVerdict]);
  }, 60_000);

  it("reads the fixture's video and audio tracks", () => {
    const t = before.carrier.tracks!;
    expect(t.map((x) => [x.kind, x.codec, x.samples])).toEqual([
      ["video", "avc1", 30],
      ["audio", "mp4a", 33],
    ]);
  });

  it("calls a remux, fast start and fragmenting a container change", async () => {
    ffmpeg(["-i", file("in.mp4"), "-map", "0", "-c", "copy", file("remux.mp4")]);
    ffmpeg(["-i", file("in.mp4"), "-map", "0", "-c", "copy", "-movflags", "+faststart", file("fast.mp4")]);
    ffmpeg(["-i", file("in.mp4"), "-map", "0", "-c", "copy", "-movflags", "frag_keyframe+empty_moov+default_base_moof", file("frag.mp4")]);
    for (const n of ["remux.mp4", "fast.mp4", "frag.mp4"]) {
      const d = diagnose(before, await observeFile(n));
      expect([n, d.cause, d.essenceChanged]).toEqual([n, "stripped-container-only", false]);
      expect(d.summary).toMatch(/coded video and audio/);
    }
  });

  it("names a cut and a dropped track, and tells them from a re-encode", async () => {
    ffmpeg(["-i", file("in.mp4"), "-map", "0", "-t", "1", "-c", "copy", file("cut.mp4")]);
    ffmpeg(["-i", file("in.mp4"), "-an", "-c", "copy", file("mute.mp4")]);
    ffmpeg(["-i", file("in.mp4"), "-map", "0", "-c:v", "libx264", "-preset", "veryfast", "-c:a", "copy", file("re.mp4")]);
    const cut = diagnose(before, await observeFile("cut.mp4"));
    expect(cut.cause).toBe("stripped-and-edited");
    expect(cut.trackChanges!.map((t) => `${t.kind}:${t.change}`)).toEqual(["video:cut", "audio:cut"]);
    const mute = diagnose(before, await observeFile("mute.mp4"));
    expect(mute.cause).toBe("stripped-and-edited");
    expect(mute.summary).toMatch(/audio track removed/);
    const re = diagnose(before, await observeFile("re.mp4"));
    expect(re.cause).toBe("stripped-and-reencoded");
    expect(re.summary).toMatch(/audio untouched/);
  });

  it("lets a check that rules out a re-encode catch a cut too", async () => {
    const r = await run(
      parseConfig(
        {
          version: 1,
          inputs: [{ fixtures: "fixtures", cases: ["captured"] }],
          pipelines: [
            {
              name: "trim",
              steps: [{ name: "trim", use: "command", with: { run: ["ffmpeg", "-nostdin", "-loglevel", "error", "-y", "-i", "{input}", "-map", "0", "-t", "1", "-c", "copy", "{output}"] } }],
              expect: [{ at: "each", causeNot: ["stripped-and-reencoded"] }],
            },
          ],
        },
        dir,
      ),
    );
    const c = r.cases[0]!;
    expect(c.steps[0]!.diagnosis?.cause).toBe("stripped-and-edited");
    expect(c.status).toBe("fail");
  }, 60_000);

  it("names an edit without re-encoding, and tells it from a re-encode", async () => {
    const cases: Array<[string, string[], string, RegExp]> = [
      ["ss.mp4", ["-ss", "0.5", "-i", file("in.mp4"), "-map", "0", "-c", "copy"], "stripped-and-edited", /video: same frames, shown differently/],
      ["speed.mp4", ["-itsscale", "0.5", "-i", file("in.mp4"), "-map", "0", "-c", "copy"], "stripped-and-edited", /video: same frames, shown differently/],
      ["rot.mp4", ["-display_rotation", "90", "-i", file("in.mp4"), "-map", "0", "-c", "copy"], "stripped-and-edited", /audio unchanged/],
      ["crop.mp4", ["-i", file("in.mp4"), "-map", "0", "-c", "copy", "-bsf:v", "h264_metadata=crop_right=80:crop_bottom=60"], "stripped-and-edited", /shown differently/],
      ["remute.mp4", ["-i", file("in.mp4"), "-map", "0", "-t", "1", "-c:v", "copy", "-af", "volume=0", "-c:a", "aac"], "stripped-and-reencoded", /re-encoded/],
      ["frag-implicit.mp4", ["-i", file("in.mp4"), "-map", "0", "-c", "copy", "-movflags", "frag_keyframe+empty_moov+omit_tfhd_offset"], "stripped-container-only", /without changing/],
    ];
    for (const [n, args, cause, summary] of cases) {
      ffmpeg([...args, file(n)]);
      const d = diagnose(before, await observeFile(n));
      expect([n, d.cause]).toEqual([n, cause]);
      expect(d.summary).toMatch(summary);
    }
  }, 60_000);

  it.skipIf(!hasMp4Box)("calls new content spliced onto a cut a re-encode, not a cut", async () => {
    ffmpeg(["-i", file("in.mp4"), "-map", "0:v", "-t", "0.66", "-c", "copy", file("s1.mp4")]);
    ffmpeg(["-f", "lavfi", "-i", "mandelbrot=size=160x120:rate=15", "-t", "1.2", "-c:v", "libx264", "-profile:v", "baseline", "-pix_fmt", "yuv420p", "-g", "100", "-an", file("s2.mp4")]);
    expect(spawnSync("MP4Box", ["-quiet", "-add", file("s1.mp4"), "-cat", file("s2.mp4"), "-new", file("splice.mp4")]).status).toBe(0);
    const d = diagnose(before, await observeFile("splice.mp4"));
    expect(d.trackChanges!.find((t) => t.kind === "video")!.change).toBe("changed");
    expect(d.cause).toBe("stripped-and-reencoded");
  }, 60_000);

  it("does not compare a track hash with a media data hash", async () => {
    const stripped = await observe("strip", stripC2pa(signed), verifier);
    const { tracks: _t, ...noTracks } = stripped.carrier;
    void _t;
    const d = diagnose(before, { ...stripped, carrier: { ...noTracks, essenceSha256: "0".repeat(64) } });
    expect(d.essenceChanged).toBeNull();
  });

  it("strips the credential and leaves a file that decodes to the same frames", async () => {
    const out = stripC2pa(signed);
    expect(inspect(out).c2pa.present).toBe(false);
    expect(inspect(out).essenceSha256).toBe(before.carrier.essenceSha256);
    await writeFile(file("stripped.mp4"), out);
    const md5 = (n: string) => spawnSync("ffmpeg", ["-nostdin", "-loglevel", "error", "-i", file(n), "-map", "0", "-f", "framemd5", "-"]).stdout.toString().replace(/^#.*\n/gm, "");
    expect(md5("stripped.mp4")).toBe(md5("in.mp4"));
    expect(md5("stripped.mp4").length).toBeGreaterThan(100);
  });

  it("puts a removed box back exactly, fragments and index included", async () => {
    ffmpeg(["-i", file("in.mp4"), "-map", "0", "-c", "copy", "-movflags", "frag_keyframe+empty_moov+default_base_moof", file("f.mp4")]);
    const frag = new Uint8Array(await readFile(file("f.mp4")));
    // Insert a credential box after ftyp, moving offsets forward, then strip it again.
    const at = parseBmff(frag).boxes[1]!.offset;
    const grown = cat(frag.subarray(0, at), c2paBox, frag.subarray(at));
    shiftMp4Offsets(grown, at, -c2paBox.length);
    expect(Buffer.from(stripBmff(grown)).equals(Buffer.from(frag))).toBe(true);
  });

  it.skipIf(!hasMp4Box)("treats MP4Box interleaving as a rewrite that keeps a broken credential", async () => {
    const r = spawnSync("MP4Box", ["-quiet", "-inter", "250", file("in.mp4"), "-out", file("inter.mp4")]);
    expect(r.status).toBe(0);
    const d = diagnose(before, await observeFile("inter.mp4"));
    expect(d.cause).toBe("carried-container-rewritten");
    expect(d.remediation).toMatch(/fast-start/);
  });
});
