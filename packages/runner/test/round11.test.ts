/** Round 11: QuickTime MOV, and video packaged for HLS and DASH streaming. */
import { spawnSync } from "node:child_process";
import { mkdir, mkdtemp, readFile, rm, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { beforeAll, describe, expect, it } from "vitest";
import { deriveVerdict, diagnose, sniffFormat, type Observation } from "@provenancepath/core";
import { generateFixtures } from "@provenancepath/fixtures";
import { inspect, mp4Tracks } from "@provenancepath/forensics";
import { COMPAT_TOOLS, hasC2paBox, observe, parseConfig, reassemble, run, StreamError } from "@provenancepath/runner";
import { C2paVerifier } from "@provenancepath/verifier-c2pa";

const enc = (s: string) => new TextEncoder().encode(s);
const cat = (...a: Uint8Array[]) => new Uint8Array(Buffer.concat(a));
const u32 = (v: number) => { const b = Buffer.alloc(4); b.writeUInt32BE(v); return b; };
const box = (type: string, ...payload: Uint8Array[]) => { const body = cat(...payload); return cat(u32(8 + body.length), enc(type), body); };
const C2PA_UUID = Buffer.from("d8fec3d61b0e483c92975828877ec481", "hex");

const hasFfmpeg = spawnSync("ffmpeg", ["-version"]).error === undefined;
const hasMp4Box = spawnSync("MP4Box", ["-version"]).error === undefined;
const ffmpeg = (args: string[]) => {
  const r = spawnSync("ffmpeg", ["-nostdin", "-loglevel", "error", "-y", ...args]);
  if (r.status !== 0) throw new Error(`ffmpeg failed: ${r.stderr}`);
};

describe("telling QuickTime from MP4", () => {
  const ftyp = (major: string, ...compat: string[]) => box("ftyp", enc(major), u32(0), ...compat.map(enc));
  it("reads a qt major brand, or qt among the compatible brands, as MOV", () => {
    expect(sniffFormat(ftyp("qt  ", "qt  "))).toBe("mov");
    expect(sniffFormat(ftyp("abcd", "qt  "))).toBe("mov");
    expect(sniffFormat(ftyp("isom", "isom", "qt  "))).toBe("mp4");
  });
});

describe("signed MOV and fragmented MP4 fixtures", () => {
  let dir: string;
  let verifier: C2paVerifier;
  let mp4: Observation;
  let mov: Observation;
  const file = (n: string) => join(dir, n);
  const observeFile = async (n: string) => observe(n, new Uint8Array(await readFile(file(n))), verifier);

  beforeAll(async () => {
    dir = await mkdtemp(join(tmpdir(), "pp-r11-"));
    await generateFixtures({ outDir: join(dir, "fixtures"), formats: ["mp4", "mov"], cases: ["captured", "fragmented", "stripped", "tampered-pixels"] });
    verifier = new C2paVerifier({ trustAnchors: [await readFile(join(dir, "fixtures", "trust", "anchors.pem"), "utf8")] });
    for (const [from, to] of [["mp4/captured.mp4", "in.mp4"], ["mov/captured.mov", "in.mov"], ["mp4/fragmented.mp4", "frag.mp4"]] as const)
      await writeFile(file(to), await readFile(join(dir, "fixtures", from)));
    mp4 = await observeFile("in.mp4");
    mov = await observeFile("in.mov");
  }, 60_000);

  it("signs MOV and fragmented MP4 and each verifies", async () => {
    const r = await run(parseConfig({ version: 1, inputs: [{ fixtures: "fixtures" }], pipelines: [{ name: "copy", steps: [{ name: "copy", use: "copy" }] }] }, dir));
    const ids = r.cases.map((c) => c.input.id).sort();
    expect(ids).toContain("mov-captured");
    expect(ids).toContain("mp4-fragmented");
    expect(ids).not.toContain("mov-fragmented");
    for (const c of r.cases) expect([c.input.id, c.original?.verdict]).toEqual([c.input.id, c.input.expectedVerdict]);
  }, 60_000);

  it("reads MOV as its own format, with the same tracks as the MP4", async () => {
    expect(mov.carrier.format).toBe("mov");
    expect(deriveVerdict(mov.verification)).toBe("verified");
    const f = inspect(new Uint8Array(await readFile(file("frag.mp4"))));
    expect(f.format).toBe("mp4");
    expect(mov.carrier.tracks!.map((t) => [t.kind, t.codec, t.samples])).toEqual(mp4.carrier.tracks!.map((t) => [t.kind, t.codec, t.samples]));
  });

  it.skipIf(!hasFfmpeg)("calls MOV to MP4 with -c copy a container change, and says the format moved", async () => {
    ffmpeg(["-i", file("in.mov"), "-map", "0", "-c", "copy", file("from-mov.mp4")]);
    const d = diagnose(mov, await observeFile("from-mov.mp4"));
    expect([d.cause, d.essenceChanged]).toEqual(["stripped-container-only", false]);
    expect(d.summary).toMatch(/from MOV to MP4/);
    expect(d.trackChanges!.every((t) => t.change === "same")).toBe(true);
  });

  it.skipIf(!hasFfmpeg)("calls MP4 to MOV a container change too, and a re-encode still a re-encode", async () => {
    ffmpeg(["-i", file("in.mp4"), "-map", "0", "-c", "copy", "-f", "mov", file("to.mov")]);
    expect(diagnose(mp4, await observeFile("to.mov")).cause).toBe("stripped-container-only");
    ffmpeg(["-i", file("in.mov"), "-map", "0", "-c:v", "libx264", "-preset", "veryfast", "-c:a", "copy", file("re.mov")]);
    expect(diagnose(mov, await observeFile("re.mov")).cause).toBe("stripped-and-reencoded");
  });

  it.skipIf(!hasFfmpeg)("still sees a changed audio setup through QuickTime's wrapper", async () => {
    // Downmixing to a different sample rate re-encodes the audio; the comparison must not hide that behind the wave box.
    ffmpeg(["-i", file("in.mov"), "-map", "0", "-c:v", "copy", "-c:a", "aac", "-ar", "22050", "-f", "mov", file("ar.mov")]);
    const d = diagnose(mov, await observeFile("ar.mov"));
    expect(d.cause).toBe("stripped-and-reencoded");
    expect(d.trackChanges!.find((t) => t.kind === "video")!.change).toBe("same");
  });

  it.skipIf(!hasFfmpeg)("still sees a start delay written as an empty edit", async () => {
    // FFmpeg's HLS init writes an empty edit as long as the first frame's offset, which shows it just as before; a longer one delays the video.
    ffmpeg(["-itsoffset", "0.5", "-i", file("in.mov"), "-map", "0", "-c", "copy", "-f", "mov", file("late.mov")]);
    const d = diagnose(mov, await observeFile("late.mov"));
    expect(d.cause).toBe("stripped-and-edited");
    expect(d.summary).toMatch(/shown differently/);
  });

  it.skipIf(!hasFfmpeg)("sees one track moved against the other, however little", async () => {
    const cases: Array<[string, string[]]> = [
      ["late-audio.mov", ["-i", file("in.mov"), "-itsoffset", "0.1", "-i", file("in.mov"), "-map", "0:v", "-map", "1:a", "-c", "copy", "-f", "mov"]],
      ["late-audio.mp4", ["-i", file("in.mp4"), "-itsoffset", "0.1", "-i", file("in.mp4"), "-map", "0:v", "-map", "1:a", "-c", "copy"]],
      ["late-video.mp4", ["-itsoffset", "0.04", "-i", file("in.mp4"), "-i", file("in.mp4"), "-map", "0:v", "-map", "1:a", "-c", "copy"]],
    ];
    for (const [n, args] of cases) {
      ffmpeg([...args, file(n)]);
      const d = diagnose(n.endsWith("mov") ? mov : mp4, await observeFile(n));
      expect([n, d.cause]).toEqual([n, "stripped-and-edited"]);
    }
  });

  it.skipIf(!hasFfmpeg)("packages a camera-style MOV with a timecode track", async () => {
    ffmpeg(["-i", file("in.mov"), "-map", "0", "-c", "copy", "-timecode", "01:00:00:00", "-f", "mov", file("tc.mov")]);
    const r = await run(parseConfig({ version: 1, inputs: [{ files: ["tc.mov"] }], pipelines: [{ name: "s", steps: [{ name: "hls", use: "package", with: { packager: "ffmpeg-hls" } }] }] }, dir));
    expect(r.cases[0]!.steps[0]!.error).toBeUndefined();
    expect(r.cases[0]!.steps[0]!.details).toMatchObject({ stream: "hls" });
  }, 60_000);

  it.skipIf(!hasMp4Box)("reads the video of a DASH stream whose audio is separate, without calling the audio removed", async () => {
    const r = await run(
      parseConfig(
        {
          version: 1,
          inputs: [{ fixtures: "fixtures", cases: ["captured"], formats: ["mp4"] }],
          pipelines: [
            {
              name: "split",
              steps: [{ name: "dash", use: "package", with: { packager: "command", run: ["MP4Box", "-quiet", "-dash", "1000", "-rap", "-segment-name", "seg_$RepresentationID$_", "-out", "{outdir}/m.mpd", "{input}#video", "{input}#audio"], playlist: "m.mpd" } }],
            },
          ],
        },
        dir,
      ),
    );
    const s = r.cases[0]!.steps[0]!;
    expect(s.error).toBeUndefined();
    expect(s.details).toMatchObject({ stream: "dash", kinds: "video", renditions: 2 });
    expect(s.diagnosis?.cause).toBe("stripped-container-only");
    expect(s.diagnosis!.summary).toMatch(/packaged the video for streaming/);
  }, 60_000);

  for (const [packager, tool] of [["ffmpeg-hls", hasFfmpeg], ["mp4box-dash", hasMp4Box]] as const) {
    it.skipIf(!tool)(`packages with ${packager}, reads the stream back and says the credential was dropped`, async () => {
      const r = await run(
        parseConfig(
          {
            version: 1,
            inputs: [{ fixtures: "fixtures", cases: ["captured", "fragmented"] }],
            pipelines: [{ name: "stream", steps: [{ name: "package", use: "package", with: { packager, segmentSeconds: 1 } }] }],
          },
          dir,
        ),
      );
      expect(r.cases.map((c) => c.input.id).sort()).toEqual(["mov-captured", "mp4-captured", "mp4-fragmented"]);
      for (const c of r.cases) {
        const s = c.steps[0]!;
        expect([c.input.id, s.error]).toEqual([c.input.id, undefined]);
        expect(s.details).toMatchObject({ packager, stream: packager === "ffmpeg-hls" ? "hls" : "dash", initCredential: "no", segmentsWithC2paBox: 0 });
        expect(Number(s.details!.segments)).toBeGreaterThan(1);
        expect([c.input.id, s.diagnosis?.cause]).toEqual([c.input.id, "stripped-container-only"]);
        expect(s.diagnosis!.summary).toMatch(/packaged the video for streaming/);
        expect(s.diagnosis!.remediation).toMatch(/init segment/);
      }
    }, 120_000);
  }
});

describe("QuickTime sound entries", () => {
  const full = (type: string, version: number, flags: number, ...payload: Uint8Array[]) => box(type, u32((version << 24) | flags), ...payload);
  /** A one-track audio movie with a QuickTime version 2 lpcm entry whose format flags are `flags`. */
  function pcmMovie(flags: number): Uint8Array {
    const f64 = Buffer.alloc(8);
    f64.writeDoubleBE(48000);
    const u16 = (v: number) => { const b = Buffer.alloc(2); b.writeUInt16BE(v); return b; };
    const entry = box("lpcm", Buffer.alloc(6), u16(1), u16(2), u16(0), u32(0), u16(3), u16(16), u16(0xfffe), u16(0), u32(65536), u32(72), f64, u32(2), u32(0x7f000000), u32(32), u32(flags), u32(8), u32(1));
    const sample = enc("PCMPCMPC");
    const build = (off: number) =>
      box(
        "moov",
        full("mvhd", 0, 0, u32(0), u32(0), u32(1000), u32(0), Buffer.alloc(80)),
        box(
          "trak",
          full("tkhd", 0, 3, u32(0), u32(0), u32(1), Buffer.alloc(68)),
          box(
            "mdia",
            full("mdhd", 0, 0, u32(0), u32(0), u32(48000), u32(1), u32(0)),
            full("hdlr", 0, 0, u32(0), enc("soun"), Buffer.alloc(13)),
            box("minf", box("stbl", full("stsd", 0, 0, u32(1), entry), full("stts", 0, 0, u32(1), u32(1), u32(1)), full("stsc", 0, 0, u32(1), u32(1), u32(1), u32(1)), full("stsz", 0, 0, u32(8), u32(1)), full("stco", 0, 0, u32(1), u32(off)))),
          ),
        ),
      );
    const ftyp = box("ftyp", enc("qt  "), u32(0), enc("qt  "));
    const moov = build(ftyp.length + build(0).length + 8);
    return cat(ftyp, moov, box("mdat", sample));
  }

  it("compares how version 2 PCM decodes: float or integer, byte order, sign", () => {
    const audio = (x: Uint8Array) => mp4Tracks(x)!.find((t) => t.kind === "audio")!;
    const int = audio(pcmMovie(0xc)); // signed integer, packed, little-endian
    const float = audio(pcmMovie(0x9)); // float, packed
    expect(int.sha256).toBe(float.sha256);
    expect(int.presentation).not.toBe(float.presentation);
    expect(audio(pcmMovie(0xc)).presentation).toBe(int.presentation);
  });
});

describe("reading a stream back", () => {
  let n = 0;
  const init = box("ftyp", enc("iso6"), u32(0), enc("iso6"));
  const seg = (i: number) => cat(box("styp", enc("msdh"), u32(0)), box("moof", u32(i)), box("mdat", enc(`frame${i}`)));
  async function stream(files: Record<string, Uint8Array | string>): Promise<string> {
    const d = join(await mkdtemp(join(tmpdir(), "pp-r11s-")), `s${n++}`);
    for (const [name, body] of Object.entries(files)) {
      await mkdir(join(d, name, ".."), { recursive: true });
      await writeFile(join(d, name), body);
    }
    return d;
  }
  const read = (d: string, p: string, rendition?: string | number) => reassemble(d, p, { maxBytes: 1 << 20, ...(rendition !== undefined ? { rendition } : {}) });

  it("joins an HLS init segment and media segments in playlist order", async () => {
    const d = await stream({
      "index.m3u8": "#EXTM3U\n#EXT-X-MAP:URI=\"init.mp4\"\n#EXTINF:1,\nseg_1.m4s\n#EXTINF:1,\nseg_0.m4s\n#EXT-X-ENDLIST\n",
      "init.mp4": init, "seg_0.m4s": seg(0), "seg_1.m4s": seg(1),
    });
    const r = await read(d, "index.m3u8");
    expect(Buffer.from(r.bytes).equals(Buffer.from(cat(init, seg(1), seg(0))))).toBe(true);
    expect(r.details).toMatchObject({ stream: "hls", segments: 2, initCredential: "no", segmentsWithC2paBox: 0 });
  });

  it("reads byte ranges and picks a variant from a master playlist", async () => {
    const all = cat(init, seg(0), seg(1));
    const d = await stream({
      "master.m3u8": "#EXTM3U\n#EXT-X-STREAM-INF:BANDWIDTH=100\nlow/p.m3u8\n#EXT-X-STREAM-INF:BANDWIDTH=900\nhigh/p.m3u8\n",
      "low/p.m3u8": "#EXTM3U\n#EXT-X-MAP:URI=\"x.mp4\",BYTERANGE=\"1@0\"\n#EXTINF:1,\nx.mp4\n#EXT-X-ENDLIST\n",
      "high/p.m3u8": `#EXTM3U\n#EXT-X-MAP:URI="all.mp4",BYTERANGE="${init.length}@0"\n#EXTINF:1,\n#EXT-X-BYTERANGE:${seg(0).length}@${init.length}\nall.mp4\n#EXTINF:1,\n#EXT-X-BYTERANGE:${seg(1).length}\nall.mp4\n#EXT-X-ENDLIST\n`,
      "high/all.mp4": all, "low/x.mp4": all,
    });
    const r = await read(d, "master.m3u8", 1);
    expect(Buffer.from(r.bytes).equals(Buffer.from(all))).toBe(true);
    expect(r.details).toMatchObject({ renditions: 2, segments: 2 });
  });

  it("counts C2PA boxes in the init segment and each media segment", async () => {
    const proof = box("uuid", C2PA_UUID, u32(0), enc("merkle\0"));
    expect(hasC2paBox(cat(proof, seg(0)))).toBe(true);
    expect(hasC2paBox(seg(0))).toBe(false);
    const d = await stream({
      "i.m3u8": "#EXTM3U\n#EXT-X-MAP:URI=\"init.mp4\"\n#EXTINF:1,\na.m4s\n#EXTINF:1,\nb.m4s\n#EXT-X-ENDLIST\n",
      "init.mp4": cat(init, box("uuid", C2PA_UUID, u32(0), enc("manifest\0"))), "a.m4s": cat(box("styp", enc("msdh")), proof, box("moof"), box("mdat")), "b.m4s": seg(1),
    });
    expect((await read(d, "i.m3u8")).details).toMatchObject({ initCredential: "yes", segmentsWithC2paBox: 1 });
  });

  it("refuses what it cannot or should not read", async () => {
    const bad = async (files: Record<string, Uint8Array | string>, p: string, msg: RegExp, rendition?: number) => {
      const d = await stream(files);
      const r = read(d, p, rendition);
      await expect(r).rejects.toThrow(msg);
      await expect(read(d, p, rendition)).rejects.toBeInstanceOf(StreamError);
    };
    const E = "#EXT-X-ENDLIST\n";
    const pl = (...body: string[]) => `#EXTM3U\n#EXT-X-MAP:URI="init.mp4"\n${body.join("")}${E}`;
    const ts = new Uint8Array(376).fill(0); ts[0] = 0x47; ts[188] = 0x47;
    await bad({ "t.m3u8": `#EXTM3U\n#EXTINF:1,\na.ts\n${E}`, "a.ts": ts }, "t.m3u8", /MPEG-TS/);
    await bad({ "e.m3u8": `#EXTM3U\n#EXT-X-KEY:METHOD=AES-128,URI="k"\n#EXTINF:1,\na.m4s\n${E}`, "a.m4s": seg(0) }, "e.m3u8", /encrypt/i);
    await bad({ "u.m3u8": pl("#EXTINF:1,\nhttps://example.com/a.m4s\n"), "init.mp4": init }, "u.m3u8", /not a relative path/);
    await bad({ "p.m3u8": pl("#EXTINF:1,\n../../etc/passwd\n"), "init.mp4": init }, "p.m3u8", /outside/);
    await bad({ "m.m3u8": pl("#EXTINF:1,\ngone.m4s\n"), "init.mp4": init }, "m.m3u8", /not written/);
    await bad({ "n.m3u8": `#EXTM3U\n#EXTINF:1,\na.m4s\n${E}`, "a.m4s": seg(0) }, "n.m3u8", /no init segment/);
    await bad({ "x.txt": "hello" }, "x.txt", /neither/);
    await bad({ "live.m3u8": "#EXTM3U\n#EXT-X-MAP:URI=\"init.mp4\"\n#EXTINF:1,\na.m4s\n", "init.mp4": init, "a.m4s": seg(0) }, "live.m3u8", /EXT-X-ENDLIST/);
    await bad({ "self.m3u8": "#EXTM3U\n#EXT-X-STREAM-INF:BANDWIDTH=1\nself.m3u8\n" }, "self.m3u8", /itself a master/);
    await bad({ "two.m3u8": pl("#EXTINF:1,\na.m4s\n#EXT-X-MAP:URI=\"b.mp4\"\n#EXTINF:1,\na.m4s\n"), "init.mp4": init, "a.m4s": seg(0) }, "two.m3u8", /changes its init segment/);
    await bad({ "r.m3u8": pl("#EXTINF:1,\na.m4s\n"), "init.mp4": init, "a.m4s": seg(0) }, "r.m3u8", /not a master playlist/, 1);
    for (const range of ["8@-6", "-5@0", "0@0", "x@1"])
      await bad({ "b.m3u8": pl(`#EXTINF:1,\n#EXT-X-BYTERANGE:${range}\na.m4s\n`), "init.mp4": init, "a.m4s": seg(0) }, "b.m3u8", /byte range/);
    const big = await stream({ "b.m3u8": pl("#EXTINF:1,\na.m4s\n"), "init.mp4": init, "a.m4s": new Uint8Array(4096) });
    await expect(reassemble(big, "b.m3u8", { maxBytes: 1000 })).rejects.toThrow(/larger than/);
  });

  it("follows no link out of the packager's output", async () => {
    const outside = await mkdtemp(join(tmpdir(), "pp-r11-out-"));
    await writeFile(join(outside, "secret.txt"), "secret");
    const d = await stream({ "l.m3u8": `#EXTM3U\n#EXT-X-MAP:URI="init.mp4"\n#EXTINF:1,\nseg.m4s\n#EXTINF:1,\nup/secret.txt\n#EXT-X-ENDLIST\n`, "init.mp4": init });
    await symlink(join(outside, "secret.txt"), join(d, "seg.m4s"));
    await expect(read(d, "l.m3u8")).rejects.toThrow(/outside the packager's output/);
    await rm(join(d, "seg.m4s"));
    await writeFile(join(d, "seg.m4s"), seg(0));
    await symlink(outside, join(d, "up"));
    await expect(read(d, "l.m3u8")).rejects.toThrow(/outside the packager's output/);
    // A link that stays inside is fine.
    const ok = await stream({ "k.m3u8": `#EXTM3U\n#EXT-X-MAP:URI="init.mp4"\n#EXTINF:1,\nlink.m4s\n#EXT-X-ENDLIST\n`, "init.mp4": init, "real.m4s": seg(0) });
    await symlink(join(ok, "real.m4s"), join(ok, "link.m4s"));
    expect((await read(ok, "k.m3u8")).details).toMatchObject({ segments: 1 });
  });

  it("bounds what a manifest can make it do", async () => {
    const big = mpd(`<AdaptationSet><Representation id="r" bandwidth="1"><SegmentTemplate initialization="i.mp4" media="s$Number%0400000000d$.m4s"/></Representation></AdaptationSet>`);
    let d = await stream({ "w.mpd": big, "i.mp4": init });
    await expect(read(d, "w.mpd")).rejects.toThrow(/pads to 400000000 digits/);
    const many = `<SegmentList><Initialization sourceURL="i.mp4"/>${"<SegmentURL media=\"a.m4s\"/>".repeat(20_001)}</SegmentList>`;
    d = await stream({ "l.mpd": mpd(`<AdaptationSet><Representation id="r" bandwidth="1">${many}</Representation></AdaptationSet>`), "i.mp4": init, "a.m4s": seg(0) });
    await expect(read(d, "l.mpd")).rejects.toThrow(/more than 20000 segments/);
    d = await stream({ "n.mpd": mpd(`<AdaptationSet><Representation id="r" bandwidth="1"><SegmentList><Initialization sourceURL="i.mp4" range="-3-4"/><SegmentURL media="a.m4s"/></SegmentList></Representation></AdaptationSet>`), "i.mp4": init, "a.m4s": seg(0) });
    await expect(read(d, "n.mpd")).rejects.toThrow(/bad byte range/);
    d = await stream({ "y.mpd": `<MPD type="dynamic"><Period><AdaptationSet><Representation id="r"/></AdaptationSet></Period></MPD>` });
    await expect(read(d, "y.mpd")).rejects.toThrow(/live/);
    d = await stream({ "c.mpd": mpd(`<AdaptationSet><ContentProtection schemeIdUri="urn:mpeg:dash:mp4protection:2011" value="cenc"/><Representation id="r" bandwidth="1"><SegmentList><Initialization sourceURL="i.mp4"/><SegmentURL media="a.m4s"/></SegmentList></Representation></AdaptationSet>`), "i.mp4": init, "a.m4s": seg(0) });
    await expect(read(d, "c.mpd")).rejects.toThrow(/encrypted/);
    // A byte range is read on its own, not by loading the whole file each time.
    const ranges = Array.from({ length: 50 }, (_, i) => `#EXTINF:1,\n#EXT-X-BYTERANGE:1@${i}\nbig.bin\n`).join("");
    d = await stream({ "r.m3u8": `#EXTM3U\n#EXT-X-MAP:URI="init.mp4"\n${ranges}#EXT-X-ENDLIST\n`, "init.mp4": init, "big.bin": new Uint8Array(64 * 1024 * 1024) });
    const t0 = performance.now();
    expect((await read(d, "r.m3u8")).bytes.length).toBe(init.length + 50);
    expect(performance.now() - t0).toBeLessThan(2000);
  });

  const mpd = (adaptation: string) => `<?xml version="1.0"?>\n<MPD xmlns="urn:mpeg:dash:schema:mpd:2011" type="static"><Period>${adaptation}</Period></MPD>`;

  it("expands a DASH SegmentTemplate by $Number$ until segments run out", async () => {
    const d = await stream({
      "m.mpd": mpd(`<AdaptationSet><SegmentTemplate initialization="$RepresentationID$_init.mp4" media="$RepresentationID$_$Number%03d$.m4s" startNumber="1"/><Representation id="v" bandwidth="1" codecs="avc1.64001e,mp4a.40.2"/></AdaptationSet>`),
      "v_init.mp4": init, "v_001.m4s": seg(1), "v_002.m4s": seg(2),
    });
    const r = await read(d, "m.mpd");
    expect(Buffer.from(r.bytes).equals(Buffer.from(cat(init, seg(1), seg(2))))).toBe(true);
    expect(r.details).toMatchObject({ stream: "dash", segments: 2 });
  });

  it("follows a SegmentTimeline with $Time$ and repeats", async () => {
    const d = await stream({
      "m.mpd": mpd(`<AdaptationSet><Representation id="a" bandwidth="1"><SegmentTemplate initialization="i.mp4" media="t$Time$.m4s"><SegmentTimeline><S t="0" d="10" r="1"/><S d="5"/></SegmentTimeline></SegmentTemplate></Representation></AdaptationSet>`),
      "i.mp4": init, "t0.m4s": seg(0), "t10.m4s": seg(1), "t20.m4s": seg(2),
    });
    const r = await read(d, "m.mpd");
    expect(Buffer.from(r.bytes).equals(Buffer.from(cat(init, seg(0), seg(1), seg(2))))).toBe(true);
  });

  it("reads a SegmentList and a SegmentBase with BaseURL", async () => {
    const list = await stream({
      "l.mpd": mpd(`<AdaptationSet><Representation id="r" bandwidth="1"><SegmentList><Initialization sourceURL="init.mp4"/><SegmentURL media="b.m4s"/><SegmentURL media="a.m4s"/></SegmentList></Representation></AdaptationSet>`),
      "init.mp4": init, "a.m4s": seg(0), "b.m4s": seg(1),
    });
    expect(Buffer.from((await read(list, "l.mpd")).bytes).equals(Buffer.from(cat(init, seg(1), seg(0))))).toBe(true);
    const whole = cat(init, seg(0), seg(1));
    const based = await stream({
      "b.mpd": mpd(`<AdaptationSet><Representation id="r" bandwidth="1"><BaseURL>sub/one.mp4</BaseURL><SegmentBase indexRange="0-0"><Initialization range="0-${init.length - 1}"/></SegmentBase></Representation></AdaptationSet>`),
      "sub/one.mp4": whole,
    });
    expect(Buffer.from((await read(based, "b.mpd")).bytes).equals(Buffer.from(whole))).toBe(true);
    const nan = await stream({
      "b.mpd": mpd(`<AdaptationSet><Representation id="r" bandwidth="1"><BaseURL>one.mp4</BaseURL><SegmentBase><Initialization range="a-b"/></SegmentBase></Representation></AdaptationSet>`),
      "one.mp4": whole,
    });
    await expect(read(nan, "b.mpd")).rejects.toThrow(/bad byte range/);
  });
});

describe("the tool matrix", () => {
  it("runs the video operations on MOV, and offers HLS and DASH packaging", async () => {
    const ops = await Promise.all(COMPAT_TOOLS.map(async (t) => ({ tool: t.id, ops: await t.operations() })));
    const ff = ops.find((o) => o.tool === "ffmpeg")!.ops;
    expect(ff.find((o) => o.id === "remux")!.formats).toEqual(["mp4", "mov"]);
    expect(ff.find((o) => o.id === "to-mp4")!.formats).toEqual(["mov"]);
    expect(ff.find((o) => o.id === "hls")!.step).toMatchObject({ use: "package" });
    expect(ops.find((o) => o.tool === "mp4box")!.ops.find((o) => o.id === "dash")!.step).toMatchObject({ use: "package", with: { packager: "mp4box-dash" } });
  });
});

describe("package step config", () => {
  it("needs run and playlist only for a command packager", () => {
    const cfg = (w: object) => () => parseConfig({ version: 1, inputs: [{ fixtures: "f" }], pipelines: [{ name: "p", steps: [{ name: "s", use: "package", with: w }] }] }, "/tmp");
    expect(cfg({ packager: "ffmpeg-hls" })).not.toThrow();
    expect(cfg({ packager: "command" })).toThrow();
    expect(cfg({ packager: "command", run: ["x", "{outdir}"], playlist: "a.m3u8" })).not.toThrow();
    expect(cfg({ packager: "ffmpeg-hls", playlist: "a.m3u8" })).toThrow();
    expect(cfg({ packager: "shaka" })).toThrow();
  });
});
