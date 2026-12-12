/**
 * Round 12: streams signed segment by segment (a c2pa.hash.bmff.v3 Merkle
 * tree in the init segment and a proof box in each media segment), as
 * c2patool's fragment mode writes them. The fixtures in
 * test/fixtures/signed-streams come from scripts/make-signed-streams.sh, so
 * these tests need neither c2patool nor a signing key.
 */
import { spawnSync } from "node:child_process";
import { cp, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { deriveVerdict, diagnose } from "@provenancepath/core";
import { CborError, decodeCbor, extractBmffStore, verifySegmentProofs } from "@provenancepath/forensics";
import { isPlaylist, observe, parseConfig, readAsset, run } from "@provenancepath/runner";
import { C2paVerifier } from "@provenancepath/verifier-c2pa";

const FIXTURES = join(__dirname, "fixtures", "signed-streams");
const HLS = { dir: "hls", playlist: "index.m3u8", init: "init.mp4", segments: ["seg_0.m4s", "seg_1.m4s", "seg_2.m4s", "seg_3.m4s"] };
const DASH = { dir: "dash", playlist: "manifest.mpd", init: "seg_init.mp4", segments: ["seg_1.m4s", "seg_2.m4s", "seg_3.m4s", "seg_4.m4s"] };
const hasFfmpeg = spawnSync("ffmpeg", ["-version"]).error === undefined;
const hasMp4Box = spawnSync("MP4Box", ["-version"]).error === undefined;
const hasC2patool = spawnSync("c2patool", ["--version"]).error === undefined;

const load = async (s: typeof HLS) => ({
  init: new Uint8Array(await readFile(join(FIXTURES, s.dir, s.init))),
  segments: await Promise.all(s.segments.map(async (n) => new Uint8Array(await readFile(join(FIXTURES, s.dir, n))))),
});
const proofs = (init: Uint8Array, segments: Uint8Array[]) => verifySegmentProofs(extractBmffStore(init), init, segments);
const flip = (b: Uint8Array, at: number) => { const c = new Uint8Array(b); c[at] = c[at]! ^ 0xff; return c; };
const codes = (r: { problems: Array<{ code: string }> }) => r.problems.map((p) => p.code);

describe("a bounded CBOR decoder", () => {
  it("reads maps, arrays, byte strings, text, integers and floats", () => {
    // {"a": [1, -2, h'0102'], "b": "x", "c": 1.5}
    const v = decodeCbor(Buffer.from("a361618301214201026162617861 63f93e00".replace(/ /g, ""), "hex")) as Record<string, unknown>;
    expect(v.b).toBe("x");
    expect(v.c).toBe(1.5);
    const a = v.a as unknown[];
    expect(a[0]).toBe(1);
    expect(a[1]).toBe(-2);
    expect([...(a[2] as Uint8Array)]).toEqual([1, 2]);
  });
  it("refuses truncated input, trailing data and runaway nesting", () => {
    expect(() => decodeCbor(Buffer.from("8301", "hex"))).toThrow(CborError);
    expect(() => decodeCbor(Buffer.from("0101", "hex"))).toThrow(CborError);
    expect(() => decodeCbor(Buffer.alloc(100, 0x81))).toThrow(CborError);
    // A length far beyond the buffer is refused, not allocated.
    expect(() => decodeCbor(Buffer.from("5bffffffffffffffff", "hex"))).toThrow(CborError);
  });
});

describe.each([["HLS", HLS], ["DASH", DASH]] as const)("a %s stream signed segment by segment", (_name, s) => {
  let init: Uint8Array;
  let segments: Uint8Array[];
  beforeAll(async () => ({ init, segments } = await load(s)));

  it("checks the init hash and each segment's Merkle proof", () => {
    const r = proofs(init, segments);
    expect(r.status).toBe("valid");
    expect(r.withProof).toBe(4);
    expect(r.problems).toEqual([]);
  });

  it("finds a missing segment, which c2patool does not", () => {
    const r = proofs(init, [segments[0]!, segments[2]!, segments[3]!]);
    expect(r.status).toBe("invalid");
    expect(codes(r)).toEqual(["stream.segment.missing"]);
    expect(r.problems[0]!.message).toMatch(/signed segment 2 of 4 is not in the playlist/);
  });

  it("finds a truncated stream", () => {
    const r = proofs(init, segments.slice(0, 3));
    expect(codes(r)).toEqual(["stream.segment.missing"]);
    expect(r.problems[0]!.message).toMatch(/segment 4 of 4/);
  });

  it("finds a repeated segment and segments out of order", () => {
    expect(codes(proofs(init, [segments[0]!, segments[0]!, segments[1]!, segments[2]!, segments[3]!]))).toEqual(["stream.segment.duplicated"]);
    const swapped = proofs(init, [segments[0]!, segments[2]!, segments[1]!, segments[3]!]);
    expect(codes(swapped)).toEqual(["stream.segment.outOfOrder"]);
    expect(swapped.problems[0]!.message).toMatch(/out of order/);
  });

  it("finds an edited segment and an edited init segment", () => {
    const edited = [...segments];
    edited[1] = flip(segments[1]!, segments[1]!.length - 1);
    const r = proofs(init, edited);
    expect(codes(r)).toEqual(["assertion.bmffHash.mismatch"]);
    expect(r.problems[0]!.segment).toBe(2);
    const moov = Buffer.from(init).indexOf("mvhd");
    expect(codes(proofs(flip(init, moov + 20), segments))).toEqual(["assertion.bmffHash.mismatch"]);
  });

  it("verifies through the engine: valid without anchors, trusted with them, invalid when a segment is dropped", async () => {
    const bytes = new Uint8Array(Buffer.concat([init, ...segments]));
    const plain = await new C2paVerifier().verifyStream({ bytes, init, segments });
    expect([plain.integrity, plain.trust, plain.segmentProofs?.status]).toEqual(["valid", "unknown", "valid"]);
    expect(plain.codes.success).toContain("assertion.bmffHash.match");
    expect(plain.codes.failure).not.toContain("assertion.bmffHash.mismatch");
    const trusted = await new C2paVerifier({ trustAnchors: await readFile(join(FIXTURES, "anchors.pem"), "utf8") }).verifyStream({ bytes, init, segments });
    expect([trusted.integrity, trusted.trust, trusted.engineState]).toEqual(["valid", "trusted", "Trusted"]);
    const dropped = [segments[0]!, segments[1]!, segments[3]!];
    const bad = await new C2paVerifier().verifyStream({ bytes: new Uint8Array(Buffer.concat([init, ...dropped])), init, segments: dropped });
    expect([bad.integrity, bad.engineState]).toEqual(["invalid", "Invalid"]);
    expect(bad.codes.failure).toContain("stream.segment.missing");
  });

  it("is broken when read as one file, as the engine alone sees it", async () => {
    const r = await new C2paVerifier().verify(new Uint8Array(Buffer.concat([init, ...segments])));
    expect(r.integrity).toBe("invalid");
  });
});

describe("streams from two signings do not mix", () => {
  it("rejects an HLS init with a DASH segment", async () => {
    const hls = await load(HLS);
    const dash = await load(DASH);
    const r = proofs(hls.init, [hls.segments[0]!, dash.segments[1]!, hls.segments[2]!, hls.segments[3]!]);
    expect(r.status).toBe("invalid");
    expect(codes(r)).toContain("assertion.bmffHash.mismatch");
  });
});

describe("playlists as inputs", () => {
  let dir: string;
  beforeAll(async () => {
    dir = await mkdtemp(join(tmpdir(), "pp-r12-"));
    await cp(FIXTURES, join(dir, "streams"), { recursive: true });
  });
  afterAll(async () => rm(dir, { recursive: true, force: true }));
  const config = (pipelines: unknown[]) =>
    parseConfig({ version: 1, inputs: [{ files: ["streams/hls/index.m3u8", "streams/dash/manifest.mpd"] }], trust: { anchors: "streams/anchors.pem" }, pipelines }, dir);

  it("reads .m3u8 and .mpd as streams and other files as files", async () => {
    expect([isPlaylist("a/index.m3u8"), isPlaylist("b.MPD"), isPlaylist("c.mp4")]).toEqual([true, true, false]);
    const a = await readAsset(join(dir, "streams", "hls", "index.m3u8"));
    expect(a.stream?.segments).toHaveLength(4);
    const verifier = new C2paVerifier({ trustAnchors: await readFile(join(dir, "streams", "anchors.pem"), "utf8") });
    const o = await observe("in", a.bytes, verifier, a.stream);
    expect(deriveVerdict(o.verification)).toBe("verified");
  });

  it("keeps a signed stream verified through a copy step", async () => {
    const r = await run(config([{ name: "as-is", steps: [{ name: "copy", use: "copy" }] }]));
    for (const c of r.cases) {
      expect([c.input.id, c.original?.verdict, c.steps[0]!.verdict]).toEqual([c.input.id, "verified", "verified"]);
    }
  }, 60_000);

  it("calls joining the segments into one file a container rewrite that breaks the credential", async () => {
    const r = await run(config([{ name: "join", steps: [{ name: "join", use: "command", with: { run: ["cp", "{input}", "{output}"], outputExt: "mp4" } }] }]));
    for (const c of r.cases) {
      const s = c.steps[0]!;
      expect([c.input.id, s.verdict, s.diagnosis?.cause]).toEqual([c.input.id, "broken", "carried-container-rewritten"]);
      expect(s.diagnosis!.summary).toMatch(/turned the signed stream into one file/);
    }
  }, 60_000);

  it.skipIf(!hasFfmpeg)("calls a remux into one file a container-only strip", async () => {
    const run1 = ["ffmpeg", "-nostdin", "-loglevel", "error", "-y", "-i", "{input}", "-c", "copy", "{output}"];
    const r = await run(config([{ name: "remux", steps: [{ name: "remux", use: "command", with: { run: run1, outputExt: "mp4" } }] }]));
    for (const c of r.cases) {
      const s = c.steps[0]!;
      expect([c.input.id, s.diagnosis?.cause]).toEqual([c.input.id, "stripped-container-only"]);
      expect(s.diagnosis!.summary).toMatch(/turned the signed stream into one file/);
    }
  }, 120_000);

  it.skipIf(!hasFfmpeg || !hasMp4Box)("calls re-packaging a signed stream a container-only strip", async () => {
    const r = await run(config([
      { name: "hls", steps: [{ name: "hls", use: "package", with: { packager: "ffmpeg-hls", segmentSeconds: 0.5 } }] },
      { name: "dash", steps: [{ name: "dash", use: "package", with: { packager: "mp4box-dash", segmentSeconds: 0.5 } }] },
    ]));
    expect(r.cases).toHaveLength(4);
    for (const c of r.cases) {
      const s = c.steps[0]!;
      expect([c.input.id, s.diagnosis?.cause]).toEqual([c.input.id, "stripped-container-only"]);
      expect(s.diagnosis!.summary).toMatch(/re-packaged the signed stream/);
    }
  }, 120_000);

  it("reports the segment problems when a playlist drops a segment", async () => {
    const hls = join(dir, "streams", "hls");
    const good = await readAsset(join(hls, "index.m3u8"));
    const playlist = await readFile(join(hls, "index.m3u8"), "utf8");
    await writeFile(join(hls, "dropped.m3u8"), playlist.replace(/#EXTINF:[^\n]*\nseg_2\.m4s\n/, ""));
    const bad = await readAsset(join(hls, "dropped.m3u8"));
    expect(bad.stream?.segments).toHaveLength(3);
    const verifier = new C2paVerifier({ trustAnchors: await readFile(join(dir, "streams", "anchors.pem"), "utf8") });
    const before = await observe("in", good.bytes, verifier, good.stream);
    const after = await observe("cdn", bad.bytes, verifier, bad.stream);
    expect(deriveVerdict(after.verification)).toBe("broken");
    const d = diagnose(before, after, [], { stream: {} });
    expect(d.summary).toMatch(/signed segment 3 of 4 is not in the playlist/);
    expect(d.remediation).toMatch(/order|every segment/i);
  });
});

describe.skipIf(!hasC2patool)("agreeing with c2patool", () => {
  it.each([["HLS", HLS], ["DASH", DASH]] as const)("validates the %s fixture as c2patool does", (_name, s) => {
    const r = spawnSync("c2patool", [join(FIXTURES, s.dir, s.init), "fragment", "--fragments_glob", s.dir === "hls" ? "seg_*.m4s" : "seg_[0-9]*.m4s"], { encoding: "utf8" });
    expect(r.stdout).toMatch(/"validation_state": "Valid"/);
  });
});

describe("hostile segments", () => {
  it("hashes a segment padded with many boxes in linear time, and refuses extra proofs", async () => {
    const { init, segments } = await load(HLS);
    const store = extractBmffStore(init);
    const s0 = Buffer.from(segments[0]!);
    const junk = Buffer.alloc(8 * 160_000);
    for (let i = 0; i < 160_000; i++) { junk.writeUInt32BE(8, 8 * i); junk.write("abcd", 8 * i + 4, "latin1"); }
    let t = Date.now();
    const padded = verifySegmentProofs(store, init, [new Uint8Array(Buffer.concat([s0, junk])), ...segments.slice(1)]);
    expect(padded.problems[0]!.message).toMatch(/segment 1 does not match/);
    expect(Date.now() - t).toBeLessThan(5_000);
    // A proof box copied many times: one proof per tree is all a signer writes.
    let p = 0;
    let proof = Buffer.alloc(0);
    while (p < s0.length) {
      const size = s0.readUInt32BE(p);
      if (s0.toString("latin1", p + 4, p + 8) === "uuid") proof = s0.subarray(p, p + size);
      p += size;
    }
    t = Date.now();
    const copies = verifySegmentProofs(store, init, [new Uint8Array(Buffer.concat([s0, ...Array(4000).fill(proof)])), ...segments.slice(1)]);
    expect(copies.problems[0]!.message).toMatch(/segment 1 carries 4001 proofs for 1 signed tree/);
    expect(Date.now() - t).toBeLessThan(5_000);
  });

  it("refuses a stream with no media segments", async () => {
    const { init } = await load(HLS);
    const r = verifySegmentProofs(extractBmffStore(init), init, []);
    expect(r.status).toBe("invalid");
    expect(r.problems[0]!.message).toMatch(/no media segments/);
  });
});

describe.skipIf(!hasFfmpeg)("a low frame rate clip with B-frames", () => {
  let dir: string;
  const ff = (args: string[]) => {
    const r = spawnSync("ffmpeg", ["-nostdin", "-loglevel", "error", "-y", ...args]);
    if (r.status !== 0) throw new Error(`ffmpeg failed: ${r.stderr}`);
  };
  beforeAll(async () => {
    dir = await mkdtemp(join(tmpdir(), "pp-r12-lead-"));
    ff(["-f", "lavfi", "-i", "testsrc2=size=160x120:rate=10", "-f", "lavfi", "-i", "sine=frequency=440:sample_rate=48000", "-t", "2",
      "-c:v", "libx264", "-preset", "veryfast", "-g", "5", "-bf", "2", "-pix_fmt", "yuv420p", "-c:a", "aac", "-ac", "1", "-shortest", join(dir, "src.mp4")]);
  }, 60_000);
  afterAll(async () => rm(dir, { recursive: true, force: true }));
  const start = async (file: string) => {
    const { mp4Tracks } = await import("@provenancepath/forensics");
    const a = await readAsset(join(dir, file));
    return mp4Tracks(a.bytes)![0]!.start;
  };

  it("reads FFmpeg's HLS and MP4Box's DASH of it as starting on time", async () => {
    ff(["-i", join(dir, "src.mp4"), "-map", "0", "-c", "copy", "-f", "hls", "-hls_segment_type", "fmp4", "-hls_time", "0.5", "-hls_playlist_type", "vod",
      "-hls_fmp4_init_filename", "init.mp4", "-hls_segment_filename", join(dir, "seg_%d.m4s"), join(dir, "index.m3u8")]);
    expect(await start("index.m3u8")).toBe(0);
    const box = spawnSync("MP4Box", ["-quiet", "-dash", "500", "-rap", "-segment-name", "d_", "-out", join(dir, "m.mpd"), join(dir, "src.mp4")]);
    if (box.error === undefined) expect(await start("m.mpd")).toBe(0);
  }, 60_000);

  it("still reads a real delay as one, unless it is exactly the B-frame wait", async () => {
    for (const [offset, expected] of [["0.25", 350], ["0.3", 400], ["0.35", 450]] as const) {
      ff(["-itsoffset", offset, "-i", join(dir, "src.mp4"), "-map", "0", "-c", "copy", join(dir, `late${offset}.mp4`)]);
      expect([offset, await start(`late${offset}.mp4`)]).toEqual([offset, expected]);
    }
  }, 60_000);
});
