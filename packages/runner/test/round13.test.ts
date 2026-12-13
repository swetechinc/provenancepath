/** Round 13: audio files (MP3, WAV, FLAC and M4A). */
import { spawnSync } from "node:child_process";
import { mkdtemp, readFile, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { beforeAll, describe, expect, it } from "vitest";
import { compareTracks, deriveVerdict, diagnose, essenceNoun, sampleUnit, isAudio, isTimed, sniffFormat, type Observation } from "@provenancepath/core";
import { baseAudio, generateFixtures, KNOWN_FORMATS, syntheticWav } from "@provenancepath/fixtures";
import { extractStore, inspect, leadingId3, stripC2pa, tamperEssence, trimAudio } from "@provenancepath/forensics";
import { COMPAT_TOOLS, observe, parseConfig, run } from "@provenancepath/runner";
import { C2paVerifier } from "@provenancepath/verifier-c2pa";

const enc = (s: string) => new TextEncoder().encode(s);
const cat = (...a: Uint8Array[]) => new Uint8Array(Buffer.concat(a));
const syncsafe = (n: number) => Uint8Array.of((n >> 21) & 0x7f, (n >> 14) & 0x7f, (n >> 7) & 0x7f, n & 0x7f);
const hasFfmpeg = spawnSync("ffmpeg", ["-version"]).error === undefined;

/** An ID3v2.4 tag holding the given frames. */
const id3 = (frames: Uint8Array[], flags = 0) => {
  const body = cat(...frames);
  return cat(enc("ID3"), Uint8Array.of(4, 0, flags), syncsafe(body.length), body);
};
const frame = (id: string, body: Uint8Array, flags = 0) => cat(enc(id), syncsafe(body.length), Uint8Array.of(0, flags), body);
const text = (id: string, s: string) => frame(id, cat(Uint8Array.of(3), enc(s)));

/** Unsynchronise a byte string: a 0x00 goes after every 0xFF that a 0x00 or 0xE0 and up follows, or that ends it. */
function unsync(b: Uint8Array): Uint8Array {
  const out: number[] = [];
  for (let i = 0; i < b.length; i++) {
    out.push(b[i]!);
    if (b[i] === 0xff && (i + 1 === b.length || b[i + 1]! >= 0xe0 || b[i + 1] === 0)) out.push(0);
  }
  return Uint8Array.from(out);
}

/** Rewrite a file's leading ID3v2.4 tag the way MP3Gain does: unsynchronisation flag set, every frame unsynchronised, no padding. */
function unsynchronisedV24(bytes: Uint8Array): Uint8Array {
  const tag = leadingId3(bytes).tags[0]!;
  const frames = tag.frames.map((f) => frame(f.id, unsync(f.body!)));
  return cat(id3(frames, 0x80), bytes.subarray(tag.offset + tag.length));
}

/** Put a title frame at the front of a file's first ID3 tag, as a tag editor would. */
function addTitle(bytes: Uint8Array, title = "Edited"): Uint8Array {
  const f = text("TIT2", title);
  const size = ((bytes[6]! & 0x7f) << 21) | ((bytes[7]! & 0x7f) << 14) | ((bytes[8]! & 0x7f) << 7) | (bytes[9]! & 0x7f);
  return cat(bytes.subarray(0, 6), syncsafe(size + f.length), f, bytes.subarray(10));
}

describe("recognising audio files", () => {
  it("sniffs MP3 with and without an ID3 tag, WAV, FLAC (also behind an ID3 tag) and M4A", async () => {
    const mp3 = await baseAudio("mp3");
    const flac = await baseAudio("flac");
    expect(sniffFormat(mp3)).toBe("mp3");
    expect(sniffFormat(cat(id3([text("TIT2", "x")]), mp3))).toBe("mp3");
    expect(sniffFormat(cat(id3([text("TIT2", "x")]), flac))).toBe("flac");
    expect(sniffFormat(flac)).toBe("flac");
    expect(sniffFormat(syntheticWav())).toBe("wav");
    expect(sniffFormat(await baseAudio("m4a"))).toBe("m4a");
    // An ID3 tag in front of something else, or one lone MPEG header, is not MP3.
    expect(sniffFormat(cat(id3([text("TIT2", "x")]), enc("hello world, this is text")))).toBe("unknown");
    expect(sniffFormat(cat(mp3.subarray(0, 4), new Uint8Array(400)))).toBe("unknown");
    expect(isAudio("m4a") && isAudio("mp3") && !isAudio("mp4")).toBe(true);
    expect(isTimed("wav") && isTimed("mov") && !isTimed("png")).toBe(true);
    expect(KNOWN_FORMATS).toEqual(expect.arrayContaining(["mp3", "wav", "flac", "m4a"]));
  });
});

describe("reading audio apart from its tags", () => {
  it("summarises an MP3 as one audio track of MPEG frames, leaving out the Xing frame and tags at either end", async () => {
    const mp3 = new Uint8Array(await baseAudio("mp3"));
    const plain = inspect(mp3);
    expect(plain.format).toBe("mp3");
    expect(plain.wellFormed).toBe(true);
    expect(plain.tracks).toHaveLength(1);
    expect(plain.tracks![0]).toMatchObject({ kind: "audio", codec: "mp3" });
    // ffmpeg writes a Xing (Info) frame first; it is not counted as audio.
    expect(plain.tracks![0]!.samples).toBe(78);
    const v1 = cat(enc("TAG"), new Uint8Array(125));
    const ape = (() => {
      const footer = Buffer.alloc(32);
      footer.write("APETAGEX", 0, "latin1");
      footer.writeUInt32LE(2000, 8);
      footer.writeUInt32LE(32, 12);
      return footer;
    })();
    const tagged = inspect(cat(id3([text("TIT2", "Song"), text("TPE1", "Someone")]), mp3, ape, v1));
    expect(tagged.essenceSha256).toBe(plain.essenceSha256);
    expect(tagged.wellFormed).toBe(true);
    expect(tagged.structure.map((u) => u.id)).toEqual(["ID3v2.4", "ID3:TIT2", "ID3:TPE1", "audio", "APE", "ID3v1"]);
  });

  it("finds the manifest in the GEOB frame, also in an unsynchronised ID3v2.4 tag, and strips only that frame", async () => {
    const dir = await mkdtemp(join(tmpdir(), "pp-r13-a-"));
    await generateFixtures({ outDir: dir, formats: ["mp3", "flac"], cases: ["captured"] });
    for (const f of ["mp3/captured.mp3", "flac/captured.flac"]) {
      const signed = new Uint8Array(await readFile(join(dir, f)));
      const r = inspect(signed);
      expect(r.c2pa.present).toBe(true);
      expect(r.c2pa.manifestLabels).toHaveLength(1);
      expect(r.structure.find((u) => u.c2pa)?.id).toBe("ID3:GEOB");
      const store = extractStore(signed)!;
      expect(store.length).toBe(r.c2pa.storeLength);
      const stripped = stripC2pa(signed);
      const s = inspect(stripped);
      expect(s.c2pa.present).toBe(false);
      expect(s.essenceSha256).toBe(r.essenceSha256);
      expect(s.format).toBe(r.format);
    }
    // MP3Gain writes ID3v2.4 tags with the unsynchronisation flag set; the frame is still found.
    // The tag is rewritten unsynchronised for real: setting the flag alone would make any 0xFF 0x00
    // the signature happens to contain read as an inserted byte, and fail about one run in forty.
    const signed = new Uint8Array(await readFile(join(dir, "mp3/captured.mp3")));
    const flagged = unsynchronisedV24(signed);
    expect(flagged[5]).toBe(0x80);
    expect(inspect(flagged).c2pa.present).toBe(true);
    expect(leadingId3(flagged).tags[0]!.frames[0]!.id).toBe("GEOB");
    expect(Buffer.from(extractStore(flagged)!).equals(Buffer.from(extractStore(signed)!))).toBe(true);
    // A body with a false sync and a 0xFF 0x00 pair comes back byte for byte.
    const tricky = Uint8Array.from([0x00, 0xff, 0xe0, 0x01, 0xff, 0x00, 0x02, 0xff]);
    const withTricky = unsynchronisedV24(cat(id3([frame("PRIV", tricky)]), new Uint8Array(4)));
    expect(Buffer.from(leadingId3(withTricky).tags[0]!.frames[0]!.body!).equals(Buffer.from(tricky))).toBe(true);
  });

  it("reads a FLAC file's frames by their checksums, and a WAV file's PCM in 10 ms blocks", async () => {
    const flac = inspect(new Uint8Array(await baseAudio("flac")));
    expect(flac.wellFormed).toBe(true);
    expect(flac.tracks![0]).toMatchObject({ kind: "audio", codec: "flac" });
    expect(flac.tracks![0]!.samples).toBeGreaterThan(5);
    const wav = inspect(syntheticWav());
    expect(wav.tracks![0]).toMatchObject({ codec: "pcm", samples: 200 });
    // A tampered FLAC frame keeps a valid checksum, so the frame is still found.
    const t = inspect(tamperEssence(new Uint8Array(await baseAudio("flac"))));
    expect(t.wellFormed).toBe(true);
    expect(t.tracks![0]!.samples).toBe(flac.tracks![0]!.samples);
    expect(t.essenceSha256).not.toBe(flac.essenceSha256);
  });

  it("cuts MP3 and WAV without re-encoding", async () => {
    const mp3 = new Uint8Array(await baseAudio("mp3"));
    const cut = inspect(trimAudio(mp3, 0.5));
    expect(cut.tracks![0]!.samples).toBe(39);
    const wav = inspect(trimAudio(syntheticWav(), 0.5));
    expect(wav.tracks![0]!.samples).toBe(100);
  });

  it("does not hang or throw on damaged audio", () => {
    const junk = cat(id3([text("TIT2", "x")]), new Uint8Array(5000).fill(0xff));
    expect(() => inspect(junk)).not.toThrow();
    const wav = syntheticWav();
    wav.writeUInt32LE(0xffffffff, 40);
    const r = inspect(wav);
    expect(r.wellFormed).toBe(false);
    const badFlac = cat(enc("fLaC"), Uint8Array.of(0x80, 0xff, 0xff, 0xff));
    expect(inspect(badFlac).wellFormed).toBe(false);
  });
});

describe("signed audio fixtures and what steps do to them", () => {
  let dir: string;
  let verifier: C2paVerifier;
  const fx = (f: string) => readFile(join(dir, "fixtures", f)).then((b) => new Uint8Array(b));
  const obs = async (step: string, bytes: Uint8Array): Promise<Observation> => observe(step, bytes, verifier);

  beforeAll(async () => {
    dir = await mkdtemp(join(tmpdir(), "pp-r13-"));
    await generateFixtures({ outDir: join(dir, "fixtures"), formats: ["mp3", "wav", "flac", "m4a"] });
    verifier = new C2paVerifier({ trustAnchors: [await readFile(join(dir, "fixtures", "trust", "anchors.pem"), "utf8")] });
  }, 120_000);

  it("signs every audio case and each reads as expected", async () => {
    const r = await run(parseConfig({ version: 1, inputs: [{ fixtures: "fixtures" }], pipelines: [{ name: "copy", steps: [{ name: "copy", use: "copy" }] }] }, dir));
    const ids = r.cases.map((c) => c.input.id);
    for (const id of ["mp3-captured", "wav-derived", "mp3-derived", "flac-tampered", "m4a-untrusted-signer"]) expect(ids).toContain(id);
    expect(ids).not.toContain("flac-derived");
    expect(ids).not.toContain("m4a-derived");
    for (const c of r.cases) expect([c.input.id, c.original?.verdict]).toEqual([c.input.id, c.input.expectedVerdict]);
  }, 120_000);

  it("tells a tag edit from an audio change when the manifest is kept", async () => {
    const signed = await fx("mp3/captured.mp3");
    const a = await obs("in", signed);
    const tagged = await obs("tag", addTitle(signed));
    expect(deriveVerdict(tagged.verification)).toBe("broken");
    const d = diagnose(a, tagged);
    expect(d.cause).toBe("carried-container-rewritten");
    expect(d.summary).toMatch(/kept the manifest and the audio, but rewrote the tags/);
    expect(d.remediation).toMatch(/Edit tags .* before signing/);
    expect(essenceNoun(d)).toBe("audio");
    const tampered = await obs("tamper", tamperEssence(signed));
    expect(diagnose(a, tampered).cause).toBe("carried-reencoded");
    expect(diagnose(a, tampered).summary).toMatch(/changed the coded audio/);
  }, 60_000);

  it("says the audio is untouched when only the carrier is removed, and names a cut", async () => {
    for (const f of ["mp3/captured.mp3", "wav/captured.wav", "flac/captured.flac", "m4a/captured.m4a"]) {
      const signed = await fx(f);
      const d = diagnose(await obs("in", signed), await obs("strip", stripC2pa(signed)));
      expect([f, d.cause]).toEqual([f, "stripped-container-only"]);
      expect(d.summary).toMatch(/without changing the coded audio/);
    }
    const signed = await fx("mp3/captured.mp3");
    const d = diagnose(await obs("in", signed), await obs("cut", trimAudio(signed, 0.5)));
    expect(d.cause).toBe("stripped-and-edited");
    expect(d.summary).toMatch(/edited the audio without re-encoding it \(audio: 39 of 78/);
    // A WAV cut that ends inside a 10 ms block still reads as a cut; new audio after the cut does not.
    const wav = await fx("wav/captured.wav");
    const inWav = await obs("in", wav);
    expect(diagnose(inWav, await obs("cut", trimAudio(wav, 0.5137))).cause).toBe("stripped-and-edited");
    const cut = trimAudio(wav, 0.5);
    const extended = new Uint8Array(Buffer.concat([cut, new Uint8Array(2000)]));
    const dv = new DataView(extended.buffer);
    dv.setUint32(4, extended.length - 8, true);
    dv.setUint32(40, dv.getUint32(40, true) + 2000, true);
    expect(diagnose(inWav, await obs("spliced", extended)).cause).toBe("stripped-and-reencoded");
  }, 60_000);

  it("recognises a re-signed cut as a new manifest with the original as parent", async () => {
    const parent = await obs("in", await fx("mp3/ai-generated.mp3"));
    const derived = await obs("derived", await fx("mp3/derived.mp3"));
    expect(diagnose(parent, derived).cause).toBe("re-signed");
    expect(derived.carrier.tracks![0]!.samples).toBe(39);
  }, 60_000);

  it("runs the installed tag editors in place, as the tool matrix does, and reads what each did", async () => {
    const expected: Record<string, string> = { id3v2: "stripped-container-only", eyed3: "carried-container-rewritten", mutagen: "carried-container-rewritten" };
    const tools = [];
    for (const t of COMPAT_TOOLS.filter((t) => t.id in expected)) if (await t.probe()) tools.push(t);
    for (const t of tools) {
      const op = (await t.operations())[0]!;
      const r = await run(
        parseConfig({ version: 1, inputs: [{ fixtures: "fixtures", formats: ["mp3"], cases: ["captured"] }], pipelines: [{ name: t.id, steps: [{ name: op.id, ...op.step }] }] }, dir),
      );
      expect([t.id, r.cases[0]!.steps[0]!.diagnosis?.cause]).toEqual([t.id, expected[t.id]]);
      expect(r.cases[0]!.steps[0]!.diagnosis?.summary).toMatch(/blocks|frames|audio/);
    }
    // On M4A the tags live in the movie box, so the fix is the movie one, not "edit tags before signing" alone.
    const mutagen = tools.find((t) => t.id === "mutagen");
    if (mutagen) {
      const op = (await mutagen.operations())[0]!;
      const r = await run(parseConfig({ version: 1, inputs: [{ fixtures: "fixtures", formats: ["m4a"], cases: ["captured"] }], pipelines: [{ name: "m", steps: [{ name: op.id, ...op.step }] }] }, dir));
      const d = r.cases[0]!.steps[0]!.diagnosis!;
      expect(d.cause).toBe("carried-container-rewritten");
      expect(d.remediation).toMatch(/fast-start, interleaving and tag edits/);
    }
  }, 120_000);

  it("words a step that takes an image out of audio as an image step, and names audio units", async () => {
    const jpegDir = await mkdtemp(join(tmpdir(), "pp-r13-j-"));
    await generateFixtures({ outDir: jpegDir, formats: ["jpeg"], cases: ["captured"] });
    const jpeg = stripC2pa(new Uint8Array(await readFile(join(jpegDir, "jpeg/captured.jpg"))));
    const d = diagnose(await obs("in", await fx("mp3/captured.mp3")), await obs("cover", jpeg));
    expect(d.summary).toMatch(/re-encoded the image/);
    expect(d.remediation).toMatch(/A transformed image needs/);
    const wav = await fx("wav/captured.wav");
    expect(diagnose(await obs("in", wav), await obs("cut", trimAudio(wav, 0.5))).summary).toMatch(/audio: 100 of 200 blocks kept/);
    expect(sampleUnit("audio", "flac")).toBe("frames");
    expect(sampleUnit("audio", "mp4a")).toBe("samples");
  }, 60_000);

  it.skipIf(!hasFfmpeg)("runs a pipeline over audio: ffmpeg's -c copy drops the credential but keeps the audio", async () => {
    const r = await run(
      parseConfig(
        {
          version: 1,
          inputs: [{ fixtures: "fixtures", formats: ["mp3", "wav", "flac", "m4a"], cases: ["captured"] }],
          pipelines: [
            {
              name: "ffmpeg-copy",
              steps: [{ name: "remux", use: "command", with: { run: ["ffmpeg", "-nostdin", "-loglevel", "error", "-y", "-i", "{input}", "-map", "0", "-c", "copy", "{output}"] } }],
            },
          ],
        },
        dir,
      ),
    );
    expect(r.cases).toHaveLength(4);
    for (const c of r.cases) expect([c.input.id, c.steps[0]!.diagnosis?.cause]).toEqual([c.input.id, "stripped-container-only"]);
  }, 120_000);
});

describe("the tool matrix", () => {
  it("lists the audio tools and the formats each operation claims", async () => {
    const ops = await Promise.all(COMPAT_TOOLS.map(async (t) => ({ tool: t.id, ops: await t.operations() })));
    const by = (tool: string) => ops.find((o) => o.tool === tool)!.ops;
    for (const t of ["lame", "sox", "id3v2", "eyed3", "mutagen", "mp3gain", "flac"]) expect(ops.map((o) => o.tool)).toContain(t);
    expect(by("ffmpeg").find((o) => o.id === "to-mp3")!.formats).toEqual(["mp3", "wav", "flac", "m4a"]);
    expect(by("control")[0]!.formats).toEqual(expect.arrayContaining(["mp3", "wav", "flac", "m4a"]));
  });

  it("accepts audio formats in the config", () => {
    expect(() => parseConfig({ version: 1, inputs: [{ fixtures: "f", formats: ["mp3", "wav", "flac", "m4a"] }], pipelines: [{ name: "p", steps: [{ name: "c", use: "copy" }] }] }, "/tmp")).not.toThrow();
  });
});

describe("audio input found by review", () => {
  let store: Uint8Array;
  const mp3 = () => baseAudio("mp3").then((b) => new Uint8Array(b));
  const geobBody = (s: Uint8Array) => cat(Uint8Array.of(0), enc("application/c2pa\0"), enc("\0"), enc("\0"), s);
  beforeAll(async () => {
    const dir = await mkdtemp(join(tmpdir(), "pp-r13-r-"));
    await generateFixtures({ outDir: dir, formats: ["mp3"], cases: ["captured"] });
    store = extractStore(new Uint8Array(await readFile(join(dir, "mp3/captured.mp3"))))!;
  }, 60_000);

  it("does not throw on a GEOB frame with a huge MIME type", async () => {
    const body = cat(Uint8Array.of(0), new Uint8Array(400_000).fill(0x61));
    const r = inspect(cat(id3([frame("GEOB", body)]), await mp3()));
    expect(r.c2pa.present).toBe(false);
  });

  it("finds the store in GEOB frames with a group byte, in ID3v2.2 GEO frames and after iTunes-style frame sizes", async () => {
    const audio = await mp3();
    // v2.4 grouping identity (0x40) puts one byte in front of the data.
    expect(inspect(cat(id3([frame("GEOB", cat(Uint8Array.of(7), geobBody(store)), 0x40)]), audio)).c2pa.present).toBe(true);
    // v2.2: three-letter ids and three-byte sizes; GEO starts with a NUL-terminated MIME type like GEOB.
    const g = geobBody(store);
    const v22 = cat(enc("GEO"), Uint8Array.of((g.length >> 16) & 0xff, (g.length >> 8) & 0xff, g.length & 0xff), g);
    expect(inspect(cat(enc("ID3"), Uint8Array.of(2, 0, 0), syncsafe(v22.length), v22, audio)).c2pa.present).toBe(true);
    // A v2.4 frame with a plain 32-bit size (200 = 0x000000c8, not syncsafe) in front of the GEOB frame.
    const title = cat(Uint8Array.of(3), new Uint8Array(199).fill(0x41));
    const itunes = cat(enc("TIT2"), Uint8Array.of(0, 0, 0, 200, 0, 0), title);
    const r = inspect(cat(id3([itunes, frame("GEOB", geobBody(store))]), audio));
    expect(r.c2pa.present).toBe(true);
    expect(r.wellFormed).toBe(true);
  });

  it("reads a whole-tag unsynchronised ID3v2.3 tag", async () => {
    const g = geobBody(store);
    const v23 = (id: string, body: Uint8Array) => cat(enc(id), Uint8Array.of((body.length >>> 24) & 0xff, (body.length >> 16) & 0xff, (body.length >> 8) & 0xff, body.length & 0xff, 0, 0), body);
    // A PRIV frame with false syncs in it, so the tag really needs unsynchronising.
    const f = cat(v23("PRIV", cat(enc("x\0"), Uint8Array.of(0xff, 0xfb, 0x90, 0xff, 0x00, 0xff, 0xe2))), v23("GEOB", g));
    // Unsynchronisation: a 0x00 after every 0xFF that is followed by 0x00 or a byte of 0xE0 or more, and at the end.
    const out: number[] = [];
    for (let i = 0; i < f.length; i++) {
      out.push(f[i]!);
      if (f[i] === 0xff && (i + 1 === f.length || f[i + 1]! >= 0xe0 || f[i + 1] === 0)) out.push(0);
    }
    expect(out.length).toBeGreaterThan(f.length);
    const bytes = cat(enc("ID3"), Uint8Array.of(3, 0, 0x80), syncsafe(out.length), Uint8Array.from(out), await mp3());
    const r = inspect(bytes);
    expect(r.c2pa.present).toBe(true);
    expect(Buffer.from(extractStore(bytes)!).equals(Buffer.from(store))).toBe(true);
  });

  it("leaves out a tag that only held the manifest when stripping", async () => {
    const audio = await mp3();
    const stripped = stripC2pa(cat(id3([frame("GEOB", geobBody(store))]), audio));
    expect(Buffer.from(stripped).equals(Buffer.from(audio))).toBe(true);
  });

  it("leaves out the Info frame of a CRC-protected MP3, where LAME writes it without room for the CRC", async () => {
    const audio = await mp3();
    const plain = inspect(audio).tracks![0]!;
    const crc = new Uint8Array(audio);
    crc[1] = crc[1]! & 0xfe; // protection bit off: the Info frame says it carries a CRC
    const t = inspect(crc).tracks![0]!;
    expect(t.samples).toBe(plain.samples);
    expect(t.presentation).toBe(plain.presentation);
  });

  it("keeps bytes after the RIFF container when stripping, and reads a WAV whose sizes were not filled in", () => {
    const w = syntheticWav();
    const tail = cat(enc("TAG"), new Uint8Array(125));
    const withTail = cat(w, tail);
    const stripped = stripC2pa(withTail);
    expect(Buffer.from(stripped.subarray(stripped.length - 128)).equals(Buffer.from(tail))).toBe(true);
    expect(inspect(stripped).essenceSha256).toBe(inspect(w).essenceSha256);
    const streamed = Buffer.from(w);
    streamed.writeUInt32LE(0xffffffff, 4);
    streamed.writeUInt32LE(0xffffffff, 40);
    const r = inspect(streamed);
    expect(r.tracks![0]!.samples).toBe(200);
    expect(r.essenceSha256).toBe(inspect(w).essenceSha256);
  });

  it("does not call a cut what changed the last full block of a WAV", () => {
    const w = syntheticWav();
    const before = inspect(w).tracks!;
    // 1 s exactly: 100 whole blocks, so the last block is full and must match.
    const cut = Buffer.from(trimAudio(w, 0.5));
    expect(compareTracks(before, inspect(cut).tracks!)[0]!.change).toBe("cut");
    cut[cut.length - 10] = cut[cut.length - 10]! ^ 0xff;
    expect(compareTracks(before, inspect(cut).tracks!)[0]!.change).not.toBe("cut");
  });

  it("names a cut of a WAV longer than 1,000 seconds", () => {
    const long = syntheticWav(1, 1100, 8000);
    const before = inspect(long).tracks!;
    expect(before[0]!.samples).toBe(110_000);
    expect(compareTracks(before, inspect(trimAudio(long, 0.5)).tracks!)[0]!.change).toBe("cut");
  }, 30_000);

  it("does not take an ID3 tag in front of PCM for MP3", () => {
    for (let seed = 1; seed <= 12; seed++) {
      const pcm = syntheticWav(seed, 1, 16000).subarray(44);
      for (let k = 0; k < pcm.length; k += 2) pcm.writeInt16LE(pcm.readInt16LE(k) >> 6, k); // quiet
      expect([seed, sniffFormat(cat(id3([text("TIT2", "x")]), pcm))]).toEqual([seed, "unknown"]);
    }
  });
});

// Keep the temporary WAV writer honest: 16-bit mono, 2 s at 16 kHz.
it("writes a plain PCM WAV", async () => {
  const w = syntheticWav();
  expect(w.length).toBe(44 + 64000);
  const dir = await mkdtemp(join(tmpdir(), "pp-r13-w-"));
  await writeFile(join(dir, "a.wav"), w);
  expect(sniffFormat(await readFile(join(dir, "a.wav")))).toBe("wav");
});
