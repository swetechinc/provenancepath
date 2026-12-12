import { spawnSync } from "node:child_process";
import { mkdtemp, readFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import sharp from "sharp";
import { beforeAll, describe, expect, it } from "vitest";
import { diagnose, type Observation } from "@provenancepath/core";
import { generateFixtures } from "@provenancepath/fixtures";
import { observe, parseConfig, pixelFingerprint, run } from "@provenancepath/runner";
import { C2paVerifier } from "@provenancepath/verifier-c2pa";

const rgb = (w: number, h: number) => {
  const data = Buffer.alloc(w * h * 3);
  for (let i = 0; i < data.length; i++) data[i] = (i * 37) % 251;
  return sharp(data, { raw: { width: w, height: h, channels: 3 } });
};

describe("pixel fingerprint", () => {
  it("is the same for a lossless re-compression and different for a lossy one", async () => {
    const png = await rgb(40, 30).png({ compressionLevel: 0 }).toBuffer();
    const smaller = await sharp(png).png({ compressionLevel: 9, adaptiveFiltering: true }).toBuffer();
    const lossless = await sharp(png).webp({ lossless: true }).toBuffer();
    const lossy = await sharp(png).webp({ quality: 60 }).toBuffer();
    expect(Buffer.compare(png, smaller)).not.toBe(0);
    const [a, b, c, d] = await Promise.all([pixelFingerprint(png, "png"), pixelFingerprint(smaller, "png"), pixelFingerprint(lossless, "webp"), pixelFingerprint(lossy, "webp")]);
    expect(a).toMatchObject({ width: 40, height: 30, frames: 1, depth: 8 });
    expect(b!.sha256).toBe(a!.sha256);
    expect(c!.sha256).toBe(a!.sha256);
    expect(d!.sha256).not.toBe(a!.sha256);
  });

  it("ignores how pixels are stored: palette or truecolour, grey or RGB, with or without alpha", async () => {
    const grey = Buffer.alloc(16 * 16, 0);
    for (let i = 0; i < grey.length; i++) grey[i] = i % 2 ? 0 : 255;
    const g = sharp(grey, { raw: { width: 16, height: 16, channels: 1 } });
    const asGrey = await g.clone().png().toBuffer();
    const asRgb = await g.clone().toColourspace("srgb").png().toBuffer();
    const asPalette = await g.clone().png({ palette: true, colours: 2 }).toBuffer();
    const fps = await Promise.all([asGrey, asRgb, asPalette].map((b) => pixelFingerprint(b, "png")));
    expect(new Set(fps.map((f) => f!.sha256)).size).toBe(1);
  });

  it("tells 16-bit from 8-bit, and skips what it cannot decode", async () => {
    const eight = await rgb(8, 8).png().toBuffer();
    const sixteen = await rgb(8, 8).toColourspace("rgb16").png().toBuffer();
    const [a, b] = await Promise.all([pixelFingerprint(eight, "png"), pixelFingerprint(sixteen, "png")]);
    expect(b!.depth).toBe(16);
    expect(b!.sha256).not.toBe(a!.sha256);
    expect(await pixelFingerprint(Buffer.from("<svg xmlns='http://www.w3.org/2000/svg'/>"), "svg")).toBeUndefined();
    expect(await pixelFingerprint(Buffer.from("not an image"), "png")).toBeUndefined();
    expect(await pixelFingerprint(new Uint8Array(16), "mp4")).toBeUndefined();
  });

  it("counts every frame of an animation", async () => {
    const frame = (v: number) => sharp({ create: { width: 4, height: 4, channels: 3, background: { r: v, g: v, b: v } } }).png().toBuffer();
    const frames = await Promise.all([frame(0), frame(255)]);
    const gif = await sharp(frames, { join: { animated: true } }).gif().toBuffer();
    const fp = await pixelFingerprint(gif, "gif");
    expect(fp).toMatchObject({ width: 4, height: 4, frames: 2 });
  });
});

describe("diagnosis with decoded pixels", () => {
  let dir: string;
  let verifier: C2paVerifier;
  let png: Uint8Array;
  beforeAll(async () => {
    dir = await mkdtemp(join(tmpdir(), "pp-r7-"));
    await generateFixtures({ outDir: join(dir, "fixtures"), formats: ["png"], cases: ["ai-generated"] });
    verifier = new C2paVerifier({ trustAnchors: [await readFile(join(dir, "fixtures", "trust", "anchors.pem"), "utf8")] });
    png = new Uint8Array(await readFile(join(dir, "fixtures", "png", "ai-generated.png")));
  });

  it("names a lossless conversion that drops the credential", async () => {
    const before = await observe("original", png, verifier);
    const webp = await observe("convert", new Uint8Array(await sharp(png).webp({ lossless: true }).toBuffer()), verifier);
    const lossy = await observe("convert", new Uint8Array(await sharp(png).webp({ quality: 50 }).toBuffer()), verifier);
    const d = diagnose(before, webp);
    expect(d).toMatchObject({ cause: "stripped-lossless", pixelsChanged: false, formatChanged: { from: "png", to: "webp" } });
    expect(d.summary).toMatch(/without changing a single pixel/);
    expect(diagnose(before, lossy)).toMatchObject({ cause: "stripped-and-reencoded", pixelsChanged: true });
  });

  it("names a lossless re-compression that keeps a now-stale manifest", async () => {
    const before = await observe("original", png, verifier);
    // Recompress the IDAT data and keep every other chunk, the way OptiPNG does.
    const after: Observation = { ...before, step: "optimize", carrier: { ...before.carrier, fileSha256: "other", essenceSha256: "other" }, verification: { ...before.verification, integrity: "invalid" } };
    const d = diagnose(before, after);
    expect(d).toMatchObject({ cause: "carried-lossless", pixelsChanged: false, storeChanged: false });
    // Without a pixel fingerprint the old answer stands.
    const { pixels: _p, ...noPixels } = after;
    expect(diagnose(before, noPixels).cause).toBe("carried-reencoded");
    // Different pixels outrank an unchanged essence hash, which can miss how a file assembles its picture.
    const repainted: Observation = { ...after, carrier: { ...after.carrier, essenceSha256: before.carrier.essenceSha256 }, pixels: { ...before.pixels!, sha256: "other" } };
    expect(diagnose(before, repainted).cause).toBe("carried-reencoded");
    const sameEssence: Observation = { ...repainted, pixels: before.pixels };
    expect(diagnose(before, sameEssence).cause).toBe("carried-container-rewritten");
    // A dropped colour profile is named, since the picture may then display differently.
    const noProfile: Observation = { ...after, pixels: { ...before.pixels!, icc: null } };
    const withProfile: Observation = { ...before, pixels: { ...before.pixels!, icc: "a".repeat(64) } };
    const p = diagnose(withProfile, noProfile);
    expect(p).toMatchObject({ cause: "carried-lossless", profileChanged: true });
    expect(p.summary).toMatch(/removed the colour profile/);
  });

  it.skipIf(spawnSync("optipng", ["-v"]).error !== undefined)("OptiPNG keeps every pixel but breaks the credential", async () => {
    const report = await run(
      parseConfig(
        {
          version: 1,
          inputs: [{ fixtures: "fixtures" }],
          pipelines: [{ name: "optipng", steps: [{ name: "optipng", use: "command", with: { run: ["optipng", "-quiet", "-out", "{output}", "{input}"], outputExt: "png" } }], expect: [{ id: "never-looks-tampered", at: "each", causeNot: ["carried-lossless"] }] }],
        },
        dir,
      ),
    );
    const step = report.cases[0]!.steps[0]!;
    expect(step.diagnosis).toMatchObject({ cause: "carried-lossless", pixelsChanged: false });
    expect(report.cases[0]!.status).toBe("fail");
    // A config written before the lossless causes existed still catches it.
    const old = await run(
      parseConfig(
        {
          version: 1,
          inputs: [{ fixtures: "fixtures" }],
          pipelines: [{ name: "optipng", steps: [{ name: "optipng", use: "command", with: { run: ["optipng", "-quiet", "-out", "{output}", "{input}"], outputExt: "png" } }], expect: [{ id: "never-looks-tampered", at: "each", causeNot: ["carried-reencoded"] }] }],
        },
        dir,
      ),
    );
    expect(old.cases[0]!.status).toBe("fail");
  });
});

describe("pixel fingerprint and colour profiles (review)", () => {
  it("does not let a colour conversion or a dropped profile pass as identical pixels", async () => {
    const p3 = await rgb(24, 24).withIccProfile("p3").png().toBuffer();
    const a = (await pixelFingerprint(p3, "png"))!;
    // What sharp and Next.js do to a non-sRGB upload by default: convert to sRGB. Different samples, same look.
    const converted = await sharp(p3).png().toBuffer();
    expect((await pixelFingerprint(converted, "png"))!.sha256).not.toBe(a.sha256);
    // The same stored samples without the profile: the samples match, and the profile change is recorded on its own.
    const raw = await sharp(p3).keepIccProfile().raw().toBuffer({ resolveWithObject: true });
    const noProfile = (await pixelFingerprint(await sharp(raw.data, { raw: { width: raw.info.width, height: raw.info.height, channels: raw.info.channels } }).png().toBuffer(), "png"))!;
    expect(noProfile.sha256).toBe(a.sha256);
    expect(a.icc).toMatch(/^[0-9a-f]{64}$/);
    expect(noProfile.icc).toBeNull();
    // Re-compressing with the profile kept is identical.
    const recompressed = await sharp(p3).keepIccProfile().png({ compressionLevel: 9 }).toBuffer();
    expect((await pixelFingerprint(recompressed, "png"))!.sha256).toBe(a.sha256);
  });

  it("fingerprints CMYK in its own four bands", async () => {
    const cmyk = await rgb(8, 8).toColourspace("cmyk").jpeg({ quality: 100 }).toBuffer();
    expect((await sharp(cmyk).metadata()).space).toBe("cmyk");
    expect(await pixelFingerprint(cmyk, "jpeg")).toMatchObject({ width: 8, height: 8, depth: 8 });
    // Lossless re-compression of CMYK keeps the hash.
    const tiff = await sharp(cmyk).pipelineColourspace("cmyk").toColourspace("cmyk").tiff({ compression: "none" }).toBuffer();
    const deflated = await sharp(tiff).pipelineColourspace("cmyk").toColourspace("cmyk").tiff({ compression: "deflate" }).toBuffer();
    expect((await sharp(deflated).metadata()).space).toBe("cmyk");
    expect((await pixelFingerprint(deflated, "tiff"))!.sha256).toBe((await pixelFingerprint(tiff, "tiff"))!.sha256);
  });

  it.skipIf(spawnSync("convert", ["-version"]).error !== undefined)("tells close CMYK values apart", async () => {
    const out = await mkdtemp(join(tmpdir(), "pp-cmyk-"));
    const hashes: string[] = [];
    for (const c of [101, 102]) {
      const file = join(out, `${c}.tif`);
      const r = spawnSync("convert", ["-size", "8x8", "-colorspace", "cmyk", `xc:cmyk(${c},100,100,100)`, "-depth", "8", "-compress", "none", file]);
      expect(r.status).toBe(0);
      const fp = await pixelFingerprint(await readFile(file), "tiff");
      expect(fp).toBeDefined();
      hashes.push(fp!.sha256);
    }
    expect(hashes[0]).not.toBe(hashes[1]);
  });

  it("counts frame timing as part of an animation", async () => {
    const frame = (v: number) => sharp({ create: { width: 4, height: 4, channels: 3, background: { r: v, g: v, b: v } } }).png().toBuffer();
    const frames = await Promise.all([frame(0), frame(255)]);
    const fast = await sharp(frames, { join: { animated: true } }).gif({ delay: [100, 100] }).toBuffer();
    const slow = await sharp(frames, { join: { animated: true } }).gif({ delay: [500, 500] }).toBuffer();
    expect((await pixelFingerprint(fast, "gif"))!.sha256).not.toBe((await pixelFingerprint(slow, "gif"))!.sha256);
  });

  it("counts the EXIF orientation, which changes how the picture displays", async () => {
    // Same stored samples, one with an orientation tag.
    const upright = await rgb(8, 6).png().toBuffer();
    const rotated = await rgb(8, 6).withMetadata({ orientation: 6 }).png().toBuffer();
    expect((await sharp(rotated).metadata()).orientation).toBe(6);
    const a = (await pixelFingerprint(upright, "png"))!;
    const b = (await pixelFingerprint(rotated, "png"))!;
    expect(b.sha256).not.toBe(a.sha256);
  });

  it("does not fingerprint an animated PNG, whose later frames sharp cannot decode", async () => {
    const png = await rgb(4, 4).png().toBuffer();
    expect(await pixelFingerprint(png, "png")).toBeDefined();
    // Insert an acTL chunk after IHDR (8-byte signature + 25-byte IHDR chunk).
    const acTL = Buffer.from([0, 0, 0, 8, ...Buffer.from("acTL"), 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0]);
    const apng = Buffer.concat([png.subarray(0, 33), acTL, png.subarray(33)]);
    expect(await pixelFingerprint(apng, "png")).toBeUndefined();
  });
});
