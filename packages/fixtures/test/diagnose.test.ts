import { execFileSync } from "node:child_process";
import { mkdtemp, readFile, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import sharp from "sharp";
import { beforeAll, describe, expect, it } from "vitest";
import { deriveVerdicts, diagnose, type Observation } from "@provenancepath/core";
import { inspect, stripC2pa, tamperEssence } from "@provenancepath/forensics";
import { makeFixtureSet, type FixtureSet } from "./helpers.js";

let set: FixtureSet;
beforeAll(async () => {
  set = await makeFixtureSet();
});

async function observe(step: string, bytes: Uint8Array): Promise<Observation> {
  return { step, carrier: inspect(bytes), verification: await set.verifier.verify(bytes) };
}

/** ImageMagick's command and major version, if installed. IM 7 ships `magick`; IM 6 ships `convert`. */
function imageMagick(): { bin: string; major: number } | undefined {
  for (const bin of ["magick", "convert"]) {
    try {
      const m = /ImageMagick (\d+)\./.exec(execFileSync(bin, ["-version"], { encoding: "utf8" }));
      if (m) return { bin, major: Number(m[1]) };
    } catch {
      /* not installed */
    }
  }
  return undefined;
}
const IM = imageMagick();

/** Insert a JPEG COM segment right after SOI, ahead of the APP11 carrier, as some tools do with APP0/COM. */
function insertComment(jpeg: Uint8Array, text = "edited"): Buffer {
  const payload = Buffer.from(text, "latin1");
  const seg = Buffer.alloc(4 + payload.length);
  seg.writeUInt16BE(0xfffe, 0);
  seg.writeUInt16BE(payload.length + 2, 2);
  payload.copy(seg, 4);
  return Buffer.concat([jpeg.subarray(0, 2), seg, jpeg.subarray(2)]);
}

describe("diagnosing what a step did to the credential", () => {
  it("byte copy -> unchanged", async () => {
    const a = await set.read("jpeg-captured");
    const d = diagnose(await observe("original", a), await observe("copy", Buffer.from(a)));
    expect(d.cause).toBe("unchanged");
    expect(d.severity).toBe("ok");
  });

  it.each(["jpeg", "png", "webp"])("%s metadata-only strip -> stripped-container-only", async (fmt) => {
    const a = await set.read(`${fmt}-captured`);
    const d = diagnose(await observe("original", a), await observe("strip", stripC2pa(a)));
    expect(d.cause).toBe("stripped-container-only");
    expect(d.essenceChanged).toBe(false);
    expect(d.remediation).toBeTruthy();
  });

  it.each(["jpeg", "png", "webp"] as const)("%s sharp resize -> stripped-and-reencoded", async (fmt) => {
    const a = await set.read(`${fmt}-captured`);
    const out = await sharp(a).resize({ width: 100 }).toFormat(fmt).toBuffer();
    const d = diagnose(await observe("original", a), await observe("resize", out));
    expect(d.cause).toBe("stripped-and-reencoded");
    expect(d.severity).toBe("error");
  });

  it("sharp JPEG -> WebP conversion is reported as a format change", async () => {
    const a = await set.read("jpeg-captured");
    const out = await sharp(a).webp().toBuffer();
    const d = diagnose(await observe("original", a), await observe("to-webp", out));
    expect(d.cause).toBe("stripped-and-reencoded");
    expect(d.formatChanged).toEqual({ from: "jpeg", to: "webp" });
    expect(d.summary).toMatch(/JPEG to WEBP/);
  });

  it("a segment inserted ahead of the manifest -> carried-container-rewritten", async () => {
    const a = await set.read("jpeg-captured");
    const next = await observe("annotate", insertComment(a));
    expect(next.verification.integrity).toBe("invalid");
    const d = diagnose(await observe("original", a), next);
    expect(d.cause).toBe("carried-container-rewritten");
    expect(d.essenceChanged).toBe(false);
    expect(d.storeChanged).toBe(false);
    expect(d.structuralChanges).toContainEqual({ kind: "added", id: "COM", beforeCarrier: true });
    expect(d.summary).toMatch(/\+COM before the manifest/);
  });

  it.each(["jpeg", "png", "webp"])("%s pixel edit with the old manifest kept -> carried-reencoded", async (fmt) => {
    const a = await set.read(`${fmt}-captured`);
    const d = diagnose(await observe("original", a), await observe("edit", tamperEssence(a)));
    expect(d.cause).toBe("carried-reencoded");
    expect(d.summary).toMatch(/reads as tampered/);
  });

  it.each(["jpeg", "png", "webp"])("%s re-signed derivative -> re-signed", async (fmt) => {
    const d = diagnose(
      await observe("original", await set.read(`${fmt}-ai-generated`)),
      await observe("thumbnail", await set.read(`${fmt}-derived`)),
    );
    expect(d.cause).toBe("re-signed");
    expect(d.severity).toBe("ok");
  });

  it("an unrelated credential -> replaced", async () => {
    const d = diagnose(
      await observe("original", await set.read("jpeg-captured")),
      await observe("swap", await set.read("jpeg-untrusted-signer")),
    );
    expect(d.cause).toBe("replaced");
  });

  it("tampered input -> already-broken, not blamed on the step", async () => {
    const t = await set.read("jpeg-tampered");
    const d = diagnose(await observe("upload", t), await observe("resize", await sharp(t).resize(50).jpeg().toBuffer()));
    expect(d.cause).toBe("already-broken");
  });

  it("tamperEssence and stripC2pa never modify their input", async () => {
    const a = await set.read("jpeg-captured");
    const copy = Buffer.from(a);
    tamperEssence(a);
    stripC2pa(a);
    expect(Buffer.compare(a, copy)).toBe(0);
  });

  it("pipeline verdicts: original, re-signed thumbnail, then a CDN that strips it", async () => {
    const original = await set.read("webp-ai-generated");
    const thumb = await set.read("webp-derived");
    const cdn = await sharp(thumb).webp({ quality: 60 }).toBuffer();
    const obs = [await observe("upload", original), await observe("thumbnail", thumb), await observe("cdn", cdn)];
    expect(deriveVerdicts(obs)).toEqual(["verified", "re-signed", "stripped"]);
  });

  it.skipIf(!IM)("ImageMagick JPEG re-encode: IM 6 keeps the stale manifest, IM 7 drops it", async () => {
    const dir = await mkdtemp(join(tmpdir(), "pp-im-"));
    const input = join(dir, "in.jpg");
    const output = join(dir, "out.jpg");
    await writeFile(input, await set.read("jpeg-captured"));
    execFileSync(IM!.bin, [input, "-resize", "50%", output]);
    const d = diagnose(await observe("original", await readFile(input)), await observe("imagemagick", await readFile(output)));
    if (IM!.major >= 7) {
      expect(d.cause).toBe("stripped-and-reencoded");
    } else {
      expect(d.cause).toBe("carried-reencoded");
      expect(d.storeChanged).toBe(false);
    }
  });
});
