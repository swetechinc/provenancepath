import sharp from "sharp";
import { readFile } from "node:fs/promises";
import { join } from "node:path";
import { beforeAll, describe, expect, it } from "vitest";
import { deriveVerdict, sha256Hex } from "@provenancepath/core";
import { extractStore, inspect, inspectStore } from "@provenancepath/forensics";
import { C2paVerifier } from "@provenancepath/verifier-c2pa";
import { ALL_CASES, ALL_FORMATS, DETACHED_CASES } from "@provenancepath/fixtures";

const CASES = [...ALL_CASES, ...DETACHED_CASES];
import { makeFixtureSet, type FixtureSet } from "./helpers.js";

let set: FixtureSet;
beforeAll(async () => {
  set = await makeFixtureSet();
});

describe("fixture factory", () => {
  it("produces the full matrix with an index and a trust anchor", () => {
    expect(set.index.fixtures).toHaveLength(CASES.length * ALL_FORMATS.length);
    expect(set.index.warning).toMatch(/TEST certificates/);
    expect(new Set(set.index.fixtures.map((f) => f.id)).size).toBe(set.index.fixtures.length);
  });

  it("records the hash of each file it wrote", async () => {
    for (const f of set.index.fixtures) {
      const bytes = await readFile(join(set.dir, f.file));
      expect(sha256Hex(bytes), f.id).toBe(f.sha256);
    }
  });

  // The fixtures are only useful if the real C2PA engine agrees with what the index promises.
  it.each(ALL_FORMATS.flatMap((fmt) => CASES.map((c) => `${fmt}-${c}`)))(
    "%s verifies as the index says",
    async (id) => {
      const rec = set.index.fixtures.find((f) => f.id === id)!;
      const result = await set.verifier.verify(await set.read(id), undefined, await set.options(id));
      expect({
        presence: result.presence,
        integrity: result.integrity,
        trust: result.trust,
        verdict: deriveVerdict(result),
      }).toEqual(rec.expected);
    },
  );

  it("without a trust policy, trust is unknown rather than untrusted", async () => {
    const r = await new C2paVerifier().verify(await set.read("jpeg-captured"));
    expect(r.integrity).toBe("valid");
    expect(r.trust).toBe("unknown");
  });

  it("labels the digital source type so a classifier can read it", async () => {
    const r = await set.verifier.verify(await set.read("png-ai-generated"));
    expect(r.activeManifest?.actions[0]).toMatchObject({
      action: "c2pa.created",
      digitalSourceType: "http://cv.iptc.org/newscodes/digitalsourcetype/trainedAlgorithmicMedia",
    });
  });

  it.each(ALL_FORMATS)("%s derived fixture links back to its parent manifest", async (fmt) => {
    const parent = await set.verifier.verify(await set.read(`${fmt}-ai-generated`));
    const child = await set.verifier.verify(await set.read(`${fmt}-derived`));
    expect(child.activeManifest?.label).not.toBe(parent.activeManifest?.label);
    const ing = child.activeManifest?.ingredients.find((i) => i.relationship === "parentOf");
    expect(ing?.activeManifest).toBe(parent.activeManifest?.label);
    expect(deriveVerdict(child, { history: [parent] })).toBe("re-signed");
  });
});

describe("carrier forensics on real signed files", () => {
  it.each(ALL_FORMATS)("%s: finds the store and agrees with the engine on manifest labels", async (fmt) => {
    for (const c of ["captured", "derived", "large-manifest"] as const) {
      const bytes = await set.read(`${fmt}-${c}`);
      const report = inspect(bytes);
      const result = await set.verifier.verify(bytes);
      expect(report.format).toBe(fmt);
      expect(report.wellFormed, `${fmt}-${c}: ${report.problems.join("; ")}`).toBe(true);
      expect(report.c2pa.present).toBe(true);
      expect([...report.c2pa.manifestLabels].sort()).toEqual([...result.manifestLabels].sort());
      const store = extractStore(bytes)!;
      expect(store.length).toBe(report.c2pa.storeLength);
      expect(inspectStore(store).isC2paStore).toBe(true);
    }
  });

  it("reassembles a JPEG store that spans several APP11 segments", async () => {
    const report = inspect(await set.read("jpeg-large-manifest"));
    expect(report.c2pa.ranges.length).toBeGreaterThan(1);
    expect(report.c2pa.storeLength).toBeGreaterThan(65_535);
  });

  it.each(ALL_FORMATS)("%s: stripped fixture keeps the coded image data", async (fmt) => {
    const a = inspect(await set.read(`${fmt}-captured`));
    const b = inspect(await set.read(`${fmt}-stripped`));
    expect(b.c2pa.present).toBe(false);
    expect(b.wellFormed, b.problems.join("; ")).toBe(true);
    expect(b.essenceSha256).toBe(a.essenceSha256);
  });

  it.each(ALL_FORMATS)("%s: tampered fixture still decodes, so pipelines can process it", async (fmt) => {
    const { info } = await sharp(await set.read(`${fmt}-tampered`)).raw().toBuffer({ resolveWithObject: true });
    expect([info.width, info.height]).toEqual([320, 240]);
  });

  it.each(ALL_FORMATS)("%s: tampered fixture changes the coded image data but not the store", async (fmt) => {
    const a = inspect(await set.read(`${fmt}-captured`));
    const b = inspect(await set.read(`${fmt}-tampered`));
    expect(b.wellFormed, b.problems.join("; ")).toBe(true);
    expect(b.c2pa.storeSha256).toBe(a.c2pa.storeSha256);
    expect(b.essenceSha256).not.toBe(a.essenceSha256);
  });

  it("reports unknown containers without throwing", () => {
    const r = inspect(Buffer.from("BM6\x00\x00\x00....."));
    expect(r.format).toBe("unknown");
    expect(r.c2pa.present).toBe(false);
  });
});

describe("default cases", () => {
  it("leaves the remote and sidecar cases out unless they are asked for", async () => {
    const { mkdtemp } = await import("node:fs/promises");
    const { tmpdir } = await import("node:os");
    const { generateFixtures } = await import("@provenancepath/fixtures");
    const index = await generateFixtures({ outDir: await mkdtemp(join(tmpdir(), "pp-default-")), formats: ["jpeg"] });
    expect(index.fixtures.map((f) => f.case).sort()).toEqual([...ALL_CASES].sort());
    expect(index.remoteManifests).toBeUndefined();
  }, 60_000);
});
