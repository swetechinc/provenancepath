import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { beforeAll, describe, expect, it } from "vitest";
import { credentialHistory, formatHistory, type ManifestSummary, type VerificationResult } from "@provenancepath/core";
import { generateFixtures } from "@provenancepath/fixtures";
import { inspect, parseBmff } from "@provenancepath/forensics";
import { parseConfig, run } from "@provenancepath/runner";

const m = (label: string, ingredients: ManifestSummary["ingredients"] = [], extra: Partial<ManifestSummary> = {}): ManifestSummary => ({ label, actions: [], ingredients, ...extra });
const result = (active: ManifestSummary, others: ManifestSummary[]): VerificationResult =>
  ({ activeManifest: active, manifests: [active, ...others] }) as unknown as VerificationResult;

describe("credential history", () => {
  it("follows ingredients newest first, with how each relates to the one above", () => {
    const original = m("orig", [], {
      claimGenerator: "Camera/1.0",
      signer: { commonName: "Camera Co" },
      actions: [{ action: "c2pa.created", digitalSourceType: "http://cv.iptc.org/newscodes/digitalsourcetype/digitalCapture" }],
    });
    const edit = m("edit", [{ title: "photo.jpg", relationship: "parentOf", activeManifest: "orig" }, { title: "logo.png", relationship: "componentOf", activeManifest: "gone", failures: ["claimSignature.mismatch"] }], {
      signer: { commonName: "Editor", time: "2026-12-01T10:00:00Z" },
      actions: [{ action: "c2pa.edited" }],
    });
    const h = credentialHistory(result(edit, [original]));
    expect(h.map((e) => [e.depth, e.label, e.relationship])).toEqual([
      [0, "edit", undefined],
      [1, "orig", "parentOf"],
      [1, "gone", "componentOf"],
    ]);
    expect(h[1]).toMatchObject({ title: "photo.jpg", signer: "Camera Co", generator: "Camera/1.0", actions: ["c2pa.created [digitalCapture]"] });
    expect(h[2]).toMatchObject({ missing: true, problems: ["claimSignature.mismatch"] });
    expect(formatHistory(h)).toEqual([
      "edit · signed by Editor · 2026-12-01T10:00:00Z",
      "  c2pa.edited",
      "  parentOf: photo.jpg · signed by Camera Co",
      "    made with Camera/1.0",
      "    c2pa.created [digitalCapture]",
      "  componentOf: logo.png · manifest not in this file",
      "    ! claimSignature.mismatch",
    ]);
  });

  it("stops on a cycle and caps a crafted store", () => {
    const a = m("a", [{ activeManifest: "b" }]);
    const b = m("b", [{ activeManifest: "a" }]);
    expect(credentialHistory(result(a, [b])).map((e) => e.label)).toEqual(["a", "b"]);
    const wide = m("w", Array.from({ length: 500 }, (_, i) => ({ activeManifest: `x${i}` })));
    expect(credentialHistory(result(wide, [])).length).toBe(64);
    const chain = Array.from({ length: 40 }, (_, i) => m(`c${i}`, i < 39 ? [{ activeManifest: `c${i + 1}` }] : []));
    expect(credentialHistory(result(chain[0]!, chain.slice(1))).at(-1)!.depth).toBe(16);
    expect(credentialHistory({} as VerificationResult)).toEqual([]);
  });
});

describe("AVIF image data", () => {
  let avif: Uint8Array;
  beforeAll(async () => {
    const dir = await mkdtemp(join(tmpdir(), "pp-r9-"));
    await generateFixtures({ outDir: dir, formats: ["avif"], cases: ["captured"] });
    avif = new Uint8Array(readFileSync(join(dir, "avif", "captured.avif")));
  });

  it("hashes the image items, so metadata added to mdat is not an image change", () => {
    const mdat = parseBmff(avif).boxes.find((b) => b.type === "mdat")!;
    expect(mdat.offset + mdat.length).toBe(avif.length);
    // What ExifTool does: grow mdat with a metadata item the image items don't reference.
    const grown = new Uint8Array(avif.length + 100);
    grown.set(avif);
    new DataView(grown.buffer).setUint32(mdat.offset, mdat.length + 100);
    expect(inspect(grown).essenceSha256).toBe(inspect(avif).essenceSha256);
    // A change inside the image item is still a change.
    const changed = new Uint8Array(avif);
    changed[avif.length - 10]! ^= 0xff;
    expect(inspect(changed).essenceSha256).not.toBe(inspect(avif).essenceSha256);
  });
});

const hasExiftool = spawnSync("exiftool", ["-ver"]).error === undefined;

describe.skipIf(!hasExiftool)("ExifTool on AVIF", () => {
  it("is a container rewrite, like ExifTool on JPEG", async () => {
    const dir = await mkdtemp(join(tmpdir(), "pp-r9-exif-"));
    await generateFixtures({ outDir: join(dir, "fixtures"), formats: ["avif"], cases: ["captured"] });
    const r = await run(
      parseConfig(
        {
          version: 1,
          inputs: [{ fixtures: "fixtures" }],
          pipelines: [{ name: "tag", steps: [{ name: "tag", use: "command", with: { run: ["exiftool", "-q", "-o", "{output}", "-Artist=ProvenancePath", "{input}"] } }] }],
        },
        dir,
      ),
    );
    const step = r.cases[0]!.steps[0]!;
    expect(step.verdict).toBe("broken");
    expect(step.diagnosis?.cause).toBe("carried-container-rewritten");
    expect(step.diagnosis?.essenceChanged).toBe(false);
  });
});
