import { mkdtemp, readFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { beforeAll, describe, expect, it } from "vitest";
import { generateFixtures } from "@provenancepath/fixtures";
import { compareBaseline, strictDifferences, makeBaseline, parseConfig, readBaseline, run, writeBaseline, type LoadedConfig, type RunReport } from "@provenancepath/runner";

let dir: string;
beforeAll(async () => {
  dir = await mkdtemp(join(tmpdir(), "pp-r3-"));
  await generateFixtures({ outDir: join(dir, "fixtures"), formats: ["jpeg", "png"], cases: ["captured", "ai-generated"] });
});
const config = (doc: unknown): LoadedConfig => parseConfig(doc, dir);
const inputs = [{ fixtures: "fixtures" }];

describe("resign step and lineage", () => {
  it("resize then re-sign keeps lineage and disclosure, and the break counts as repaired", async () => {
    const report = await run(
      config({
        version: 1,
        inputs,
        pipelines: [
          {
            name: "p",
            steps: [
              { name: "resize", use: "sharp", with: { resize: { width: 96 } } },
              { name: "resign", use: "resign", with: { parent: "original", actions: ["c2pa.resized"] } },
            ],
            expect: [
              { id: "lineage", lineage: ["verified"] },
              { id: "kept", disclosureKept: true },
              { id: "dst", for: ["verified"], digitalSourceTypeKept: true },
              { id: "final", verdict: ["verified", "re-signed"] },
            ],
          },
        ],
      }),
    );
    expect(report.summary.total).toBe(4);
    expect(report.summary.failed).toBe(0);
    for (const c of report.cases) {
      const [resize, resign] = c.steps;
      expect(resize!.verdict).toBe("stripped");
      expect(resign!.lineage!.lineage).toBe("verified");
      expect(resign!.disclosure!.class).toBe(c.original!.disclosure!.class);
      expect(c.firstBreak).toMatchObject({ step: "resize", repairedAt: "resign" });
    }
    expect(report.summary.byBreakCause).toEqual({});
    const ai = report.cases.find((c) => c.input.id === "jpeg-ai-generated")!;
    expect(ai.steps[1]!.disclosure).toMatchObject({ class: "ai-generated", basis: "active-manifest" });
  });

  it("without keepSourceType the AI disclosure survives only through the ingredient chain", async () => {
    const report = await run(
      config({
        version: 1,
        inputs: [{ fixtures: "fixtures", cases: ["ai-generated"], formats: ["jpeg"] }],
        pipelines: [
          {
            name: "p",
            steps: [{ name: "resign", use: "resign", with: { keepSourceType: false } }],
            expect: [{ id: "dst", for: ["verified"], digitalSourceTypeKept: true }, { id: "class", disclosure: ["ai-generated", "ai-modified"] }],
          },
        ],
      }),
    );
    const step = report.cases[0]!.steps[0]!;
    expect(step.disclosure!.basis).toBe("ingredient-chain");
    expect(step.lineage!.lineage).toBe("verified");
    expect(report.cases[0]!.status).toBe("pass");
    expect(report.cases[0]!.expectations[0]!.message).toMatch(/ingredient/);
  });

  it("a resign step without a signer is a clear error", () => {
    expect(() => config({ version: 1, inputs, pipelines: [{ name: "p", steps: [{ name: "r", use: "resign", with: { parent: "later" } }], expect: [{ id: "x", verdict: ["verified"] }] }] })).toThrow(
      /parent/,
    );
  });
});

describe("baseline", () => {
  let failing: RunReport;
  beforeAll(async () => {
    failing = await run(
      config({ version: 1, inputs, pipelines: [{ name: "p", steps: [{ name: "cdn", use: "simulate", with: { action: "strip" } }], expect: [{ id: "survives", verdict: ["verified"] }] }] }),
    );
  });

  it("records each case and treats the same failure as known", async () => {
    const path = join(dir, "baseline.json");
    const b = await writeBaseline(path, failing);
    expect(Object.keys(b.cases)).toHaveLength(4);
    expect(Object.values(b.cases)[0]).toMatchObject({ status: "fail", breakCause: "stripped-container-only", breakStep: "cdn" });
    const read = await readBaseline(path);
    const cmp = compareBaseline(failing, read);
    expect(cmp.regressions).toHaveLength(0);
    expect(cmp.known).toHaveLength(4);
    expect(JSON.parse(await readFile(path, "utf8")).schema).toBe("provenancepath.baseline/v1");
  });

  it("reports a new failure, a different cause, fixed and missing cases", () => {
    const b = makeBaseline(failing);
    const [first, second, third] = Object.keys(b.cases);
    b.cases[first!] = { status: "pass" };
    b.cases[second!] = { ...b.cases[second!]!, breakCause: "stripped-and-reencoded" };
    b.cases["gone"] = { status: "pass" };
    const passing = { ...failing, cases: failing.cases.map((c) => (c.id === third ? { ...c, status: "pass" as const } : c)) };
    const cmp = compareBaseline(passing, b);
    expect(cmp.regressions.map((r) => r.id).sort()).toEqual([first, second].sort());
    expect(cmp.fixed.map((r) => r.id)).toEqual([third]);
    expect(cmp.missing).toEqual(["gone"]);
  });

  it("treats a different final verdict as a change, and flags new passing cases", () => {
    const b = makeBaseline(failing);
    const [first, second] = Object.keys(b.cases);
    // A failing case that now ends with another verdict is a regression, even with the same cause and step.
    b.cases[first!] = { ...b.cases[first!]!, finalVerdict: "broken" };
    // Older baselines without a final verdict still match.
    const { finalVerdict: _dropped, ...noVerdict } = b.cases[second!]!;
    b.cases[second!] = noVerdict;
    let cmp = compareBaseline(failing, b);
    expect(cmp.regressions.map((r) => r.id)).toEqual([first]);
    expect(cmp.known.map((r) => r.id)).toContain(second);

    // A passing case that ends with another verdict is changed; one not in the baseline is added.
    const passing = { ...failing, cases: failing.cases.map((c) => ({ ...c, status: "pass" as const })) };
    const pb = makeBaseline(passing);
    const ids = Object.keys(pb.cases);
    pb.cases[ids[0]!] = { ...pb.cases[ids[0]!]!, finalVerdict: "verified" };
    delete pb.cases[ids[1]!];
    cmp = compareBaseline(passing, pb);
    expect(cmp.regressions).toHaveLength(0);
    expect(cmp.changed.map((c) => c.id)).toEqual([ids[0]]);
    expect(cmp.added).toEqual([ids[1]]);
    expect(strictDifferences(cmp)).toBe(2);
    expect(strictDifferences(compareBaseline(passing, makeBaseline(passing)))).toBe(0);
  });

  it("rejects a file that is not a baseline", async () => {
    const { writeFile } = await import("node:fs/promises");
    const p = join(dir, "not-a-baseline.json");
    await writeFile(p, "{}");
    await expect(readBaseline(p)).rejects.toThrow(/not a ProvenancePath baseline/);
  });
});

describe("readCapped", () => {
  it("stops reading a body without a length once it passes the cap", async () => {
    const { readCapped } = await import("@provenancepath/runner");
    let pulled = 0;
    const stream = new ReadableStream<Uint8Array>({
      pull(c) {
        pulled++;
        c.enqueue(new Uint8Array(1024));
        if (pulled > 1000) c.close();
      },
    });
    await expect(readCapped(new Response(stream), 4096)).rejects.toThrow(/larger than 4096/);
    expect(pulled).toBeLessThan(20);
    const ok = await readCapped(new Response(new Uint8Array([1, 2, 3])), 10);
    expect([...ok]).toEqual([1, 2, 3]);
  });
});
