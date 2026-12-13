// Regression tests for the findings of the independent code review of v0.1.
import { createServer, type IncomingHttpHeaders } from "node:http";
import { mkdtemp, readdir, readFile, writeFile, mkdir } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import sharp from "sharp";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { diagnose, type Observation } from "@provenancepath/core";
import { generateFixtures, type FixtureIndex } from "@provenancepath/fixtures";
import { inspect, parseJpeg, tamperPng } from "@provenancepath/forensics";
import { renderMarkdown } from "@provenancepath/reporters";
import { commandAdapter, createAdapter, evaluateExpectations, observe, parseConfig, run, type RunReport, type StepRecord } from "@provenancepath/runner";
import { C2paVerifier } from "@provenancepath/verifier-c2pa";

let dir: string;
let index: FixtureIndex;
let hits: Array<{ url: string; headers: IncomingHttpHeaders }> = [];
const server = createServer((req, res) => {
  hits.push({ url: req.url ?? "", headers: req.headers });
  const chunks: Buffer[] = [];
  req.on("data", (c: Buffer) => chunks.push(c));
  req.on("end", () => {
    res.writeHead(200, { "content-type": "image/jpeg" });
    res.end(Buffer.concat(chunks));
  });
});
let base = "";

const xmpPointingTo = (url: string) =>
  `<x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#"><rdf:Description rdf:about="" xmlns:dcterms="http://purl.org/dc/terms/" dcterms:provenance="${url}"/></rdf:RDF></x:xmpmeta>`;
const plainJpeg = (xmp?: string) => {
  const img = sharp({ create: { width: 40, height: 30, channels: 3, background: "#7a7" } }).jpeg();
  return (xmp ? img.withXmp(xmp) : img).toBuffer();
};

beforeAll(async () => {
  dir = await mkdtemp(join(tmpdir(), "pp-review-"));
  index = await generateFixtures({ outDir: join(dir, "fixtures"), formats: ["jpeg", "png"], cases: ["captured", "ai-generated"] });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  const addr = server.address();
  base = `http://127.0.0.1:${typeof addr === "object" && addr ? addr.port : 0}`;
});
afterAll(() => new Promise<void>((r) => server.close(() => r())));

describe("verifier: errors that are not a broken credential", () => {
  const verifier = new C2paVerifier();
  it("a remote-only reference reads as remote and unverified, and the step as converted-to-remote", async () => {
    const out = await plainJpeg(xmpPointingTo("https://example.invalid/m.c2pa"));
    const v = await verifier.verify(out);
    expect(v).toMatchObject({ presence: "remote", integrity: "not-applicable", remoteUrl: "https://example.invalid/m.c2pa" });
    const original = await observe("original", await readFile(join(dir, "fixtures", "jpeg", "captured.jpg")), verifier);
    const d = diagnose(original, { step: "cdn", carrier: inspect(out), verification: v } as Observation);
    expect(d.cause).toBe("converted-to-remote");
    expect(d.summary).toMatch(/not looked up in this run, so this output was not verified/);
  });

  it("a truncated file with no C2PA store has no credential, it is not broken", async () => {
    const v = await verifier.verify((await plainJpeg()).subarray(0, 200));
    expect(v.presence).toBe("none");
    expect(v.error).toBeTruthy();
    const damaged = (await readFile(join(dir, "fixtures", "jpeg", "captured.jpg"))).subarray(0, 4000);
    expect((await verifier.verify(damaged)).integrity).toBe("invalid");
  });
});

describe("resign never fetches a remote manifest", () => {
  it("makes no request for a parent whose XMP points to a remote manifest", async () => {
    hits = [];
    const parent = await plainJpeg(xmpPointingTo(`${base}/manifest.c2pa`));
    const signer = {
      certChainPem: await readFile(join(dir, "fixtures", index.testSigner!.chain), "utf8"),
      privateKeyPem: await readFile(join(dir, "fixtures", index.testSigner!.key), "utf8"),
    };
    const adapter = createAdapter({ name: "r", use: "resign", with: { parent: "original", actions: ["c2pa.edited"], keepSourceType: true } } as never, { signer });
    await adapter.run({ bytes: parent, format: "jpeg", history: new Map([["original", parent]]) }).catch(() => undefined);
    expect(hits).toEqual([]);
  });
});

describe("http step", () => {
  it("sends one content type when the config spells it with capitals", async () => {
    hits = [];
    const adapter = createAdapter({ name: "u", use: "http", with: { url: `${base}/up`, method: "POST", headers: { "Content-Type": "application/octet-stream" } } } as never);
    await adapter.run({ bytes: await plainJpeg(), format: "jpeg", history: new Map() });
    expect(hits[0]!.headers["content-type"]).toBe("application/octet-stream");
  });
});

describe("expectations and diagnosis after a re-sign", () => {
  it("digitalSourceTypeKept fails when the ingredient chain does not carry the type either", () => {
    const original = { step: "original", verification: { activeManifest: { label: "o", actions: [{ action: "c2pa.created", digitalSourceType: "http://cv.iptc.org/newscodes/digitalsourcetype/trainedAlgorithmicMedia" }], ingredients: [] } } } as unknown as Observation;
    const rec = {
      step: "b",
      adapter: "resign",
      durationMs: 0,
      verdict: "re-signed",
      observation: { verification: { activeManifest: { label: "b", actions: [], ingredients: [] } } },
      disclosure: { class: "captured", basis: "ingredient-chain", sourceTypes: ["digitalCapture"], trusted: true, reason: "" },
    } as unknown as StepRecord;
    const [r] = evaluateExpectations([{ at: "final", digitalSourceTypeKept: true }] as never, { original, originalVerdict: "verified", steps: [rec], finished: true, stepNames: ["b"] });
    expect(r!.status).toBe("fail");
    expect(r!.message).toMatch(/or its ingredient chain/);
  });

  it("a re-sign whose parent is an older step is re-signed, not replaced", async () => {
    const report = await run(
      parseConfig(
        {
          version: 1,
          inputs: [{ fixtures: "fixtures", formats: ["jpeg"], cases: ["captured"] }],
          pipelines: [
            {
              name: "p",
              steps: [
                { name: "a", use: "resign", with: { parent: "original" } },
                { name: "b", use: "resign", with: { parent: "original" } },
              ],
              expect: [{ id: "x", at: "each", causeNot: ["replaced"] }],
            },
          ],
        },
        dir,
      ),
    );
    const c = report.cases[0]!;
    expect(c.steps.map((s) => s.diagnosis!.cause)).toEqual(["re-signed", "re-signed"]);
    expect(c.steps[1]!.diagnosis!.summary).toMatch(/from "original"/);
    expect(c.status).toBe("pass");
  });
});

describe("small fixes", () => {
  it("a command killed for too much output does not claim a timeout", async () => {
    const a = commandAdapter([process.execPath, "-e", "process.stdout.write('x'.repeat(17e6))"]);
    await expect(a.run({ bytes: await plainJpeg(), format: "jpeg", history: new Map() })).rejects.toThrow(/more than 16 MB/);
  });

  it("a truncated JPEG reports no bytes after EOI", async () => {
    const parsed = parseJpeg((await plainJpeg()).subarray(0, 300));
    expect(parsed.trailingBytes).toBe(0);
    expect(inspect((await plainJpeg()).subarray(0, 300)).problems.join(" ")).not.toMatch(/after EOI/);
  });

  it("tampering an interlaced PNG keeps it decodable", async () => {
    for (const width of [9, 64, 333]) {
      const png = await sharp({ create: { width, height: 17, channels: 3, background: "#345" } }).png({ progressive: true }).toBuffer();
      expect(png[28]).toBe(1); // IHDR interlace flag: Adam7
      const t = tamperPng(png);
      expect(Buffer.compare(Buffer.from(t), png)).not.toBe(0);
      await expect(sharp(t).raw().toBuffer()).resolves.toBeTruthy();
    }
  });

  it("the Markdown headline follows regressions when a baseline is used", () => {
    const report = {
      summary: { total: 2, passed: 0, failed: 2, errored: 0, byBreakCause: {} },
      engine: { name: "e", version: "1" },
      trust: { kind: "none" },
      pipelines: [],
      cases: [],
      baseline: { path: "b.json", regressions: [], known: [{}, {}], fixed: [], missing: [] },
    } as unknown as RunReport;
    expect(renderMarkdown(report)).toMatch(/^### ✅ ProvenancePath: 0 of 2 passed, 0 regression/);
  });

  it("artifacts of inputs whose names sanitize alike do not overwrite each other", async () => {
    await mkdir(join(dir, "photos"), { recursive: true });
    const jpg = await readFile(join(dir, "fixtures", "jpeg", "captured.jpg"));
    await writeFile(join(dir, "photos", "a.jpg"), jpg);
    await writeFile(join(dir, "photos_a.jpg"), jpg);
    const art = join(dir, "art");
    await run(parseConfig({ version: 1, inputs: [{ files: ["photos/a.jpg", "photos_a.jpg"] }], pipelines: [{ name: "p", steps: [{ name: "c", use: "copy" }] }] }, dir), { artifactsDir: art });
    expect((await readdir(join(art, "p"))).length).toBe(2);
  });
});
