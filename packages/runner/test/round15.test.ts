// Round 15: soft bindings. ISCC fingerprints in manifests, a manifest index,
// the Soft Binding Resolution API, and finding a stripped file's manifest again.
import type { AddressInfo } from "node:net";
import { createServer, type IncomingMessage, type Server } from "node:http";
import { mkdtemp, readFile, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import sharp from "sharp";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { generateFixtures, type FixtureIndex } from "@provenancepath/fixtures";
import { extractStore, stripC2pa } from "@provenancepath/forensics";
import { evaluateExpectations, parseConfig, renderCompatMarkdown, renderCompatTerminal, run, type CompatReport, type StepRecord } from "@provenancepath/runner";
import {
  ISCC_ALG,
  ManifestIndex,
  createResolutionServer,
  fingerprint,
  isccSoftBindingAssertion,
  softBindingsOf,
} from "@provenancepath/softbinding";
import { C2paVerifier, indexAsset, judgeRecovered, queryResolver, recoverManifest } from "@provenancepath/verifier-c2pa";
import { main } from "../../cli/src/index.js";

let dir: string;
let fx: string;
let index: FixtureIndex;
let anchors: string;
let verifier: C2paVerifier;
let manifests: ManifestIndex;
const read = async (id: string) => new Uint8Array(await readFile(join(fx, index.fixtures.find((f) => f.id === id)!.file)));
/** The JPEG fixture, stripped, halved and re-encoded: what an upload pipeline hands on. */
let thumb: Uint8Array;

beforeAll(async () => {
  dir = await mkdtemp(join(tmpdir(), "pp-r15-"));
  fx = join(dir, "fixtures");
  index = await generateFixtures({ outDir: fx, formats: ["jpeg", "png", "mp3"], cases: ["captured", "soft-binding", "unsigned"] });
  anchors = await readFile(join(fx, index.trustAnchors), "utf8");
  verifier = new C2paVerifier({ trustAnchors: anchors });
  manifests = ManifestIndex.create(join(dir, "index"));
  for (const id of ["jpeg-soft-binding", "png-soft-binding"]) await indexAsset(verifier, manifests, await read(id), { name: id });
  await manifests.save();
  thumb = new Uint8Array(await sharp(stripC2pa(await read("jpeg-soft-binding"))).resize(96).jpeg({ quality: 60 }).toBuffer());
});

describe("soft-binding fixtures", () => {
  it("are made for images only, and record the binding their manifest carries", async () => {
    const ids = index.fixtures.filter((f) => f.case === "soft-binding").map((f) => f.id);
    expect(ids).toEqual(["jpeg-soft-binding", "png-soft-binding"]);
    const rec = index.fixtures.find((f) => f.id === "png-soft-binding")!;
    const fp = await fingerprint(stripC2pa(await read("png-soft-binding")), "png");
    // The binding is of the file before signing: the same pixels, so the same Image-Code.
    expect(rec.softBinding?.alg).toBe(ISCC_ALG);
    expect(rec.softBinding?.value.length).toBeGreaterThan(40);
    expect(Buffer.from(rec.softBinding!.value, "base64").subarray(0, 2)).toEqual(Buffer.from(fp.seq.subarray(0, 2)));
  });

  it("verify, list the soft binding and say the file still matches it", async () => {
    const v = await verifier.verify(await read("jpeg-soft-binding"));
    expect(v).toMatchObject({ integrity: "valid", trust: "trusted" });
    expect(v.activeManifest?.softBindings).toEqual([
      { alg: ISCC_ALG, kind: "fingerprint", value: index.fixtures.find((f) => f.id === "jpeg-soft-binding")!.softBinding!.value, valueKind: "bytes" },
    ]);
    expect(v.softBindingCheck).toMatchObject({ alg: ISCC_ALG, matches: true, threshold: 80, imageSimilarity: 100 });
    expect(v.softBindingCheck!.score).toBeGreaterThanOrEqual(99);
  });

  it("a manifest without a soft binding gets no check", async () => {
    const v = await verifier.verify(await read("jpeg-captured"));
    expect(v.activeManifest?.softBindings).toBeUndefined();
    expect(v.softBindingCheck).toBeUndefined();
  });
});

describe("reading soft binding assertions", () => {
  it("flags blocks that can't be used, and keeps other algorithms as they are", () => {
    const seq = Array.from(Buffer.from(index.fixtures.find((f) => f.id === "jpeg-soft-binding")!.softBinding!.value, "base64"));
    const found = softBindingsOf([
      { label: "c2pa.soft-binding", data: { alg: ISCC_ALG, blocks: [{ scope: { region: [] }, value: seq }] } },
      { label: "c2pa.soft-binding__1", data: { alg: ISCC_ALG, blocks: [{ scope: {}, value: "text" }] } },
      { label: "c2pa.soft-binding__2", data: { alg: ISCC_ALG, blocks: [{ scope: {}, value: [1, 2, 3] }] } },
      { label: "c2pa.soft-binding__3", data: { alg: "com.adobe.trustmark.Q", blocks: [{ scope: {}, value: "2*0101" }] } },
      { label: "c2pa.soft-binding__4", data: { blocks: [] } },
      { label: "c2pa.hash.data", data: { alg: ISCC_ALG } },
    ]);
    expect(found.map((b) => [b.alg, b.kind, !!b.problem])).toEqual([
      [ISCC_ALG, "fingerprint", true],
      [ISCC_ALG, "fingerprint", true],
      [ISCC_ALG, "fingerprint", true],
      ["com.adobe.trustmark.Q", "watermark", false],
      ["", "unlisted", true],
    ]);
    expect(found[0]!.problem).toMatch(/non-empty scope/);
    expect(found[3]!.text).toBe("2*0101");
  });

  it("builds the assertion IEP-0020 describes", async () => {
    const fp = await fingerprint(await read("png-captured"), "png");
    const a = isccSoftBindingAssertion(fp, { name: "t", version: "1" });
    expect(a.label).toBe("c2pa.soft-binding");
    expect(a.data.alg).toBe(ISCC_ALG);
    expect(a.data.blocks).toEqual([{ scope: {}, value: Array.from(fp.seq) }]);
    expect(a.data.bindingMetadata["io.iscc.generator"]).toEqual({ name: "t", version: "1" });
  });
});

describe("manifest index", () => {
  it("indexes a manifest's own soft binding, or a fingerprint it computes, and skips files without a manifest", async () => {
    const idx = ManifestIndex.create(join(dir, "idx-a"));
    const own = await indexAsset(verifier, idx, await read("png-soft-binding"));
    expect(own.added.map((e) => [e.alg, e.source])).toEqual([[ISCC_ALG, "assertion"]]);
    const computed = await indexAsset(verifier, idx, await read("png-captured"), { name: "png-captured" });
    expect(computed.added.map((e) => [e.alg, e.source, e.asset])).toEqual([[ISCC_ALG, "computed", "png-captured"]]);
    expect(await indexAsset(verifier, idx, await read("png-captured"), { compute: false })).toEqual({ added: [] });
    expect(await indexAsset(verifier, idx, await read("png-unsigned"))).toEqual({ added: [], skipped: "the file has no manifest" });
    // The same manifest and value are kept once.
    await indexAsset(verifier, idx, await read("png-soft-binding"));
    expect(idx.entries).toHaveLength(2);
  });

  it("saves and loads, and finds stores by id", async () => {
    const loaded = await ManifestIndex.load(join(dir, "index"));
    expect(loaded.entries).toHaveLength(2);
    const id = loaded.entries[0]!.manifestId;
    expect((await loaded.manifest(id))?.length).toBeGreaterThan(1000);
    expect(await loaded.manifest("urn:c2pa:nope")).toBeUndefined();
    expect(loaded.algorithms().fingerprints).toEqual([{ alg: ISCC_ALG }]);
  });

  it("refuses an index file that isn't one, and drops entries that point outside its stores", async () => {
    const bad = join(dir, "idx-bad");
    await import("node:fs/promises").then((fs) => fs.mkdir(bad, { recursive: true }));
    await writeFile(join(bad, "index.json"), JSON.stringify({ version: 2, entries: [] }));
    await expect(ManifestIndex.load(bad)).rejects.toThrow(/not a version 1 manifest index/);
    await writeFile(join(bad, "index.json"), JSON.stringify({ version: 1, entries: [{ manifestId: "x", alg: ISCC_ALG, value: "", valueKind: "bytes", store: "../../etc/passwd" }] }));
    expect((await ManifestIndex.load(bad)).entries).toEqual([]);
  });

  it("matches a watermark's value exactly", () => {
    const idx = ManifestIndex.create(join(dir, "idx-wm"));
    idx.add({ manifestId: "urn:c2pa:a", alg: "com.adobe.trustmark.Q", value: "2*0101", valueKind: "text", source: "assertion" }, new Uint8Array([1]));
    expect(idx.matchBinding("com.adobe.trustmark.Q", { text: "2*0101" })).toEqual([{ manifestId: "urn:c2pa:a", similarityScore: 100, alg: "com.adobe.trustmark.Q", source: "assertion" }]);
    expect(idx.matchBinding("com.adobe.trustmark.Q", { text: "2*0100" })).toEqual([]);
    expect(idx.algorithms().watermarks).toEqual([{ alg: "com.adobe.trustmark.Q" }]);
  });
});

describe("finding a stripped file's manifest again", () => {
  it("finds it in a local index, and checks it against the file", async () => {
    const r = await recoverManifest(verifier, thumb, { index: manifests });
    expect(r.alg).toBe(ISCC_ALG);
    expect(r.codes[0]).toMatch(/^ISCC:EE/);
    expect(r.candidates.length).toBeGreaterThanOrEqual(1);
    const best = r.candidates[0]!;
    expect(best).toMatchObject({ from: "index", signatureValid: true, bindingMatches: false, signerTrust: "trusted" });
    expect(best.similarityScore).toBeGreaterThanOrEqual(80);
    // The manifest describes the file as signed: this changed copy no longer matches its hash.
    expect(best.result?.integrity).toBe("invalid");
    expect(best.result?.remote).toMatchObject({ status: "verified", source: "lookup" });
    expect(best.result?.activeManifest?.actions.some((a) => a.digitalSourceType?.endsWith("digitalCapture"))).toBe(true);
  });

  it("an untouched copy matches the recovered manifest's binding exactly", async () => {
    const original = await read("png-soft-binding");
    const r = await recoverManifest(verifier, original, { index: manifests });
    const own = r.candidates.find((c) => c.result?.activeManifest?.title === "soft-binding.png");
    expect(own).toMatchObject({ bindingMatches: true, signatureValid: true });
  });

  it("finds nothing for a different picture", async () => {
    const other = new Uint8Array(await sharp({ create: { width: 128, height: 96, channels: 3, background: "#204080" } }).composite([{ input: Buffer.from('<svg width="128" height="96"><circle cx="30" cy="70" r="25" fill="yellow"/><rect x="70" y="5" width="50" height="30" fill="red"/></svg>') }]).jpeg().toBuffer());
    const r = await recoverManifest(verifier, other, { index: manifests });
    expect(r.candidates).toEqual([]);
  });
});

describe("Soft Binding Resolution API", () => {
  let server: Server;
  let url: string;
  const token = "s3cret-token";
  const requests: Array<{ method: string; path: string; length: number }> = [];
  const local = { allowPrivateNetworks: true, allowLoopbackHttp: true };
  beforeAll(async () => {
    server = createResolutionServer(manifests, { token, basePath: "/v1" });
    server.prependListener("request", (req: IncomingMessage) => void requests.push({ method: req.method ?? "", path: req.url ?? "", length: Number(req.headers["content-length"] ?? 0) }));
    await new Promise<void>((ok) => server.listen(0, "127.0.0.1", ok));
    url = `http://127.0.0.1:${(server.address() as AddressInfo).port}/v1`;
  });
  afterAll(() => new Promise<void>((ok) => server.close(() => ok())));

  const get = (path: string, init: RequestInit = {}) => fetch(`${url}${path}`, { ...init, headers: { authorization: `Bearer ${token}`, ...(init.headers ?? {}) } });

  it("answers the API's routes", async () => {
    expect(await (await get("/services/supportedAlgorithms")).json()).toEqual({ watermarks: [], fingerprints: [{ alg: ISCC_ALG }] });
    const fp = await fingerprint(thumb, "jpeg");
    const byGet = (await (await get(`/matches/byBinding?alg=${ISCC_ALG}&value=${encodeURIComponent(fp.base64)}&maxResults=1`)).json()) as { matches: Array<{ manifestId: string; similarityScore: number }> };
    expect(byGet.matches).toHaveLength(1);
    expect(byGet.matches[0]!.similarityScore).toBeGreaterThanOrEqual(80);
    const byPost = await (await get("/matches/byBinding", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ alg: ISCC_ALG, value: fp.base64 }) })).json();
    expect((byPost as { matches: unknown[] }).matches.length).toBeGreaterThanOrEqual(1);
    const byContent = await (await get("/matches/byContent", { method: "POST", headers: { "content-type": "image/jpeg" }, body: Buffer.from(thumb) })).json();
    expect((byContent as { matches: Array<{ manifestId: string }> }).matches[0]!.manifestId).toBe(byGet.matches[0]!.manifestId);
    const store = await get(`/manifests/${encodeURIComponent(byGet.matches[0]!.manifestId)}`);
    expect(store.status).toBe(200);
    expect(store.headers.get("content-type")).toBe("application/c2pa");
  });

  it("refuses requests without the token, and bad input", async () => {
    expect((await fetch(`${url}/services/supportedAlgorithms`)).status).toBe(403);
    expect((await get("/services/supportedAlgorithms", { headers: { authorization: "Bearer s3cret-tokeN" } })).status).toBe(403);
    expect((await get("/matches/byBinding?alg=io.iscc.v0")).status).toBe(400);
    expect((await get("/matches/byBinding?alg=io.iscc.v0&value=AAAA&maxResults=0")).status).toBe(400);
    expect((await get("/matches/byBinding?alg=io.iscc.v0&value=AAAA")).status).toBe(400);
    expect((await get("/matches/byContent", { method: "POST", body: new Uint8Array([1]) })).status).toBe(415);
    expect((await get("/manifests/urn%3Ac2pa%3Anope")).status).toBe(404);
    expect((await get("/nothing")).status).toBe(404);
    for (const body of ["null", "[]", "3"]) expect((await get("/matches/byBinding", { method: "POST", headers: { "content-type": "application/json" }, body })).status).toBe(400);
    expect((await fetch(`${url.replace("/v1", "")}/services/supportedAlgorithms`, { headers: { authorization: `Bearer ${token}` } })).status).toBe(404);
  });

  it("a lookup through the service finds and checks the manifest, sending only the fingerprint", async () => {
    requests.length = 0;
    const r = await recoverManifest(verifier, thumb, { resolvers: [url], resolverOptions: { token, ...local } });
    expect(r.problems).toEqual([]);
    expect(r.candidates[0]).toMatchObject({ from: url, signatureValid: true, bindingMatches: false, signerTrust: "trusted", scoreFrom: "binding" });
    expect(r.candidates[0]!.problem).toBeUndefined();
    // Only GETs went out: one query by fingerprint, then the manifests. The file was never sent.
    expect(requests.length).toBeGreaterThanOrEqual(2);
    expect(requests.every((q) => q.method === "GET" && q.length === 0)).toBe(true);
    expect(requests[0]!.path).toMatch(/^\/v1\/matches\/byBinding\?alg=io\.iscc\.v0&value=/);
    expect(requests.slice(1).every((q) => q.path.startsWith("/v1/manifests/"))).toBe(true);
  });

  it("says why a service could not be asked", async () => {
    const wrong = await recoverManifest(verifier, thumb, { resolvers: [url], resolverOptions: { token: "nope", ...local } });
    expect(wrong.problems[0]!.detail).toMatch(/HTTP 403/);
    // Plain http is refused unless asked for, and even then only to this machine.
    const fp = await fingerprint(thumb, "jpeg");
    expect(await queryResolver(url, fp, 3, { token })).toMatchObject({ ok: false, detail: expect.stringMatching(/only https/) });
    // Without leave to reach private addresses, a loopback service is refused.
    expect(await queryResolver(url.replace("http:", "https:"), fp, 3, { token })).toMatchObject({ ok: false, detail: expect.stringMatching(/not public|refus|private|loopback|port/i) });
  });
});

describe("a lookup does not take a service's word for it", () => {
  /** A resolution service under test control: it answers each query with `matches` and serves `manifests` by id. */
  let fake: Server;
  let fakeUrl: string;
  let other: Server;
  let otherUrl: string;
  const otherHits: Array<string | undefined> = [];
  let matches: Array<Record<string, unknown>> = [];
  let manifestsById: Record<string, Uint8Array> = {};
  const local = { allowPrivateNetworks: true, allowLoopbackHttp: true, token: "t0ken" };
  let pngStore: Uint8Array;
  let pngLabel: string;
  beforeAll(async () => {
    pngStore = extractStore(await read("png-soft-binding"))!;
    pngLabel = (await verifier.verify(await read("png-soft-binding"))).activeManifest!.label;
    fake = createServer((req, res) => {
      const u = new URL(req.url ?? "/", "http://x");
      if (u.pathname === "/matches/byBinding") {
        res.setHeader("content-type", "application/json");
        return res.end(JSON.stringify(Array.isArray(matches) ? { matches } : matches));
      }
      const m = /^\/manifests\/(.+)$/.exec(u.pathname);
      const body = m ? manifestsById[decodeURIComponent(m[1]!)] : undefined;
      if (!body) return res.writeHead(404).end();
      res.setHeader("content-type", "application/c2pa");
      res.end(Buffer.from(body));
    });
    other = createServer((req, res) => {
      otherHits.push(req.headers.authorization);
      res.setHeader("content-type", "application/c2pa");
      res.end(Buffer.from(pngStore));
    });
    for (const s of [fake, other]) await new Promise<void>((ok) => s.listen(0, "127.0.0.1", ok));
    fakeUrl = `http://127.0.0.1:${(fake.address() as AddressInfo).port}`;
    otherUrl = `http://127.0.0.1:${(other.address() as AddressInfo).port}`;
  });
  afterAll(() => Promise.all([fake, other].map((s) => new Promise<void>((ok) => s.close(() => ok())))));
  const lookup = (bytes: Uint8Array) => recoverManifest(verifier, bytes, { resolvers: [fakeUrl], resolverOptions: local });

  it("something that is not a manifest is a problem, not a valid signature, and lookup exits 1", async () => {
    matches = [{ manifestId: "urn:c2pa:fake", similarityScore: 100 }];
    manifestsById = { "urn:c2pa:fake": new TextEncoder().encode("<html>not a manifest</html>") };
    const r = await lookup(thumb);
    expect(r.candidates).toHaveLength(1);
    expect(r.candidates[0]!.signatureValid).not.toBe(true);
    expect(r.candidates[0]!.problem).toBeTruthy();
    const out: string[] = [];
    const file = join(dir, "thumb-for-fake.jpg");
    await writeFile(file, thumb);
    const code = await main(["lookup", file, "--resolver", fakeUrl, "--allow-private", "--trust", join(fx, index.trustAnchors)], { stdout: (s) => void out.push(s), stderr: () => {}, cwd: dir, color: false });
    expect(code).toBe(1);
    expect(out.join("")).not.toMatch(/signature  valid/);
  });

  it("a manifest altered after signing does not check out, even against the untouched file", async () => {
    const file = await read("png-soft-binding");
    const store = Buffer.from(pngStore);
    const seq = Buffer.from(index.fixtures.find((f) => f.id === "png-soft-binding")!.softBinding!.value, "base64");
    const at = store.indexOf(seq);
    expect(at).toBeGreaterThan(0);
    store[at + 10]! ^= 0xff;
    const j = judgeRecovered(await verifier.verifyWithManifest(file, new Uint8Array(store), "png"));
    expect(j.signatureValid).toBe(false);
    expect(j.problem).toMatch(/does not check out: .*hashedURI/);
    // The intact manifest against the same file: everything holds.
    expect(judgeRecovered(await verifier.verifyWithManifest(file, pngStore, "png"))).toEqual({ signatureValid: true, bindingMatches: true, signerTrust: "trusted" });
  });

  it("a service that names one manifest and sends another is caught", async () => {
    matches = [{ manifestId: "urn:c2pa:claimed", similarityScore: 100 }];
    manifestsById = { "urn:c2pa:claimed": pngStore };
    const [c] = (await lookup(thumb)).candidates;
    expect(c!.problem).toBe(`asked for urn:c2pa:claimed but was sent ${pngLabel}`);
  });

  it("a manifest's own fingerprint is scored here, and a high claimed score for another picture does not count", async () => {
    matches = [{ manifestId: pngLabel, similarityScore: 3 }];
    manifestsById = { [pngLabel]: pngStore };
    const near = (await lookup(thumb)).candidates[0]!;
    expect(near).toMatchObject({ scoreFrom: "binding", signatureValid: true });
    expect(near.similarityScore).toBeGreaterThanOrEqual(80);
    expect(near.problem).toBeUndefined();
    matches = [{ manifestId: pngLabel, similarityScore: 100 }];
    const different = new Uint8Array(await sharp({ create: { width: 128, height: 96, channels: 3, background: "#204080" } }).composite([{ input: Buffer.from('<svg width="128" height="96"><circle cx="30" cy="70" r="25" fill="yellow"/></svg>') }]).jpeg().toBuffer());
    const far = (await lookup(different)).candidates[0]!;
    expect(far.scoreFrom).toBe("binding");
    expect(far.similarityScore).toBeLessThan(80);
    expect(far.problem).toMatch(/below the threshold of 80/);
  });

  it("a manifest with no fingerprint of its own is listed on the service's word, and not counted as found", async () => {
    const captured = (await verifier.verify(await read("jpeg-captured"))).activeManifest!.label;
    matches = [{ manifestId: captured, similarityScore: 100 }];
    manifestsById = { [captured]: extractStore(await read("jpeg-captured"))! };
    const [c] = (await lookup(thumb)).candidates;
    expect(c).toMatchObject({ scoreFrom: "service", similarityScore: 100, signatureValid: true });
    const file = join(dir, "thumb-for-liar.jpg");
    await writeFile(file, thumb);
    const out: string[] = [];
    const code = await main(["lookup", file, "--resolver", fakeUrl, "--allow-private", "--trust", join(fx, index.trustAnchors)], { stdout: (t) => void out.push(t), stderr: () => {}, cwd: dir, color: false });
    expect(code).toBe(1);
    expect(out.join("")).toMatch(/as the service claims/);
    expect(out.join("")).toMatch(/can't be checked here/);
  });

  it("an answer that is not a JSON object is a problem with that service, not a crash", async () => {
    for (const bad of [null, 3, "x"]) {
      matches = bad as never;
      const r = await recoverManifest(verifier, thumb, { resolvers: [fakeUrl], resolverOptions: local });
      expect(r.candidates).toEqual([]);
      expect(r.problems[0]!.detail).toMatch(/JSON object|no matches list/);
    }
  });

  it("an endpoint on another origin gets no token and no leave to reach this machine", async () => {
    otherHits.length = 0;
    matches = [{ manifestId: pngLabel, similarityScore: 100, endpoint: otherUrl }];
    const [c] = (await lookup(thumb)).candidates;
    expect(c!.problem).toMatch(/could not be fetched/);
    expect(otherHits).toEqual([]);
  });
});

describe("limits", () => {
  it("does not decode an image past Pillow's pixel limit, and says so", async () => {
    const big = new Uint8Array(await sharp({ create: { width: 9500, height: 9500, channels: 3, background: "#808080" } }).png({ compressionLevel: 1 }).toBuffer());
    const started = Date.now();
    const fp = await fingerprint(big, "png");
    expect(fp.imageNote).toBe("undecodable");
    expect(fp.codes).toHaveLength(2);
    expect(Date.now() - started).toBeLessThan(5000);
  }, 60_000);

  it("a corrupt image is not excused as undecodable: it scores on its bytes, and is not found", async () => {
    const png = await read("png-soft-binding");
    const fp = await fingerprint(png.subarray(0, 300), "png");
    expect(fp.imageNote).toBeUndefined();
    expect(fp.codes).toHaveLength(2);
    const binding = Uint8Array.from(Buffer.from(index.fixtures.find((f) => f.id === "png-soft-binding")!.softBinding!.value, "base64"));
    const { softBindingCheck } = await import("@provenancepath/softbinding");
    expect(softBindingCheck(binding, fp).matches).toBe(false);
  });

  it("findable skips a step whose output this machine could not decode", () => {
    const rec = { step: "heic", softBinding: { alg: ISCC_ALG, score: 50, threshold: 80, matches: false, imageNote: "undecodable" } } as unknown as StepRecord;
    const [r] = evaluateExpectations([{ at: "final", findable: true }] as never, { original: {} as never, originalVerdict: "verified", steps: [rec], finished: true, stepNames: ["heic"] });
    expect(r).toMatchObject({ status: "skipped", message: expect.stringMatching(/could not decode/) });
  });
});

describe("in pipelines", () => {
  it("each step is scored against the input's soft binding, and findable checks it", async () => {
    const loaded = parseConfig(
      {
        version: 1,
        inputs: [{ fixtures: "fixtures", formats: ["jpeg"], cases: ["soft-binding", "captured"] }],
        pipelines: [
          {
            name: "thumbnail",
            steps: [{ name: "resize", use: "sharp", with: { resize: { width: 64 } } }],
            expect: [
              { id: "findable", findable: true },
              { id: "not-findable", findable: false },
            ],
          },
        ],
      },
      dir,
    );
    const report = await run(loaded);
    const soft = report.cases.find((c) => c.input.id === "jpeg-soft-binding")!;
    expect(soft.steps[0]!.softBinding).toMatchObject({ alg: ISCC_ALG, matches: true });
    expect(soft.expectations.map((e) => [e.id, e.status])).toEqual([
      ["findable", "pass"],
      ["not-findable", "fail"],
    ]);
    expect(soft.expectations[1]!.message).toMatch(/would still find/);
    const plain = report.cases.find((c) => c.input.id === "jpeg-captured")!;
    expect(plain.steps[0]!.softBinding).toBeUndefined();
    expect(plain.expectations.map((e) => e.status)).toEqual(["skipped", "skipped"]);
  });

  it("findable is a valid check on its own", () => {
    expect(() => parseConfig({ version: 1, inputs: [{ files: ["x"] }], pipelines: [{ name: "p", steps: [{ name: "c", use: "copy" }], expect: [{ findable: true }] }] }, dir)).not.toThrow();
  });
});

describe("compatibility table", () => {
  const report: CompatReport = {
    schema: "provenancepath.compat/v1",
    generatedAt: "2026-12-13T00:00:00Z",
    platform: "linux x64",
    node: "v22",
    engine: "c2pa-rs",
    tools: [{ id: "t", name: "Tool", version: "1", available: true }],
    cells: [
      { tool: "t", operation: "o", label: "op", format: "jpeg", fixture: "captured", outcome: "removed" },
      { tool: "t", operation: "o", label: "op", format: "jpeg", fixture: "soft-binding", outcome: "removed", findable: { score: 93, matches: true } },
      { tool: "t", operation: "o", label: "op", format: "png", fixture: "captured", outcome: "removed" },
      { tool: "t", operation: "o", label: "op", format: "png", fixture: "soft-binding", outcome: "removed", findable: { score: 50, matches: false, imageNote: "undecodable" } },
    ],
  };

  it("adds a table of what a lookup by fingerprint would still find", () => {
    const md = renderCompatMarkdown(report);
    expect(md).toContain("| Tool 1 | op | ➖ removed | ➖ removed | · |");
    expect(md).toContain("| Tool 1 | op | 🔎 found (93) | ❔ not decoded here (50) |");
    expect(md).toMatch(/could not decode the output's image/);
    expect(renderCompatTerminal(report)).toContain("found by fingerprint: jpeg: found (93)  png: not decoded here (50)");
  });
});

describe("command line", () => {
  const io = () => {
    const out: string[] = [];
    const err: string[] = [];
    return { out, err, io: { stdout: (s: string) => void out.push(s), stderr: (s: string) => void err.push(s), cwd: dir, color: false } };
  };

  it("fingerprint prints the ISCC codes and the value", async () => {
    const t = io();
    expect(await main(["fingerprint", join(fx, "jpeg/captured.jpg"), "--json"], t.io)).toBe(0);
    const [r] = JSON.parse(t.out.join("")) as Array<{ codes: string[]; value: string }>;
    expect(r!.codes).toHaveLength(3);
    expect(r!.codes.map((c) => c.slice(0, 7))).toEqual(["ISCC:EE", "ISCC:GA", "ISCC:IA"]);
  });

  it("index, then lookup, finds a thumbnail's manifest; a lookup that finds nothing exits 1", async () => {
    const t = io();
    expect(await main(["index", "cli-index", "fixtures/png/soft-binding.png", "fixtures/png/unsigned.png", "--trust", "fixtures/trust/anchors.pem"], t.io)).toBe(0);
    expect(t.out.join("")).toMatch(/soft-binding\.png: io\.iscc\.v0 \(from the manifest\)/);
    expect(t.err.join("")).toMatch(/unsigned\.png: skipped, the file has no manifest/);
    await writeFile(join(dir, "thumb.png"), await sharp(stripC2pa(await read("png-soft-binding"))).resize(80).png().toBuffer());
    const l = io();
    expect(await main(["lookup", "thumb.png", "--index", "cli-index", "--trust", "fixtures/trust/anchors.pem"], l.io)).toBe(0);
    const text = l.out.join("");
    expect(text).toMatch(/1 manifest found by fingerprint/);
    expect(text).toMatch(/signature {2}valid/);
    expect(text).toMatch(/does not match this file/);
    await writeFile(join(dir, "flat.png"), await sharp({ create: { width: 64, height: 64, channels: 3, background: "#808080" } }).png().toBuffer());
    expect(await main(["lookup", "flat.png", "--index", "cli-index"], io().io)).toBe(1);
  });

  it("a missing store, a bad index and an unreadable file are reported, not crashes", async () => {
    const t = io();
    expect(await main(["index", "cli-index2", "fixtures/jpeg/soft-binding.jpg", "nope.jpg", "--trust", "fixtures/trust/anchors.pem"], t.io)).toBe(1);
    expect(t.err.join("")).toMatch(/nope\.jpg: .*ENOENT/);
    expect(t.out.join("")).toMatch(/1 entries \(1 new\)/);
    const { readdir, rm } = await import("node:fs/promises");
    for (const f of await readdir(join(dir, "cli-index2", "stores"))) await rm(join(dir, "cli-index2", "stores", f));
    const l = io();
    expect(await main(["lookup", "fixtures/jpeg/soft-binding.jpg", "--index", "cli-index2"], l.io)).toBe(1);
    expect(l.out.join("")).toMatch(/its store is missing/);
    const bad = io();
    expect(await main(["lookup", "thumb.png", "--index", "no-such-index"], bad.io)).toBe(2);
    expect(bad.err.join("")).toMatch(/is not a manifest index/);
    expect(await main(["resolver", "no-such-index"], io().io)).toBe(2);
    expect(await main(["resolver", "cli-index2", "--port", ""], io().io)).toBe(2);
  });

  it("lookup needs a source, and refuses plain http to a service", async () => {
    expect(await main(["lookup", "thumb.png"], io().io)).toBe(2);
    expect(await main(["lookup", "thumb.png", "--resolver", "http://resolver.example/v1"], io().io)).toBe(2);
    expect(await main(["lookup", "thumb.png", "--resolver", "not a url"], io().io)).toBe(2);
  });
});
