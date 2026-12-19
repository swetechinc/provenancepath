// Watermarks: the plug-in contract, watermark fixtures, lookup by watermark and
// the pipeline check, all with a fake LSB "watermark" tool (no model needed).
import type { AddressInfo } from "node:net";
import type { Server } from "node:http";
import { mkdtemp, readFile, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import sharp from "sharp";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { generateFixtures, signCreated, type FixtureIndex } from "@provenancepath/fixtures";
import { extractStore, stripC2pa } from "@provenancepath/forensics";
import { compareWatermark, parseConfig, run } from "@provenancepath/runner";
import {
  ManifestIndex,
  WatermarkError,
  WatermarkTool,
  createResolutionServer,
  fingerprint,
  isccSoftBindingAssertion,
  parseReading,
  splitCommand,
  watermarkSoftBindingAssertion,
} from "@provenancepath/softbinding";
import { C2paVerifier, indexAsset, recoverManifest } from "@provenancepath/verifier-c2pa";
import { main } from "../../cli/src/index.js";

const FAKE = fileURLToPath(new URL("../../softbinding/test/fake-watermark.mjs", import.meta.url));
const ALG = "org.provenancepath.test.lsb";
const node = process.execPath;
const decodeArgv = (mode = "") => [node, FAKE, "decode", ...(mode ? [`--mode=${mode}`] : []), "{input}"];
const encodeArgv = (mode = "") => [node, FAKE, "encode", ...(mode ? [`--mode=${mode}`] : []), "{input}", "{output}"];
const tool = new WatermarkTool({ decode: decodeArgv(), encode: encodeArgv() });

let dir: string;
let fx: string;
let index: FixtureIndex;
let verifier: C2paVerifier;
const fixturePath = (id: string) => join(fx, index.fixtures.find((f) => f.id === id)!.file);
const read = async (id: string) => new Uint8Array(await readFile(fixturePath(id)));

beforeAll(async () => {
  dir = await mkdtemp(join(tmpdir(), "pp-wm-"));
  fx = join(dir, "fixtures");
  index = await generateFixtures({ outDir: fx, formats: ["png"], cases: ["captured", "watermark"], watermark: tool });
  verifier = new C2paVerifier({ trustAnchors: await readFile(join(fx, index.trustAnchors), "utf8") });
});

describe("the plug-in contract", () => {
  it("splits a command line into argv without a shell", () => {
    expect(splitCommand(`python3 "my dir/decode.py" --model 'Q x' a\\ b $HOME *.jpg`)).toEqual(["python3", "my dir/decode.py", "--model", "Q x", "a b", "$HOME", "*.jpg"]);
    expect(splitCommand(`a "" b`)).toEqual(["a", "", "b"]);
    expect(() => splitCommand(`a "b`)).toThrow(/unclosed/);
  });

  it("decodes, reading only the last line of stdout, and encodes with or without a value", async () => {
    const png = join(dir, "plain.png");
    await sharp({ create: { width: 64, height: 48, channels: 3, background: "#336699" } }).png().toFile(png);
    expect(await tool.decodeFile(png)).toEqual({ alg: ALG, found: false });
    expect(await tool.encodeFile(png, join(dir, "marked.png"), "hello")).toEqual({ alg: ALG, value: "hello" });
    expect(await tool.decodeFile(join(dir, "marked.png"))).toEqual({ alg: ALG, found: true, value: "hello", confidence: 1 });
    const made = await tool.encodeFile(png, join(dir, "marked2.png"));
    expect(made.value).toMatch(/^fake-[0-9a-f]{12}$/);
    expect((await tool.decodeBytes(new Uint8Array(await readFile(join(dir, "marked2.png"))), "png")).value).toBe(made.value);
    // {input} left out of the argv is appended.
    expect(await new WatermarkTool({ decode: [node, FAKE, "decode"] }).decodeFile(join(dir, "marked.png"))).toMatchObject({ found: true, value: "hello" });
  });

  it("puts a path in as it is, even one holding $& or another placeholder's name", async () => {
    const odd = join(dir, "a$&b{output}c.png");
    await sharp({ create: { width: 64, height: 48, channels: 3, background: "#996633" } }).png().toFile(odd);
    const out = join(dir, "x$'y.png");
    expect(await tool.encodeFile(odd, out, "odd")).toEqual({ alg: ALG, value: "odd" });
    expect(await tool.decodeFile(out)).toMatchObject({ found: true, value: "odd" });
  });

  it("refuses an alg with control characters", () => {
    expect(() => parseReading(JSON.stringify({ alg: "a\u001b[31m", found: false }))).toThrow(WatermarkError);
  });

  it("says what went wrong: a missing command, bad output, a failure, a timeout", async () => {
    const png = join(dir, "marked.png");
    const err = (t: WatermarkTool) => t.decodeFile(png).then(() => "no error", (e: Error) => (e instanceof WatermarkError ? e.message : `not a WatermarkError: ${e.message}`));
    expect(await err(new WatermarkTool({ decode: ["no-such-watermark-tool-xyz", "{input}"] }))).toMatch(/no-such-watermark-tool-xyz was not found/);
    expect(await err(new WatermarkTool({ decode: decodeArgv("bad-json") }))).toMatch(/did not end with a JSON line: not json at all/);
    expect(await err(new WatermarkTool({ decode: decodeArgv("not-object") }))).toMatch(/not an object/);
    expect(await err(new WatermarkTool({ decode: decodeArgv("no-alg") }))).toMatch(/gave no alg/);
    expect(await err(new WatermarkTool({ decode: decodeArgv("silent") }))).toMatch(/printed nothing/);
    expect(await err(new WatermarkTool({ decode: decodeArgv("fail") }))).toMatch(/exited with 3: the fake tool was told to fail/);
    expect(await err(new WatermarkTool({ decode: decodeArgv("sleep"), timeoutMs: 300 }))).toMatch(/timed out after 300 ms/);
    expect(await err(new WatermarkTool({ encode: encodeArgv() }))).toMatch(/no watermark decoder/);
    expect(() => parseReading(`{"alg":"a","found":true}`)).toThrow(/no usable value/);
    expect(() => parseReading(`{"alg":"a","found":false,"confidence":"high"}`)).toThrow(/confidence/);
    expect(() => parseReading(`{"alg":"a","found":"yes"}`)).toThrow(/found/);
    expect(parseReading(`log\n{"alg":"a","found":false,"value":"ignored"}\n\n`)).toEqual({ alg: "a", found: false });
    expect(() => new WatermarkTool({ decode: [] })).toThrow(/empty/);
  });

  it("compares a reading with the recorded watermarks", () => {
    const recorded = [{ alg: ALG, kind: "unlisted" as const, value: "v1", valueKind: "text" as const }];
    expect(compareWatermark({ alg: ALG, found: true, value: "v1" }, recorded).status).toBe("kept");
    expect(compareWatermark({ alg: ALG, found: false }, recorded).status).toBe("lost");
    expect(compareWatermark({ alg: ALG, found: true, value: "v2" }, recorded)).toMatchObject({ status: "changed", expected: "v1" });
    expect(compareWatermark({ alg: "other", found: true, value: "v1" }, recorded)).toMatchObject({ status: "not-checked", detail: expect.stringMatching(/records only/) });
  });
});

describe("watermark fixtures", () => {
  it("are marked by the encoder before signing, and record the mark as a soft binding", async () => {
    const rec = index.fixtures.find((f) => f.id === "png-watermark")!;
    expect(rec.softBinding).toMatchObject({ alg: ALG, value: expect.stringMatching(/^fake-/) });
    const v = await verifier.verify(await read("png-watermark"));
    expect(v).toMatchObject({ integrity: "valid", trust: "trusted" });
    expect(v.activeManifest?.softBindings).toEqual([{ alg: ALG, kind: "unlisted", value: rec.softBinding!.value, valueKind: "text" }]);
    // The signed file still decodes to the value its manifest records.
    expect(await tool.decodeFile(fixturePath("png-watermark"))).toMatchObject({ found: true, value: rec.softBinding!.value });
    expect(index.skipped).toBeUndefined();
  });

  it("are skipped with a reason when no encoder is configured, and an encoder failure is an error", async () => {
    const none = await generateFixtures({ outDir: join(dir, "fx-none"), formats: ["png"], cases: ["watermark", "unsigned"] });
    expect(none.fixtures.map((f) => f.id)).toEqual(["png-unsigned"]);
    expect(none.skipped).toEqual([{ case: "watermark", reason: expect.stringMatching(/no watermark encoder/) }]);
    await expect(generateFixtures({ outDir: join(dir, "fx-fail"), formats: ["png"], cases: ["watermark"], watermark: new WatermarkTool({ encode: encodeArgv("fail") }) })).rejects.toThrow(/told to fail/);
    await expect(generateFixtures({ outDir: join(dir, "fx-noout"), formats: ["png"], cases: ["watermark"], watermark: new WatermarkTool({ encode: encodeArgv("no-output") }) })).rejects.toThrow(/did not write its output/);
  });

  it("builds the assertion the way Adobe's TrustMark example records it", () => {
    expect(watermarkSoftBindingAssertion({ alg: "com.adobe.trustmark.Q", value: "2*0101" })).toEqual({
      label: "c2pa.soft-binding",
      data: { alg: "com.adobe.trustmark.Q", blocks: [{ scope: {}, value: "2*0101" }] },
    });
  });
});

describe("lookup by watermark", () => {
  let wmOnly: ManifestIndex;
  let both: ManifestIndex;
  /** The watermarked fixture with its manifest stripped: same pixels, so the same mark. */
  let stripped: Uint8Array;
  let mark: string;

  beforeAll(async () => {
    mark = index.fixtures.find((f) => f.id === "png-watermark")!.softBinding!.value;
    wmOnly = ManifestIndex.create(join(dir, "wm-only"));
    const r = await indexAsset(verifier, wmOnly, await read("png-watermark"), { name: "png-watermark", compute: false });
    expect(r.added).toEqual([expect.objectContaining({ alg: ALG, value: mark, valueKind: "text", source: "assertion" })]);
    await wmOnly.save();
    both = ManifestIndex.create(join(dir, "both"));
    await indexAsset(verifier, both, await read("png-watermark"), { name: "png-watermark" });
    await both.save();
    stripped = stripC2pa(await read("png-watermark"));
    await writeFile(join(dir, "stripped.png"), stripped);
  });

  it("finds the manifest by the decoded watermark, and checks the manifest records it", async () => {
    const watermark = await tool.decodeBytes(stripped, "png");
    const r = await recoverManifest(verifier, stripped, { index: wmOnly, watermark });
    expect(r.watermark).toEqual(watermark);
    expect(r.candidates).toHaveLength(1);
    expect(r.candidates[0]).toMatchObject({ from: "index", foundBy: ["watermark"], scoreFrom: "watermark", similarityScore: 100, signatureValid: true, bindingMatches: false });
    expect(r.candidates[0]!.problem).toBeUndefined();
    // Without the watermark, this index (no fingerprints) finds nothing.
    expect((await recoverManifest(verifier, stripped, { index: wmOnly })).candidates).toEqual([]);
    // Found both ways: one candidate, both ways named.
    const twice = await recoverManifest(verifier, stripped, { index: both, watermark });
    expect(twice.candidates).toHaveLength(1);
    expect(twice.candidates[0]!.foundBy).toEqual(["fingerprint", "watermark"]);
  });

  it("a manifest an index files under a watermark it does not record is a problem, not a find", async () => {
    const liar = ManifestIndex.create(join(dir, "liar"));
    const captured = await read("png-captured");
    const label = (await verifier.verify(captured)).activeManifest!.label;
    liar.add({ manifestId: label, alg: ALG, value: mark, valueKind: "text", source: "assertion" }, extractStore(captured)!);
    const r = await recoverManifest(verifier, stripped, { index: liar, watermark: { alg: ALG, found: true, value: mark } });
    expect(r.candidates[0]).toMatchObject({ foundBy: ["watermark"], problem: expect.stringMatching(/records no org\.provenancepath\.test\.lsb watermark/) });
  });

  describe("through a resolution service", () => {
    let server: Server;
    let url: string;
    const paths: string[] = [];
    beforeAll(async () => {
      server = createResolutionServer(wmOnly);
      server.prependListener("request", (req) => void paths.push(req.url ?? ""));
      await new Promise<void>((ok) => server.listen(0, "127.0.0.1", ok));
      url = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
    });
    afterAll(() => new Promise<void>((ok) => server.close(() => ok())));

    it("asks byBinding with the watermark's alg and value, and checks what comes back", async () => {
      const r = await recoverManifest(verifier, stripped, {
        resolvers: [url],
        resolverOptions: { allowPrivateNetworks: true, allowLoopbackHttp: true },
        watermark: { alg: ALG, found: true, value: mark },
      });
      expect(r.problems).toEqual([]);
      expect(r.candidates).toEqual([expect.objectContaining({ from: url, foundBy: ["watermark"], scoreFrom: "watermark", signatureValid: true })]);
      expect(paths.some((p) => p.startsWith(`/matches/byBinding?alg=${encodeURIComponent(ALG)}&value=${encodeURIComponent(mark)}`))).toBe(true);
    });

    it("a watermark the manifest records confirms a manifest whose own fingerprint scores too low", async () => {
      // A manifest that records this file's watermark and the fingerprint of another picture: as if the file were cropped.
      const other = await fingerprint(await sharp({ create: { width: 320, height: 240, channels: 3, background: "#204080" } }).composite([{ input: await sharp({ create: { width: 100, height: 100, channels: 3, background: "#f0c000" } }).png().toBuffer(), left: 10, top: 10 }]).png().toBuffer(), "png");
      const signer = { certChainPem: await readFile(join(fx, "trust/test-signer-chain.pem"), "utf8"), privateKeyPem: await readFile(join(fx, "trust/test-signer-key.pem"), "utf8") };
      const signed = await signCreated(stripped, { signer, title: "cropped.png", extraAssertions: [isccSoftBindingAssertion(other), watermarkSoftBindingAssertion({ alg: ALG, value: mark })] });
      const idx = ManifestIndex.create(join(dir, "mixed"));
      await indexAsset(verifier, idx, signed, { name: "cropped" });
      // A service that matched the file's own fingerprint (as one that fingerprints what it stores would).
      const label = (await verifier.verify(signed)).activeManifest!.label;
      idx.add({ manifestId: label, alg: "io.iscc.v0", value: (await fingerprint(stripped, "png")).base64, valueKind: "bytes", source: "computed" }, extractStore(signed)!);
      const srv = createResolutionServer(idx);
      await new Promise<void>((ok) => srv.listen(0, "127.0.0.1", ok));
      try {
        const at = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`;
        const opts = { resolvers: [at], resolverOptions: { allowPrivateNetworks: true, allowLoopbackHttp: true } };
        const byFp = await recoverManifest(verifier, stripped, opts);
        expect(byFp.candidates[0]).toMatchObject({ foundBy: ["fingerprint"], scoreFrom: "binding", problem: expect.stringMatching(/below the threshold/) });
        const both = await recoverManifest(verifier, stripped, { ...opts, watermark: { alg: ALG, found: true, value: mark } });
        expect(both.candidates[0]).toMatchObject({ foundBy: ["fingerprint", "watermark"], scoreFrom: "watermark", similarityScore: 100, signatureValid: true });
        expect(both.candidates[0]!.problem).toBeUndefined();
        // Another watermark value confirms nothing.
        const wrong = await recoverManifest(verifier, stripped, { ...opts, watermark: { alg: ALG, found: true, value: "fake-000000000000" } });
        expect(wrong.candidates[0]).toMatchObject({ foundBy: ["fingerprint"], problem: expect.stringMatching(/below the threshold/) });
      } finally {
        await new Promise<void>((ok) => srv.close(() => ok()));
      }
    });
  });

  describe("command line", () => {
    const io = () => {
      const out: string[] = [];
      const err: string[] = [];
      return { out, err, io: { stdout: (s: string) => void out.push(s), stderr: (s: string) => void err.push(s), cwd: dir, color: false } };
    };
    const decoder = `"${node}" "${FAKE}" decode`;

    it("lookup --watermark-decoder finds a stripped copy and says which way", async () => {
      const t = io();
      expect(await main(["lookup", "stripped.png", "--index", "wm-only", "--watermark-decoder", decoder, "--trust", "fixtures/trust/anchors.pem"], t.io)).toBe(0);
      const text = t.out.join("");
      expect(text).toMatch(/1 manifest found by fingerprint or watermark/);
      expect(text).toContain(`watermark  ${ALG} ${mark} (confidence 1)`);
      expect(text).toMatch(/score 100 \(the manifest records the watermark this file decodes to\), from index by watermark/);
      expect(text).toMatch(/decoders have false positives/);
      const j = io();
      expect(await main(["lookup", "stripped.png", "--index", "both", "--watermark-decoder", decoder, "--json"], j.io)).toBe(0);
      expect(JSON.parse(j.out.join(""))[0].candidates[0].foundBy).toEqual(["fingerprint", "watermark"]);
    });

    it("a decoder that fails is reported, and the lookup goes on by fingerprint", async () => {
      const t = io();
      expect(await main(["lookup", "stripped.png", "--index", "wm-only", "--watermark-decoder", `"${node}" "${FAKE}" decode --mode=bad-json`], t.io)).toBe(1);
      expect(t.out.join("")).toMatch(/! watermark decoder: watermark command .* did not end with a JSON line/);
      const both = io();
      expect(await main(["lookup", "stripped.png", "--index", "both", "--watermark-decoder", "no-such-watermark-tool-xyz"], both.io)).toBe(0);
      expect(both.out.join("")).toMatch(/was not found/);
    });

    it("bad flags are usage errors", async () => {
      const t = io();
      expect(await main(["lookup", "stripped.png", "--index", "wm-only", "--watermark-decoder", `"unclosed`], t.io)).toBe(2);
      expect(t.err.join("")).toMatch(/unclosed/);
      expect(await main(["lookup", "stripped.png", "--index", "wm-only", "--watermark-decoder", decoder, "--watermark-timeout", "soon"], io().io)).toBe(2);
      expect(await main(["lookup", "stripped.png", "--index", "wm-only", "--watermark-timeout", "100"], io().io)).toBe(2);
      expect(await main(["lookup", "stripped.png", "--index", "wm-only", "--watermark-decoder", "  "], io().io)).toBe(2);
    });

    it("fixtures --watermark-encoder makes the case, and without one says it was skipped", async () => {
      const t = io();
      expect(await main(["fixtures", "cli-fx", "--formats", "png", "--cases", "watermark", "--watermark-encoder", `"${node}" "${FAKE}" encode`], t.io)).toBe(0);
      expect(t.out.join("")).toMatch(/Wrote 1 fixtures/);
      const none = io();
      expect(await main(["fixtures", "cli-fx2", "--formats", "png", "--cases", "watermark,unsigned"], none.io)).toBe(0);
      expect(none.err.join("")).toMatch(/skipped the watermark case: no watermark encoder/);
      const bad = io();
      expect(await main(["fixtures", "cli-fx3", "--formats", "png", "--cases", "watermark", "--watermark-encoder", `"${node}" "${FAKE}" encode --mode=fail`], bad.io)).toBe(2);
      expect(bad.err.join("")).toMatch(/told to fail/);
    });

    it("test --watermark-decoder checks a config's watermark expectations", async () => {
      await writeFile(
        join(dir, "wm.yml"),
        `version: 1\ninputs:\n  - fixtures: ./fixtures\npipelines:\n  - name: p\n    steps:\n      - { name: copy, use: copy }\n    expect:\n      - { id: kept, watermark: kept }\n`,
      );
      const t = io();
      expect(await main(["test", "-c", "wm.yml", "--reporter", "json", "--watermark-decoder", decoder], t.io)).toBe(0);
      const report = JSON.parse(t.out.join(""));
      const c = report.cases.find((x: { input: { id: string } }) => x.input.id === "png-watermark");
      expect(c.expectations[0]).toMatchObject({ status: "pass" });
      expect(c.steps[0].watermark).toMatchObject({ status: "kept", alg: ALG });
      // Without a decoder the check is skipped, not failed.
      const n = io();
      expect(await main(["test", "-c", "wm.yml", "--reporter", "json"], n.io)).toBe(0);
      const skipped = JSON.parse(n.out.join("")).cases.find((x: { input: { id: string } }) => x.input.id === "png-watermark");
      expect(skipped.expectations[0]).toMatchObject({ status: "skipped", message: expect.stringMatching(/no watermark decoder is configured/) });
    });
  });
});

describe("in pipelines", () => {
  const config = (extra: Record<string, unknown>, expect: unknown[], steps?: unknown[]) =>
    parseConfig(
      {
        version: 1,
        inputs: [{ fixtures: "fixtures" }],
        pipelines: [
          {
            name: "p",
            steps: steps ?? [
              { name: "copy", use: "copy" },
              { name: "png", use: "sharp", with: { format: "png" } },
              { name: "rewatermark", use: "command", with: { run: [node, FAKE, "encode", "{input}", "{output}", "another-value"] } },
              { name: "to-jpeg", use: "sharp", with: { format: "jpeg", quality: 80 } },
            ],
            expect,
          },
        ],
        ...extra,
      },
      dir,
    );

  it("reads kept, changed and lost after each step, and decodes the input too", async () => {
    const loaded = config({ watermark: { decode: decodeArgv() } }, [
      { id: "kept-copy", at: "copy", watermark: "kept" },
      { id: "kept-png", at: "png", watermark: ["kept"] },
      { id: "changed", at: "rewatermark", watermark: "changed" },
      { id: "lost", at: "to-jpeg", watermark: "lost" },
      { id: "kept-each", at: "each", watermark: "kept" },
    ]);
    const report = await run(loaded);
    const c = report.cases.find((x) => x.input.id === "png-watermark")!;
    expect(c.original?.watermark).toMatchObject({ status: "kept" });
    expect(c.steps.map((s) => s.watermark?.status)).toEqual(["kept", "kept", "changed", "lost"]);
    expect(c.steps[2]!.watermark!.decoded).toMatchObject({ value: "another-value" });
    expect(c.expectations.map((e) => [e.id, e.status])).toEqual([
      ["kept-copy", "pass"],
      ["kept-png", "pass"],
      ["changed", "pass"],
      ["lost", "pass"],
      ["kept-each", "fail"],
    ]);
    expect(c.expectations[4]).toMatchObject({ at: "rewatermark", message: expect.stringMatching(/decodes to another-value .*another watermark, or a false positive; expected kept/) });
    // An input whose manifest records no watermark is not decoded, and its checks are skipped.
    const plain = report.cases.find((x) => x.input.id === "png-captured")!;
    expect(plain.steps[0]!.watermark).toBeUndefined();
    expect(plain.original?.watermark).toBeUndefined();
    expect(plain.expectations.every((e) => e.status === "skipped")).toBe(true);
  });

  it("without a decoder, reads not-checked and skips the check unless it allows not-checked", async () => {
    const report = await run(config({}, [{ id: "kept", watermark: "kept" }, { id: "allowed", watermark: ["kept", "not-checked"] }], [{ name: "copy", use: "copy" }]));
    const c = report.cases.find((x) => x.input.id === "png-watermark")!;
    expect(c.steps[0]!.watermark).toMatchObject({ status: "not-checked", detail: expect.stringMatching(/no watermark decoder/) });
    expect(c.expectations.map((e) => e.status)).toEqual(["skipped", "pass"]);
  });

  it("a decoder that fails fails the check, and does not stop the pipeline", async () => {
    const report = await run(config({ watermark: { decode: decodeArgv("fail") } }, [{ id: "kept", watermark: "kept" }], [{ name: "copy", use: "copy" }]));
    const c = report.cases.find((x) => x.input.id === "png-watermark")!;
    expect(c.status).toBe("fail");
    expect(c.steps[0]!.verdict).toBe("verified");
    expect(c.expectations[0]!.message).toMatch(/"copy": watermark command .* exited with 3/);
  });

  it("the run's own decoder replaces the config's, and the config's runs in the config's folder", async () => {
    const replaced = await run(config({ watermark: { decode: decodeArgv("fail") } }, [{ watermark: "kept" }], [{ name: "copy", use: "copy" }]), { watermark: tool });
    expect(replaced.cases.find((x) => x.input.id === "png-watermark")!.expectations[0]!.status).toBe("pass");
    // A decoder that reports whether a file is in its working folder: it is, so it "finds" the mark.
    await writeFile(join(dir, "cwd-marker"), "");
    const mark = index.fixtures.find((f) => f.id === "png-watermark")!.softBinding!.value;
    const script = `const fs=require("fs");console.log(JSON.stringify({alg:${JSON.stringify(ALG)},found:fs.existsSync("cwd-marker"),value:${JSON.stringify(mark)}}))`;
    const inFolder = await run(config({ watermark: { decode: [node, "-e", script] } }, [{ watermark: "kept" }], [{ name: "copy", use: "copy" }]));
    expect(inFolder.cases.find((x) => x.input.id === "png-watermark")!.expectations[0]!.status).toBe("pass");
  });

  it("the TrustMark example's config is valid, with a watermark check in every pipeline", async () => {
    const { loadConfig } = await import("@provenancepath/runner");
    const loaded = await loadConfig(fileURLToPath(new URL("../../../examples/trustmark/provenancepath.yml", import.meta.url)));
    expect(loaded.config.watermark?.decode).toEqual(["python3", "decode.py", "{input}"]);
    expect(loaded.config.pipelines.length).toBeGreaterThan(10);
    expect(loaded.config.pipelines.every((p) => p.steps.length === 1 && p.expect.some((e) => e.watermark === "kept"))).toBe(true);
  });

  it("checks the config", () => {
    const bad = (extra: Record<string, unknown>, e: unknown[] = [{ watermark: "kept" }]) => () => config(extra, e, [{ name: "c", use: "copy" }]);
    expect(bad({})).not.toThrow();
    expect(bad({ watermark: {} })).toThrow(/watermark needs decode or encode/);
    expect(bad({ watermark: { decode: [] } })).toThrow();
    expect(bad({}, [{ watermark: "gone" }])).toThrow();
    expect(bad({}, [{ watermark: [] }])).toThrow();
  });
});
