import { existsSync } from "node:fs";
import { mkdtemp, readFile, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { beforeAll, describe, expect, it } from "vitest";
import { main } from "@provenancepath/cli";

function io(cwd: string) {
  const out: string[] = [];
  const err: string[] = [];
  return { io: { stdout: (s: string) => out.push(s), stderr: (s: string) => err.push(s), cwd, color: false }, out: () => out.join(""), err: () => err.join("") };
}

let dir: string;
beforeAll(async () => {
  dir = await mkdtemp(join(tmpdir(), "pp-cli-"));
  const t = io(dir);
  expect(await main(["fixtures", "fx", "--formats", "jpeg,png", "--cases", "captured,unsigned,ai-generated"], t.io)).toBe(0);
  expect(t.out()).toMatch(/Wrote 6 fixtures/);
});

describe("cli", () => {
  it("prints help, the version, and rejects unknown commands with exit 2", async () => {
    const h = io(dir);
    expect(await main(["--help"], h.io)).toBe(0);
    expect(h.out()).toMatch(/provenancepath test/);
    const v = io(dir);
    expect(await main(["--version"], v.io)).toBe(0);
    const u = io(dir);
    expect(await main(["frobnicate"], u.io)).toBe(2);
    expect(u.err()).toMatch(/unknown command "frobnicate"/);
    const o = io(dir);
    expect(await main(["inspect", "--bogus"], o.io)).toBe(2);
  });

  it("init writes a sample config once", async () => {
    const d = await mkdtemp(join(tmpdir(), "pp-init-"));
    expect(await main(["init"], io(d).io)).toBe(0);
    expect(await readFile(join(d, "provenancepath.yml"), "utf8")).toMatch(/version: 1/);
    const again = io(d);
    expect(await main(["init"], again.io)).toBe(2);
    expect(again.err()).toMatch(/already exists/);
  });

  it("test runs a config, writes every report, and exits 1 when a check fails", async () => {
    await writeFile(
      join(dir, "provenancepath.yml"),
      [
        "version: 1",
        "inputs:",
        "  - fixtures: ./fx",
        "pipelines:",
        "  - name: passthrough",
        "    steps: [{ name: copy, use: copy }]",
        "    expect: [{ id: survives, verdict: [verified] }]",
        "  - name: thumbnail",
        "    steps: [{ name: resize, use: sharp, with: { resize: { width: 64 } } }]",
        "    expect: [{ id: survives, verdict: [verified, re-signed] }]",
      ].join("\n"),
    );
    const t = io(dir);
    const code = await main(["test", "--report", "json=out/r.json", "--report", "junit=out/r.xml", "--report", "html=out/r.html", "--report", "markdown=out/r.md"], t.io);
    expect(code).toBe(1);
    expect(t.out()).toMatch(/8 passed, 4 failed, 0 errored \(12 cases/);
    const json = JSON.parse(await readFile(join(dir, "out/r.json"), "utf8"));
    expect(json.summary.byBreakCause).toEqual({ "stripped-and-reencoded": 4 });
    expect(await readFile(join(dir, "out/r.xml"), "utf8")).toMatch(/<testsuites/);
    expect(await readFile(join(dir, "out/r.html"), "utf8")).toMatch(/<!doctype html>/);
    expect(await readFile(join(dir, "out/r.md"), "utf8")).toMatch(/8 of 12 passed/);

    const only = io(dir);
    expect(await main(["test", "--pipeline", "passthrough"], only.io)).toBe(0);
  });

  it("test reports config errors with exit 2 and a readable message", async () => {
    await writeFile(join(dir, "bad.yml"), "version: 1\ninputs: []\npipelines: []\n");
    const t = io(dir);
    expect(await main(["test", "-c", "bad.yml"], t.io)).toBe(2);
    expect(t.err()).toMatch(/Invalid config in .*bad\.yml\n {2}- inputs:/);
    const r = io(dir);
    expect(await main(["test", "--report", "pdf=x.pdf"], r.io)).toBe(2);
  });

  it("inspect and diff explain a file and a step", async () => {
    const i = io(dir);
    expect(await main(["inspect", "fx/jpeg/ai-generated.jpg", "--trust", "fx/trust/anchors.pem"], i.io)).toBe(0);
    expect(i.out()).toMatch(/verdict {6}verified/);
    expect(i.out()).toMatch(/trainedAlgorithmicMedia/);
    const noTrust = io(dir);
    await main(["inspect", "fx/png/captured.png"], noTrust.io);
    expect(noTrust.out()).toMatch(/verdict {6}untrusted[\s\S]*no trust anchors given/);
    const j = io(dir);
    await main(["inspect", "fx/png/unsigned.png", "--json"], j.io);
    expect(JSON.parse(j.out())[0].verdict).toBe("missing");
    const ai = io(dir);
    await main(["inspect", "fx/png/ai-generated.png", "--trust", "fx/trust/anchors.pem", "--json"], ai.io);
    const aiJson = JSON.parse(ai.out())[0];
    expect(aiJson.disclosure).toMatchObject({ class: "ai-generated", basis: "active-manifest" });
    expect(aiJson.pixels).toMatchObject({ frames: 1, depth: 8, sha256: expect.stringMatching(/^[0-9a-f]{64}$/) });
    const tsaOnly = io(dir);
    expect(await main(["inspect", "fx/png/captured.png", "--tsa", "fx/trust/anchors.pem"], tsaOnly.io)).toBe(2);
    expect(tsaOnly.err()).toMatch(/--tsa needs --trust or --allowed/);
    const folder = io(dir);
    expect(await main(["inspect", "fx/png/captured.png", "--trust", "fx/trust"], folder.io)).toBe(2);
    expect(folder.err()).toMatch(/--trust fx\/trust is a folder, not a PEM file/);
    expect(folder.err()).not.toMatch(/\n\s+at /);
    const missing = io(dir);
    expect(await main(["inspect", "fx/png/captured.png", "--allowed", "nope.pem"], missing.io)).toBe(2);
    expect(missing.err()).toMatch(/--allowed nope\.pem does not exist/);
    const noStamp = io(dir);
    expect(await main(["inspect", "fx/png/captured.png", "--trust", "fx/trust/anchors.pem", "--tsa", "fx/trust/anchors.pem"], noStamp.io)).toBe(0);
    expect(noStamp.out()).toMatch(/there is no timestamp, so this credential will read as untrusted once the signing certificate expires/);
    const d = io(dir);
    expect(await main(["diff", "fx/jpeg/captured.jpg", "fx/jpeg/unsigned.jpg"], d.io)).toBe(1);
    expect(d.out()).toMatch(/cause {6}stripped-container-only/);
  });
  it("--baseline fails only on regressions", async () => {
    const cfg = (width: number) =>
      writeFile(
        join(dir, "base.yml"),
        ["version: 1", "inputs: [{ fixtures: ./fx }]", "pipelines:", "  - name: thumb", `    steps: [{ name: resize, use: sharp, with: { resize: { width: ${width} } } }]`, "    expect: [{ id: survives, verdict: [verified] }]"].join("\n"),
      );
    await cfg(64);
    const missing = io(dir);
    expect(await main(["test", "-c", "base.yml", "--baseline", "b.json"], missing.io)).toBe(2);
    expect(missing.err()).toMatch(/--update-baseline/);
    expect(await main(["test", "-c", "base.yml", "--update-baseline"], io(dir).io)).toBe(2);
    expect(await main(["test", "-c", "base.yml", "--baseline", "b.json", "--update-baseline"], io(dir).io)).toBe(0);
    const known = io(dir);
    expect(await main(["test", "-c", "base.yml", "--baseline", "b.json", "--report", "junit=b.xml"], known.io)).toBe(0);
    expect(known.out()).toMatch(/0 regression/);
    expect(await readFile(join(dir, "b.xml"), "utf8")).toMatch(/<skipped/);
    // Remove one case from the baseline: it now counts as a new failure.
    const b = JSON.parse(await readFile(join(dir, "b.json"), "utf8"));
    const failingId = Object.keys(b.cases).find((k) => b.cases[k].status === "fail")!;
    b.cases[failingId] = { status: "pass" };
    await writeFile(join(dir, "b.json"), JSON.stringify(b));
    const reg = io(dir);
    expect(await main(["test", "-c", "base.yml", "--baseline", "b.json"], reg.io)).toBe(1);
    expect(reg.out()).toMatch(/1 regression/);
    expect(reg.out()).toContain(failingId);
  });
  it("--strict-baseline fails on any difference, and an errored run is never recorded", async () => {
    await writeFile(
      join(dir, "strict.yml"),
      ["version: 1", "inputs: [{ fixtures: ./fx }]", "pipelines:", "  - name: thumb", "    steps: [{ name: resize, use: sharp, with: { resize: { width: 64 } } }]", "    expect: [{ id: survives, verdict: [verified] }]"].join("\n"),
    );
    expect(await main(["test", "-c", "strict.yml", "--strict-baseline"], io(dir).io)).toBe(2);
    expect(await main(["test", "-c", "strict.yml", "--baseline", "s.json", "--update-baseline", "--strict-baseline"], io(dir).io)).toBe(2);
    expect(await main(["test", "-c", "strict.yml", "--baseline", "s.json", "--update-baseline"], io(dir).io)).toBe(0);
    expect(await main(["test", "-c", "strict.yml", "--baseline", "s.json", "--strict-baseline"], io(dir).io)).toBe(0);
    // A case in the baseline that did not run passes a plain comparison but not a strict one.
    const b = JSON.parse(await readFile(join(dir, "s.json"), "utf8"));
    b.cases["gone"] = { status: "pass" };
    await writeFile(join(dir, "s.json"), JSON.stringify(b));
    expect(await main(["test", "-c", "strict.yml", "--baseline", "s.json"], io(dir).io)).toBe(0);
    const strict = io(dir);
    expect(await main(["test", "-c", "strict.yml", "--baseline", "s.json", "--strict-baseline"], strict.io)).toBe(1);
    expect(strict.out()).toMatch(/1 baseline case\(s\) did not run/);

    // A service that is down errors every case; --update-baseline must not record that.
    await writeFile(
      join(dir, "down.yml"),
      ["version: 1", "allowNetwork: true", "inputs: [{ fixtures: ./fx }]", "pipelines:", "  - name: up", "    steps: [{ name: upload, use: http, with: { url: \"http://127.0.0.1:9/upload\", field: file } }]", "    expect: [{ id: survives, verdict: [verified] }]"].join("\n"),
    );
    const down = io(dir);
    expect(await main(["test", "-c", "down.yml", "--baseline", "down.json", "--update-baseline"], down.io)).toBe(1);
    expect(down.err()).toMatch(/errored, so the baseline was not written/);
    await expect(readFile(join(dir, "down.json"), "utf8")).rejects.toThrow();
  });
});

const corpus = join(__dirname, "..", "..", "..", ".corpus");
const corpusFiles = ["gemini-app.jpg", "google-genai-2.2-a.jpg", "C2PA-TRUST-LIST.pem", "verify-anchors.pem", "C2PA-TSA-TRUST-LIST.pem"].map((f) => join(corpus, f));

describe.skipIf(!corpusFiles.every(existsSync))("cli timestamps on real files", () => {
  const [gemini, google, c2pa, verify, tsa] = corpusFiles as [string, string, string, string, string];
  const trust = ["--trust", c2pa, "--trust", verify];

  it("uses --tsa, and suggests it only when it is missing", async () => {
    const withTsa = io(corpus);
    expect(await main(["inspect", gemini, ...trust, "--tsa", tsa], withTsa.io)).toBe(0);
    expect(withTsa.out()).toMatch(/timestamp {4}from a trusted time-stamp authority/);
    expect(withTsa.out()).not.toMatch(/will read as untrusted/);
    const without = io(corpus);
    expect(await main(["inspect", gemini, ...trust], without.io)).toBe(0);
    expect(without.out()).toMatch(/timestamp {4}from an untrusted time-stamp authority/);
    expect(without.out()).toMatch(/\(add the C2PA TSA trust list with --tsa\)/);
    // A list that does not hold the authority: the hint would only repeat what the user did.
    const wrongList = io(corpus);
    expect(await main(["inspect", gemini, ...trust, "--tsa", verify], wrongList.io)).toBe(0);
    expect(wrongList.out()).toMatch(/timestamp {4}from an untrusted time-stamp authority/);
    expect(wrongList.out()).not.toMatch(/--tsa\)/);
  });

  it("shows where a credential came from", async () => {
    const t = io(corpus);
    expect(await main(["inspect", google, ...trust, "--tsa", tsa], t.io)).toBe(0);
    // A transcode of an AI image whose parent was itself made from an earlier AI image: four manifests deep.
    expect(t.out()).toMatch(/history\n {4}urn:c2pa:\S+ · signed by Google Media Processing Services/);
    expect(t.out()).toMatch(/\n {6}parentOf: urn:c2pa:\S+ · signed by Google/);
    expect(t.out()).toMatch(/\n {8}c2pa\.created \[trainedAlgorithmicMedia\]/);
    const j = io(corpus);
    expect(await main(["inspect", google, "--json"], j.io)).toBe(0);
    const [r] = JSON.parse(j.out());
    expect(r.history.map((e: { depth: number }) => e.depth)).toEqual([0, 1, 2, 3]);
  });

  it("names the right reason when a timestamp is not checked", async () => {
    const none = io(corpus);
    expect(await main(["inspect", google], none.io)).toBe(0);
    expect(none.out()).toMatch(/timestamp {4}authority not checked \(no trust policy\)/);
  });

  it("names --tsa when its file is not a usable certificate list", async () => {
    const d = await mkdtemp(join(tmpdir(), "pp-tsa-"));
    await writeFile(join(d, "bad.pem"), "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n");
    const bad = io(d);
    expect(await main(["inspect", gemini, ...trust, "--tsa", "bad.pem"], bad.io)).toBe(2);
    expect(bad.err()).toMatch(/--tsa hold a certificate block that does not parse/);
  });
});
