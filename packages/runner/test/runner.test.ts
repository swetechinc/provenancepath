import { execFileSync } from "node:child_process";
import { createServer, get, type Server } from "node:http";
import { mkdtemp, readdir, readFile, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { deriveVerdicts } from "@provenancepath/core";
import { generateFixtures, type FixtureIndex } from "@provenancepath/fixtures";
import { evaluateExpectations, observe, parseConfig, resolveInputs, run, withInputUrl, type LoadedConfig } from "@provenancepath/runner";
import { C2paVerifier } from "@provenancepath/verifier-c2pa";

let dir: string;
let index: FixtureIndex;

/** Major version of the installed ImageMagick (IM 7 ships `magick`, IM 6 `convert`), or 0. */
const imageMagickMajor = (() => {
  for (const bin of ["magick", "convert"]) {
    try {
      const m = /ImageMagick (\d+)\./.exec(execFileSync(bin, ["-version"], { encoding: "utf8" }));
      if (m) return Number(m[1]);
    } catch {
      /* not installed */
    }
  }
  return 0;
})();
const hasImageMagick = imageMagickMajor > 0;

beforeAll(async () => {
  dir = await mkdtemp(join(tmpdir(), "pp-runner-"));
  index = await generateFixtures({ outDir: join(dir, "fixtures") });
});

function config(doc: unknown): LoadedConfig {
  return parseConfig(doc, dir);
}

const SURVIVES = { id: "survives", verdict: ["verified", "untrusted", "re-signed"] };

describe("run", () => {
  it("copy keeps every credential, and the fixture test CA is used as the trust policy", async () => {
    const report = await run(config({ version: 1, inputs: [{ fixtures: "fixtures" }], pipelines: [{ name: "p", steps: [{ name: "c", use: "copy" }], expect: [SURVIVES] }] }));
    expect(report.trust.kind).toBe("fixtures-test-ca");
    expect(report.summary.total).toBe(index.fixtures.length);
    expect(report.summary.failed).toBe(0);
    for (const c of report.cases) {
      expect(c.original!.verdict).toBe(c.input.expectedVerdict);
      expect(c.steps[0]!.diagnosis!.cause).toBe("unchanged");
      expect(c.warnings).toBeUndefined();
    }
    // Inputs without a valid credential are skipped by default, not passed silently.
    const unsigned = report.cases.find((c) => c.input.id === "jpeg-unsigned")!;
    expect(unsigned.expectations[0]!.status).toBe("skipped");
  });

  it("simulated strip fails the check and names the first break", async () => {
    const report = await run(
      config({
        version: 1,
        inputs: [{ fixtures: "fixtures", cases: ["captured"] }],
        pipelines: [{ name: "p", steps: [{ name: "copy", use: "copy" }, { name: "cdn", use: "simulate", with: { action: "strip" } }], expect: [SURVIVES] }],
      }),
    );
    expect(report.summary.failed).toBe(4);
    for (const c of report.cases) {
      expect(c.steps.map((s) => s.verdict)).toEqual(["verified", "stripped"]);
      expect(c.firstBreak).toMatchObject({ step: "cdn", cause: "stripped-container-only" });
      expect(c.expectations[0]).toMatchObject({ status: "fail", at: "cdn" });
    }
    expect(report.summary.byBreakCause).toEqual({ "stripped-container-only": 4 });
  });

  it("sharp resize drops credentials and keeps step outputs as artifacts", async () => {
    const artifacts = join(dir, "artifacts");
    const report = await run(
      config({
        version: 1,
        inputs: [{ fixtures: "fixtures", cases: ["ai-generated"], formats: ["png"] }],
        pipelines: [{ name: "thumb", steps: [{ name: "resize", use: "sharp", with: { resize: { width: 100 }, keepMetadata: true } }], expect: [SURVIVES] }],
      }),
      { artifactsDir: artifacts },
    );
    const c = report.cases[0]!;
    expect(c.status).toBe("fail");
    expect(c.firstBreak!.cause).toBe("stripped-and-reencoded");
    expect(c.steps[0]!.details!.library).toMatch(/^sharp /);
    expect((await readdir(join(artifacts, "thumb", "png-ai-generated"))).sort()).toEqual(["0-original.png", "1-resize.png"]);
  });

  it("an input that is not in the trust policy is flagged against its fixture expectation", async () => {
    const report = await run(config({ version: 1, inputs: [{ fixtures: "fixtures", cases: ["captured"], formats: ["jpeg"] }], pipelines: [{ name: "p", steps: [{ name: "c", use: "copy" }] }] }), {
      verifier: new C2paVerifier(),
    });
    expect(report.cases[0]!.original!.verdict).toBe("untrusted");
    expect(report.cases[0]!.warnings?.[0]).toMatch(/expected to verify as "verified".*trust policy/);
  });

  it("filters pipelines by name and rejects unknown names", async () => {
    const cfg = config({
      version: 1,
      inputs: [{ fixtures: "fixtures", cases: ["captured"], formats: ["jpeg"] }],
      pipelines: [
        { name: "a", steps: [{ name: "c", use: "copy" }] },
        { name: "b", steps: [{ name: "c", use: "copy" }] },
      ],
    });
    expect((await run(cfg, { pipelines: ["b"] })).cases.map((c) => c.pipeline)).toEqual(["b"]);
    await expect(run(cfg, { pipelines: ["zzz"] })).rejects.toThrow(/Unknown pipeline: zzz/);
  });
});

describe("command adapter", () => {
  const copyScript = "require('fs').copyFileSync(process.argv[1], process.argv[2])";

  it("runs argv without a shell and reads {output}", async () => {
    const report = await run(
      config({
        version: 1,
        inputs: [{ fixtures: "fixtures", cases: ["captured"], formats: ["webp"] }],
        pipelines: [{ name: "p", steps: [{ name: "tool", use: "command", with: { run: [process.execPath, "-e", copyScript, "{input}", "{output}"] } }], expect: [SURVIVES] }],
      }),
    );
    expect(report.cases[0]!.status).toBe("pass");
    expect(report.cases[0]!.steps[0]!.diagnosis!.cause).toBe("unchanged");
  });

  it("does not interpret shell syntax in arguments", async () => {
    const marker = join(dir, "pwned");
    const report = await run(
      config({
        version: 1,
        inputs: [{ fixtures: "fixtures", cases: ["captured"], formats: ["jpeg"] }],
        pipelines: [
          {
            name: "p",
            steps: [{ name: "tool", use: "command", with: { run: [process.execPath, "-e", copyScript, "{input}", `{output}; touch ${marker}`] } }],
          },
        ],
      }),
    );
    // The literal "; touch ..." became part of one argument, so the copy failed instead of a second command running.
    expect(report.cases[0]!.status).toBe("error");
    expect(report.cases[0]!.error).toMatch(/exited with 1/);
    await expect(readFile(marker)).rejects.toThrow();
  });

  it("reports a missing binary and a failing exit as step errors", async () => {
    const report = await run(
      config({
        version: 1,
        inputs: [{ fixtures: "fixtures", cases: ["captured"], formats: ["jpeg"] }],
        pipelines: [
          { name: "missing", steps: [{ name: "t", use: "command", with: { run: ["definitely-not-a-real-binary-pp", "{input}"] } }] },
          { name: "exit", steps: [{ name: "t", use: "command", with: { run: [process.execPath, "-e", "console.error('bad input'); process.exit(3)"] } }] },
        ],
      }),
    );
    const byPipe = Object.fromEntries(report.cases.map((c) => [c.pipeline, c]));
    expect(byPipe.missing!.error).toMatch(/command not found: definitely-not-a-real-binary-pp/);
    expect(byPipe.exit!.error).toMatch(/exited with 3: bad input/);
    expect(report.summary.errored).toBe(2);
  });
});

describe("http adapter", () => {
  let server: Server;
  let base: string;
  beforeAll(async () => {
    server = createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on("data", (c: Buffer) => chunks.push(c));
      req.on("end", () => {
        const body = Buffer.concat(chunks);
        const path = new URL(req.url ?? "/", "http://x").pathname;
        if (path === "/echo") {
          res.writeHead(200, { "content-type": req.headers["content-type"] ?? "application/octet-stream" });
          res.end(body);
        } else if (path === "/form") {
          // Pull the file part back out of the multipart body.
          const type = req.headers["content-type"] ?? "";
          const boundary = type.slice(type.indexOf("boundary=") + "boundary=".length);
          const part = body.toString("latin1").split(`--${boundary}`)[1]!;
          const start = part.indexOf("\r\n\r\n") + 4;
          res.writeHead(200).end(Buffer.from(part.slice(start, part.length - 2), "latin1"));
        } else if (path === "/fetch") {
          // Like an image optimizer: fetch the image from the address in ?url= and send it back.
          // Only the runner's own file server on this machine, as an optimizer with an allow-list would.
          const src = new URL(new URL(req.url ?? "/", "http://x").searchParams.get("url") ?? "", "http://invalid");
          const port = Number.parseInt(src.port, 10);
          if (src.protocol !== "http:" || src.hostname !== "127.0.0.1" || !(port > 0 && port < 65536)) {
            res.writeHead(400).end("only addresses on 127.0.0.1 are fetched");
            return;
          }
          get({ host: "127.0.0.1", port, path: `${src.pathname}${src.search}` }, (r) => {
            res.writeHead(r.statusCode ?? 502, { "content-type": r.headers["content-type"] ?? "" });
            r.pipe(res);
          }).on("error", () => res.writeHead(502).end());
        } else if (path === "/no-fetch") {
          res.writeHead(400).end("url parameter is not allowed");
        } else if (path === "/html") {
          res.writeHead(200, { "content-type": "text/html" }).end("<html>login</html>");
        } else {
          res.writeHead(500).end("boom");
        }
      });
    });
    await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
    const addr = server.address() as { port: number };
    base = `http://127.0.0.1:${addr.port}`;
  });
  afterAll(() => new Promise<void>((r) => server.close(() => r())));

  it("is refused unless the config allows network access", () => {
    expect(() =>
      config({ version: 1, inputs: [{ fixtures: "fixtures" }], pipelines: [{ name: "p", steps: [{ name: "up", use: "http", with: { url: `${base}/echo` } }] }] }),
    ).toThrow(/allowNetwork/);
  });

  it("sends raw and multipart bodies, and rejects error statuses and non-images", async () => {
    const step = (name: string, w: Record<string, unknown>) => ({ name: "p-" + name, steps: [{ name: "up", use: "http", with: w }], expect: [SURVIVES] });
    const report = await run(
      config({
        version: 1,
        allowNetwork: true,
        inputs: [{ fixtures: "fixtures", cases: ["captured"], formats: ["png"] }],
        pipelines: [
          step("raw", { url: `${base}/echo?token=secret` }),
          step("form", { url: `${base}/form`, field: "file" }),
          step("500", { url: `${base}/fail` }),
          step("html", { url: `${base}/html` }),
        ],
      }),
    );
    const by = Object.fromEntries(report.cases.map((c) => [c.pipeline, c]));
    expect(by["p-raw"]!.error).toBeUndefined();
    expect(by["p-raw"]!.status).toBe("pass");
    expect(by["p-raw"]!.steps[0]!.details!.url).toBe(`${base}/echo?…`); // query strings are kept out of reports
    expect(by["p-form"]!.steps[0]!.diagnosis!.cause).toBe("unchanged");
    expect(by["p-500"]!.error).toMatch(/answered 500/);
    expect(by["p-html"]!.error).toMatch(/not an image ProvenancePath recognises/);
  });

  it("serves the input for services that fetch images by URL", async () => {
    const step = (name: string, w: Record<string, unknown>) => ({ name: "p-" + name, steps: [{ name: "get", use: "http", with: w }], expect: [SURVIVES] });
    const report = await run(
      config({
        version: 1,
        allowNetwork: true,
        inputs: [{ fixtures: "fixtures", cases: ["captured"], formats: ["jpeg", "avif"] }],
        pipelines: [
          step("fetch", { url: `${base}/fetch?url={input_url}`, method: "GET", serveInput: true }),
          step("no-fetch", { url: `${base}/no-fetch?url={input_url}`, method: "GET", serveInput: true }),
        ],
      }),
    );
    const fetched = report.cases.filter((c) => c.pipeline === "p-fetch");
    expect(fetched).toHaveLength(2);
    for (const c of fetched) {
      expect(c.error).toBeUndefined();
      expect(c.steps[0]!.details!.fetchedInput).toBe(1);
      expect(c.steps[0]!.diagnosis!.cause).toBe("unchanged");
    }
    const refused = report.cases.find((c) => c.pipeline === "p-no-fetch")!;
    expect(refused.error).toMatch(/answered 400/);
    expect(refused.error).toMatch(/never fetched the input/);
  });

  it("checks serveInput settings", () => {
    const one = (w: Record<string, unknown>) =>
      config({ version: 1, allowNetwork: true, inputs: [{ fixtures: "fixtures" }], pipelines: [{ name: "p", steps: [{ name: "s", use: "http", with: w }] }] });
    expect(() => one({ url: `${base}/fetch`, method: "GET", serveInput: true })).toThrow(/\{input_url\}/);
    expect(() => one({ url: `${base}/fetch?url={input_url}`, method: "GET" })).toThrow(/serveInput/);
    expect(() => one({ url: `${base}/fetch?url={input_url}`, serveInput: true, field: "file" })).toThrow(/cannot be used together/);
    expect(() => one({ url: `${base}/fetch?url={input_url}`, method: "GET", serveInput: true })).not.toThrow();
    expect(() => one({ url: `${base}/256x/{input_url_raw}`, method: "GET", serveInput: true })).not.toThrow();
  });

  it("puts the input's address into the url encoded or as is", () => {
    const at = "http://127.0.0.1:4567/abc/input.jpg";
    expect(withInputUrl("http://s/img?url={input_url}&w=1", at)).toBe("http://s/img?url=http%3A%2F%2F127.0.0.1%3A4567%2Fabc%2Finput.jpg&w=1");
    expect(withInputUrl("http://s/256x/{input_url_raw}", at)).toBe(`http://s/256x/${at}`);
    expect(withInputUrl("http://s/256x/%7Binput_url_raw%7D", at)).toBe(`http://s/256x/${at}`);
    expect(withInputUrl("http://s/%7Binput_url%7D", at)).toBe("http://s/http%3A%2F%2F127.0.0.1%3A4567%2Fabc%2Finput.jpg");
  });
});

describe.skipIf(!hasImageMagick)("imagemagick adapter (real ImageMagick)", () => {
  it.skipIf(imageMagickMajor !== 6)("IM 6: JPEG resize keeps a small manifest but breaks it, and mangles a multi-segment store", async () => {
    const report = await run(
      config({
        version: 1,
        inputs: [{ fixtures: "fixtures", cases: ["captured", "large-manifest"], formats: ["jpeg"] }],
        pipelines: [
          {
            name: "im",
            steps: [{ name: "resize", use: "imagemagick", with: { args: ["-resize", "50%"] } }],
            expect: [{ id: "never-tampered", at: "each", causeNot: ["carried-reencoded", "carried-modified"] }],
          },
        ],
      }),
    );
    const by = Object.fromEntries(report.cases.map((c) => [c.input.id, c]));
    expect(by["jpeg-captured"]!.firstBreak!.cause).toBe("carried-reencoded");
    expect(by["jpeg-captured"]!.finalVerdict).toBe("broken");
    const large = by["jpeg-large-manifest"]!;
    expect(large.firstBreak!.cause).toBe("carried-modified");
    expect(large.firstBreak!.summary).toMatch(/re-split without JPEG XT packet headers/);
    expect(large.steps[0]!.observation!.carrier.c2pa.unreadable).toBeTruthy();
    expect(report.summary.failed).toBe(2);
  });

  it.skipIf(imageMagickMajor < 7)("IM 7: JPEG resize drops the credential cleanly, small or multi-segment", async () => {
    const report = await run(
      config({
        version: 1,
        inputs: [{ fixtures: "fixtures", cases: ["captured", "large-manifest"], formats: ["jpeg"] }],
        pipelines: [
          {
            name: "im",
            steps: [{ name: "resize", use: "imagemagick", with: { args: ["-resize", "50%"] } }],
            expect: [{ id: "never-tampered", at: "each", causeNot: ["carried-reencoded", "carried-modified"] }],
          },
        ],
      }),
    );
    for (const c of report.cases) {
      expect(c.firstBreak!.cause, c.input.id).toBe("stripped-and-reencoded");
      expect(c.finalVerdict).toBe("stripped");
    }
    expect(report.summary.failed).toBe(0);
  });
});

describe("inputs", () => {
  it("expands globs, de-duplicates and fails on patterns that match nothing", async () => {
    const cfg = config({
      version: 1,
      inputs: [{ files: ["fixtures/jpeg/*.jpg", "fixtures/jpeg/captured.jpg"] }, { fixtures: "fixtures", formats: ["jpeg"] }],
      pipelines: [{ name: "p", steps: [{ name: "c", use: "copy" }] }],
    });
    const inputs = await resolveInputs(cfg);
    expect(inputs.length).toBe(index.fixtures.filter((f) => f.format === "jpeg").length);
    expect(inputs.find((i) => i.id === "fixtures/jpeg/captured.jpg")).toBeTruthy();
    const none = config({ version: 1, inputs: [{ files: ["nope/*.jpg"] }], pipelines: [{ name: "p", steps: [{ name: "c", use: "copy" }] }] });
    await expect(resolveInputs(none)).rejects.toThrow(/No files match "nope\/\*\.jpg"/);
  });

  it("reads files that are not images as unsupported instead of crashing", async () => {
    await writeFile(join(dir, "notes.txt"), "hello");
    const report = await run(config({ version: 1, inputs: [{ files: ["notes.txt"] }], pipelines: [{ name: "p", steps: [{ name: "c", use: "copy" }] }] }));
    expect(report.cases[0]!.original!.verdict).toBe("unsupported");
    expect(report.cases[0]!.status).toBe("pass");
  });
});

describe("digital source type expectation", () => {
  it("passes through the ingredient chain after a re-sign, and says so", async () => {
    const verifier = new C2paVerifier({ trustAnchors: await readFile(join(dir, "fixtures", index.trustAnchors), "utf8") });
    const ext = { jpeg: "jpg" } as const;
    const original = await observe("original", await readFile(join(dir, "fixtures", "jpeg", `ai-generated.${ext.jpeg}`)), verifier);
    const derived = await observe("resign", await readFile(join(dir, "fixtures", "jpeg", `derived.${ext.jpeg}`)), verifier);
    const [ov, dv] = deriveVerdicts([original, derived]);
    expect(dv).toBe("re-signed");
    const [r] = evaluateExpectations([{ at: "final", digitalSourceTypeKept: true }], {
      original,
      originalVerdict: ov!,
      steps: [{ step: "resign", adapter: "test", durationMs: 0, observation: derived, verdict: dv! }],
      finished: true,
      stepNames: ["resign"],
    });
    expect(r!.status).toBe("pass");
    expect(r!.message).toMatch(/only through its ingredient chain/);
  });
});
