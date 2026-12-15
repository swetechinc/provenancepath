import { execFileSync } from "node:child_process";
import { createServer, get as httpGet, type Server } from "node:http";
import { mkdtemp, readFile, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { main } from "@provenancepath/cli";
import { TOOL, loadConfig } from "@provenancepath/runner";
import { TEMPLATES } from "../src/templates.js";

function io(cwd: string) {
  const out: string[] = [];
  const err: string[] = [];
  return { io: { stdout: (s: string) => out.push(s), stderr: (s: string) => err.push(s), cwd, color: false }, out: () => out.join(""), err: () => err.join("") };
}

const hasFfmpeg = (() => {
  try {
    execFileSync("ffmpeg", ["-version"], { stdio: "ignore" });
    return true;
  } catch {
    return false;
  }
})();

// Stand-ins for the user's service: an upload endpoint that returns the file it
// was sent, and an image service that fetches ?url= and returns those bytes.
const servers: Server[] = [];
async function listen(handler: Parameters<typeof createServer>[1]): Promise<number> {
  const server = createServer(handler);
  servers.push(server);
  await new Promise<void>((done) => server.listen(0, "127.0.0.1", done));
  return (server.address() as { port: number }).port;
}
afterAll(() => Promise.all(servers.map((s) => new Promise((done) => s.close(done)))));

async function uploadEcho(): Promise<number> {
  return listen((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => chunks.push(c));
    req.on("end", () => {
      const body = Buffer.concat(chunks);
      // multipart/form-data with one file part: return that part's bytes.
      const boundary = /boundary=(?:"([^"]+)"|([^;]+))/.exec(req.headers["content-type"] ?? "");
      const b = boundary ? `--${boundary[1] ?? boundary[2]}` : "";
      const start = body.indexOf("\r\n\r\n") + 4;
      const end = body.indexOf(`\r\n${b}`, start);
      const file = boundary ? body.subarray(start, end) : body;
      res.writeHead(200, { "content-type": "application/octet-stream" }).end(file);
    });
  });
}

async function fetchByUrl(): Promise<number> {
  return listen((req, res) => {
    const target = new URL(new URL(req.url ?? "/", "http://x").searchParams.get("url") ?? "http://x/");
    // Like a real image service with a remote-pattern allowlist: only the
    // short-lived server ProvenancePath starts on 127.0.0.1 is fetched from.
    const port = Number(target.port);
    if (target.hostname !== "127.0.0.1" || !Number.isInteger(port) || port < 1024) return void res.writeHead(400).end();
    httpGet({ host: "127.0.0.1", port, path: target.pathname }, (r) => {
      const chunks: Buffer[] = [];
      r.on("data", (c: Buffer) => chunks.push(c));
      r.on("end", () => res.writeHead(r.statusCode ?? 502, { "content-type": r.headers["content-type"] ?? "application/octet-stream" }).end(Buffer.concat(chunks)));
    }).on("error", () => res.writeHead(502).end());
  });
}

/** Writes the template, points it at a stand-in service where it has one, makes small fixtures and runs it. */
async function runTemplate(name: string, port?: number) {
  const d = await mkdtemp(join(tmpdir(), `pp-tpl-${name}-`));
  const w = io(d);
  expect(await main(["init", "--template", name], w.io)).toBe(0);
  const file = join(d, "provenancepath.yml");
  let yml = await readFile(file, "utf8");
  if (port) {
    expect(yml).toMatch(/url: "http:\/\/127\.0\.0\.1:3000\//);
    // Only the port changes: the template's own path and query are what the stand-in answers.
    yml = yml.replace(/(?<=url: "http:\/\/127\.0\.0\.1:)3000(?=\/)/, String(port));
    await writeFile(file, yml);
  }
  const formats = /formats: \[([^\]]+)\]/.exec(yml)![1].replace(/ /g, "");
  expect(await main(["fixtures", "fixtures", "--formats", formats, "--cases", "captured,unsigned,ai-generated"], io(d).io)).toBe(0);
  const t = io(d);
  const code = await main(["test", "--no-color"], t.io);
  return { code, out: t.out() + t.err(), cases: formats.split(",").length * 3, written: w.out() };
}

describe("init templates", () => {
  it("lists every template, and refuses an unknown one", async () => {
    const d = await mkdtemp(join(tmpdir(), "pp-tpl-"));
    const l = io(d);
    expect(await main(["init", "--list"], l.io)).toBe(0);
    for (const t of TEMPLATES) expect(l.out()).toContain(t.name);
    const bad = io(d);
    expect(await main(["init", "--template", "nope"], bad.io)).toBe(2);
    expect(bad.err()).toMatch(/unknown template "nope"; choose one of: sharp, upload/);
  });

  it("names the next step the way init was run: through npx or installed", async () => {
    const saved = process.env.npm_command;
    try {
      process.env.npm_command = "exec";
      const viaNpx = io(await mkdtemp(join(tmpdir(), "pp-tpl-")));
      expect(await main(["init"], viaNpx.io)).toBe(0);
      expect(viaNpx.out()).toContain(`Next: npx provenancepath@${TOOL.version} fixtures fixtures && npx provenancepath@${TOOL.version} test\n`);
      delete process.env.npm_command;
      const installed = io(await mkdtemp(join(tmpdir(), "pp-tpl-")));
      expect(await main(["init"], installed.io)).toBe(0);
      expect(installed.out()).toMatch(/Next: provenancepath fixtures fixtures && provenancepath test\n/);
    } finally {
      if (saved === undefined) delete process.env.npm_command;
      else process.env.npm_command = saved;
    }
  });

  it.each(TEMPLATES.map((t) => t.name))("%s is a valid config", async (name) => {
    const d = await mkdtemp(join(tmpdir(), "pp-tpl-"));
    expect(await main(["init", join(d, "p.yml"), "-t", name], io(d).io)).toBe(0);
    const { config } = await loadConfig(join(d, "p.yml"));
    expect(config.pipelines.length).toBeGreaterThan(0);
    for (const p of config.pipelines) expect(p.expect.length).toBeGreaterThan(0);
  });

  it("sharp runs as is and finds what sharp drops", async () => {
    const r = await runTemplate("sharp");
    expect(r.out).toContain(`(${r.cases} cases`);
    expect(r.out).toContain("0 errored");
    expect(r.code).toBe(1);
    expect(r.out).toMatch(/stripped-and-reencoded/);
  });

  it("command runs as is, and its placeholder keeps every credential", async () => {
    const r = await runTemplate("command");
    expect(r.written).toMatch(/Edit the lines marked CHANGE first/);
    expect(r.out).toContain(`0 failed, 0 errored (${r.cases} cases`);
    expect(r.code).toBe(0);
  });

  it("upload sends each file to the service and checks what comes back", async () => {
    const r = await runTemplate("upload", await uploadEcho());
    expect(r.out).toContain(`0 failed, 0 errored (${r.cases} cases`);
    expect(r.code).toBe(0);
  });

  it("image-url lets the service fetch each file and checks what comes back", async () => {
    const r = await runTemplate("image-url", await fetchByUrl());
    expect(r.out).toContain(`0 failed, 0 errored (${r.cases} cases`);
    expect(r.code).toBe(0);
  });

  it.skipIf(!hasFfmpeg)("video runs with ffmpeg and finds what transcoding and packaging drop", async () => {
    const r = await runTemplate("video");
    expect(r.out).toContain("0 errored");
    expect(r.out).toContain(`(${r.cases * 2} cases`);
    expect(r.out).toMatch(/stripped-and-reencoded/);
    expect(r.code).toBe(1);
  }, 180_000);
});
