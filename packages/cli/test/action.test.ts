/** The GitHub Action's setup: use the build on npm only when it is this commit's code. */
import { execFile, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { cp, mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, expect, it } from "vitest";

const script = join(import.meta.dirname, "..", "..", "..", "scripts", "action-prebuilt.mjs");
let work: string;
let server: Server;
let registry: string;
let integrity: string;
let asked: string[] = [];

/** A checkout with the wrapper package, the cli it needs and a badge it doesn't. */
async function checkout(name: string) {
  const root = join(work, name);
  const packages = {
    provenancepath: { name: "provenancepath", files: ["bin.js"], dependencies: { "@provenancepath/cli": "workspace:*" } },
    cli: { name: "@provenancepath/cli", files: ["dist", "src"], dependencies: { sharp: "^0.35.0" } },
    badge: { name: "@provenancepath/badge", files: ["dist", "src"] },
  };
  for (const [folder, pkg] of Object.entries(packages)) {
    await mkdir(join(root, "packages", folder, "src"), { recursive: true });
    await writeFile(join(root, "packages", folder, "package.json"), JSON.stringify({ version: "1.2.3", ...pkg }));
    await writeFile(join(root, "packages", folder, "src", "index.ts"), "export const a: number = 1;\n");
  }
  return root;
}

/** Runs the script against a stand-in registry that has only @provenancepath/cli@1.2.3. */
function run(root: string, from = registry) {
  asked = [];
  return new Promise<{ status: number | null; out: string }>((done) => {
    const child = execFile(process.execPath, [script, root], { env: { ...process.env, npm_config_registry: from } }, (_, stdout, stderr) => done({ status: child.exitCode, out: stdout + stderr }));
  });
}

beforeAll(async () => {
  work = await mkdtemp(join(tmpdir(), "pp-action-"));
  const published = await checkout("published");
  await mkdir(join(work, "tar"));
  await cp(join(published, "packages", "cli"), join(work, "tar", "package"), { recursive: true });
  await mkdir(join(work, "tar", "package", "dist"));
  await writeFile(join(work, "tar", "package", "dist", "bin.js"), "// from npm\n");
  expect(spawnSync("tar", ["-czf", join(work, "cli.tgz"), "-C", join(work, "tar"), "package"]).status).toBe(0);
  const tarball = await readFile(join(work, "cli.tgz"));
  integrity = `sha512-${createHash("sha512").update(tarball).digest("base64")}`;
  server = createServer((req, res) => {
    asked.push(req.url!);
    if (req.url === "/@provenancepath/cli/1.2.3") res.end(JSON.stringify({ dist: { tarball: `${registry}/cli.tgz`, integrity } }));
    else if (req.url === "/cli.tgz") res.end(tarball);
    else res.writeHead(404).end();
  });
  await new Promise<void>((ready) => server.listen(0, "127.0.0.1", ready));
  registry = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});

afterAll(async () => {
  server.close();
  await rm(work, { recursive: true, force: true });
});

it("uses the published build when its source is this commit's, asking for the exact version of only what the command needs", async () => {
  const root = await checkout("same");
  const dist = join(root, "packages", "cli", "dist");
  await mkdir(dist);
  await writeFile(join(dist, "stale.js"), "");
  const r = await run(root);
  expect(r.status, r.out).toBe(0);
  expect(await readFile(join(dist, "bin.js"), "utf8")).toBe("// from npm\n");
  await expect(readFile(join(dist, "stale.js"))).rejects.toThrow();
  expect(asked).toEqual(["/@provenancepath/cli/1.2.3", "/cli.tgz"]);
});

it("asks for a build from source when a source file changed, was added or was removed since the release", async () => {
  const src = (root: string, file: string) => join(root, "packages", "cli", "src", file);
  const changed = await checkout("changed");
  await writeFile(src(changed, "index.ts"), "export const a: number = 2;\n");
  const added = await checkout("added");
  await writeFile(src(added, "new.ts"), "");
  const removed = await checkout("removed");
  await rm(src(removed, "index.ts"));
  for (const root of [changed, added, removed]) {
    const r = await run(root);
    expect(r.status, r.out).toBe(1);
    expect(r.out).toContain("differs from 1.2.3 on npm: building from source");
    await expect(readFile(join(root, "packages", "cli", "dist", "bin.js"))).rejects.toThrow();
  }
});

it("asks for a build from source when npm does not have the version yet, can't be reached or sends a file that fails its hash", async () => {
  const unpublished = await checkout("unpublished");
  const pkg = join(unpublished, "packages", "cli", "package.json");
  await writeFile(pkg, (await readFile(pkg, "utf8")).replace("1.2.3", "1.2.4"));
  const missing = await run(unpublished);
  expect(missing.status, missing.out).toBe(1);
  expect(missing.out).toContain("npm does not have every package at 1.2.4: building from source");

  const offline = await run(await checkout("offline"), "http://registry.invalid");
  expect(offline.status, offline.out).toBe(1);
  expect(offline.out).toContain("Could not download 1.2.3 from npm, so building from source.");

  const root = await checkout("tampered");
  const right = integrity;
  integrity = `sha512-${createHash("sha512").update("something else").digest("base64")}`;
  const tampered = await run(root);
  integrity = right;
  expect(tampered.status, tampered.out).toBe(1);
  expect(tampered.out).toContain("does not match its published hash");
  await expect(readFile(join(root, "packages", "cli", "dist", "bin.js"))).rejects.toThrow();
});
