/** Release candidate: every package ships at one version, and the CLI reports it. */
import { readFile, readdir } from "node:fs/promises";
import { spawnSync } from "node:child_process";
import { join } from "node:path";
import { expect, it } from "vitest";
import { main } from "@provenancepath/cli";
import { CLAIM_GENERATOR } from "@provenancepath/fixtures";

const root = join(import.meta.dirname, "..", "..");

it("gives every package the same version, and the CLI reports it", async () => {
  const versions = new Map<string, string>();
  for (const d of await readdir(root)) {
    const pkg = JSON.parse(await readFile(join(root, d, "package.json"), "utf8")) as { name: string; version: string; publishConfig?: { access?: string } };
    versions.set(pkg.name, pkg.version);
    expect([pkg.name, pkg.publishConfig?.access]).toEqual([pkg.name, "public"]);
  }
  expect(new Set(versions.values()).size).toBe(1);
  let out = "";
  expect(await main(["--version"], { stdout: (s) => (out += s), stderr: () => {}, cwd: root, color: false })).toBe(0);
  expect(out.trim()).toBe(versions.get("provenancepath"));
  // Fixture manifests name the generator at the same version.
  expect(CLAIM_GENERATOR.version).toBe(versions.get("@provenancepath/fixtures"));
});

it("installs the command from the provenancepath package only", async () => {
  // Two packages declaring the same bin would make the installed command depend on install order.
  const owners: string[] = [];
  for (const d of await readdir(root)) {
    const pkg = JSON.parse(await readFile(join(root, d, "package.json"), "utf8")) as { name: string; bin?: Record<string, string> };
    if (pkg.bin?.provenancepath) owners.push(pkg.name);
  }
  expect(owners).toEqual(["provenancepath"]);
});

it("publishes every package, dependencies before the packages that use them", async () => {
  const workflow = await readFile(join(root, "..", ".github", "workflows", "release.yml"), "utf8");
  const loop = /for name in ([^;]+); do/.exec(workflow)?.[1];
  expect(loop).toBeDefined();
  const order = loop!.trim().split(/\s+/).map((w) => (w === '""' ? "provenancepath" : `@provenancepath/${w}`));
  const deps = new Map<string, string[]>();
  for (const d of await readdir(root)) {
    const pkg = JSON.parse(await readFile(join(root, d, "package.json"), "utf8")) as { name: string; dependencies?: Record<string, string> };
    deps.set(pkg.name, Object.keys(pkg.dependencies ?? {}).filter((n) => n === "provenancepath" || n.startsWith("@provenancepath/")));
  }
  expect([...order].sort()).toEqual([...deps.keys()].sort());
  for (const [name, needs] of deps) for (const n of needs) expect(order.indexOf(n), `${n} before ${name}`).toBeLessThan(order.indexOf(name));
});

it("runs the release workflow's tag check as written: it passes on the packages' version and fails on any other", async () => {
  // The workflow only runs on a pushed tag, so this is the one place its shell is exercised before a release.
  const workflow = await readFile(join(root, "..", ".github", "workflows", "release.yml"), "utf8");
  const step = /- name: Check the tag matches every package's version\n(?:.*\n)*?\s+run: \|\n((?: {10}.*\n)+)/.exec(workflow)?.[1];
  expect(step).toBeDefined();
  const script = step!.replace(/^ {10}/gm, "");
  const version = (JSON.parse(await readFile(join(root, "cli", "package.json"), "utf8")) as { version: string }).version;
  const run = (tag: string) => spawnSync("bash", ["-e", "-c", script], { cwd: join(root, ".."), env: { ...process.env, TAG: tag }, encoding: "utf8" });
  const ok = run(`v${version}`);
  expect(ok.status, ok.stderr + ok.stdout).toBe(0);
  const wrong = run("v0.0.0-not-this");
  expect(wrong.status).toBe(1);
  expect(wrong.stdout).toContain("tag is v0.0.0-not-this");
});
