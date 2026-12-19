/** Release candidate: every package ships at one version, and the CLI reports it. */
import { chmod, mkdir, mkdtemp, readFile, readdir, writeFile } from "node:fs/promises";
import { spawnSync } from "node:child_process";
import { tmpdir } from "node:os";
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

it("runs the release workflow's publish step as written, and npm takes each tarball as a local file", async () => {
  // npm reads a bare "dist-packages/x.tgz" as a GitHub "owner/repo" and tries git, which failed the first publish.
  const workflow = await readFile(join(root, "..", ".github", "workflows", "release.yml"), "utf8");
  const step = /- name: Publish\n(?:.*\n)*?\s+run: \|\n((?: {10}.*\n)+)/.exec(workflow)?.[1];
  expect(step).toBeDefined();
  const script = step!.replace(/^ {10}/gm, "");
  // A version never published: newer npm refuses even a dry run over a version that is on the registry,
  // so the packages' own version stops working here once it is released.
  const version = "0.0.0-publish-test";
  const work = await mkdtemp(join(tmpdir(), "pp-publish-"));
  const real = spawnSync("bash", ["-c", "command -v npm"], { encoding: "utf8" }).stdout.trim();
  // Stand-in npm: nothing is published yet, and publish is a dry run of the real npm on the same argument.
  await mkdir(join(work, "bin"));
  await writeFile(
    join(work, "bin", "npm"),
    `#!/bin/bash\nif [ "$1" = view ]; then exit 1; fi\nargs=(); for a in "$@"; do [ "$a" = --provenance ] || args+=("$a"); done\necho "publish $2" >> "${work}/log"\nexec "${real}" "\${args[@]}" --dry-run\n`,
  );
  await chmod(join(work, "bin", "npm"), 0o755);
  // A tiny tarball for each package, named as pnpm pack names it.
  for (const d of await readdir(root)) {
    const pkg = JSON.parse(await readFile(join(root, d, "package.json"), "utf8")) as { name: string };
    const src = join(work, "src", d, "package");
    await mkdir(src, { recursive: true });
    await writeFile(join(src, "package.json"), JSON.stringify({ name: pkg.name, version }));
    const file = `${pkg.name.replace("@", "").replace("/", "-")}-${version}.tgz`;
    await mkdir(join(work, "dist-packages"), { recursive: true });
    expect(spawnSync("tar", ["czf", join(work, "dist-packages", file), "-C", join(work, "src", d), "package"]).status).toBe(0);
  }
  const run = spawnSync("bash", ["-e", "-c", script], {
    cwd: work,
    env: { ...process.env, PATH: `${join(work, "bin")}:${process.env.PATH}`, TAG: `v${version}`, GIT_TERMINAL_PROMPT: "0", GIT_SSH_COMMAND: "false" },
    encoding: "utf8",
    timeout: 120_000,
  });
  expect(run.status, run.stderr + run.stdout).toBe(0);
  const log = (await readFile(join(work, "log"), "utf8")).trim().split("\n");
  expect(log).toHaveLength((await readdir(root)).length);
  for (const line of log) expect(line).toMatch(/^publish \.\//);
  expect(run.stdout + run.stderr).not.toMatch(/git/);
}, 180_000);

it("pins every third-party action in the workflows and the Action to a full commit SHA", async () => {
  // A tag like @v4 can be moved by whoever controls the action's repository; a commit SHA cannot.
  const files = [join(root, "..", "action.yml"), ...(await readdir(join(root, "..", ".github", "workflows"))).map((f) => join(root, "..", ".github", "workflows", f))];
  let count = 0;
  for (const f of files) {
    for (const m of (await readFile(f, "utf8")).matchAll(/uses:\s*(\S+)(.*)/g)) {
      if (m[1].startsWith("./")) continue;
      count++;
      expect(m[1], `${f}: ${m[1]}`).toMatch(/^[\w.-]+\/[\w.-]+@[0-9a-f]{40}$/);
      expect(m[2], `${f}: ${m[1]} names its version in a comment`).toMatch(/# v\d+\.\d+\.\d+/);
    }
  }
  expect(count).toBeGreaterThan(10);
});

it("checks npm is new enough for trusted publishing before publishing anything", async () => {
  const workflow = await readFile(join(root, "..", ".github", "workflows", "release.yml"), "utf8");
  const step = /- name: Check npm can use trusted publishing\n(?:.*\n)*?\s+run: \|\n((?: {10}.*\n)+)/.exec(workflow)?.[1];
  expect(step).toBeDefined();
  const script = step!.replace(/^ {10}/gm, "");
  // The step comes before the publish step, so a failure stops the job first.
  expect(workflow.indexOf("Check npm can use trusted publishing")).toBeLessThan(workflow.indexOf("- name: Publish"));
  const work = await mkdtemp(join(tmpdir(), "pp-npmver-"));
  await mkdir(join(work, "bin"));
  const run = async (version: string) => {
    await writeFile(join(work, "bin", "npm"), `#!/bin/bash\necho ${version}\n`);
    await chmod(join(work, "bin", "npm"), 0o755);
    return spawnSync("bash", ["-e", "-c", script], { env: { ...process.env, PATH: `${join(work, "bin")}:${process.env.PATH}` }, encoding: "utf8" }).status;
  };
  expect(await run("11.5.1")).toBe(0);
  expect(await run("11.10.0")).toBe(0);
  expect(await run("12.0.0")).toBe(0);
  expect(await run("11.5.0")).toBe(1);
  expect(await run("10.9.2")).toBe(1);
});
