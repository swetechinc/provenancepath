// Puts the published build of ProvenancePath in place for the GitHub Action, so
// a run does not have to compile it. Uses only Node: nothing is installed yet when
// it runs.
//
//   node scripts/action-prebuilt.mjs [repository root]
//
// It downloads each package the command needs from npm, at exactly this
// checkout's version, and uses their dist/ folders only when every package's
// published source is byte for byte the source in this checkout. A commit
// between two releases, a tag npm does not have yet and a fork with changes all
// differ, and are built from source instead.
//
// Exits with 0 when the published build is in place. Anything else means: build from source.
import { execFile } from "node:child_process";
import { createHash } from "node:crypto";
import { cp, mkdir, mkdtemp, readFile, readdir, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { promisify } from "node:util";

const TIMEOUT_MS = 15_000;
// The variable npm itself reads, for a mirror.
const registry = (process.env.npm_config_registry || "https://registry.npmjs.org").replace(/\/+$/, "");
const root = resolve(process.argv[2] ?? join(import.meta.dirname, ".."));

/** The provenancepath package and the workspace packages it needs, by folder. */
async function neededPackages() {
  const byName = new Map();
  for (const folder of await readdir(join(root, "packages"))) {
    const pkg = JSON.parse(await readFile(join(root, "packages", folder, "package.json"), "utf8"));
    byName.set(pkg.name, { folder, ...pkg });
  }
  const needed = new Map();
  const add = (name) => {
    const pkg = byName.get(name);
    if (!pkg || needed.has(name)) return;
    needed.set(name, pkg);
    Object.keys(pkg.dependencies ?? {}).forEach(add);
  };
  add("provenancepath");
  // The wrapper package is one line with nothing to build.
  return [...needed.values()].filter((p) => p.files.includes("dist"));
}

/** Every file under a folder, as sorted relative paths. */
async function filesIn(dir) {
  const entries = await readdir(dir, { recursive: true, withFileTypes: true });
  return entries.filter((e) => !e.isDirectory()).map((e) => join(e.parentPath, e.name).slice(dir.length + 1)).sort();
}

async function sameFiles(a, b) {
  const [inA, inB] = await Promise.all([filesIn(a), filesIn(b)]);
  if (inA.join("\n") !== inB.join("\n")) return false;
  const same = await Promise.all(inA.map(async (f) => (await readFile(join(a, f))).equals(await readFile(join(b, f)))));
  return same.every(Boolean);
}

async function get(url) {
  const res = await fetch(url, { signal: AbortSignal.timeout(TIMEOUT_MS) });
  if (!res.ok) throw Object.assign(new Error(`${url} answered ${res.status}`), { status: res.status });
  return res;
}

/** Downloads one package, checks it against the registry's SHA-512 as npm does, and unpacks it. */
async function download(pkg, work) {
  const { dist } = await (await get(`${registry}/${pkg.name}/${pkg.version}`)).json();
  const tarball = Buffer.from(await (await get(dist.tarball)).arrayBuffer());
  const hash = `sha512-${createHash("sha512").update(tarball).digest("base64")}`;
  if (hash !== dist.integrity) throw new Error(`${dist.tarball} does not match its published hash`);
  const dir = join(work, pkg.folder);
  await mkdir(dir);
  await writeFile(join(dir, "package.tgz"), tarball);
  await promisify(execFile)("tar", ["-xzf", "package.tgz"], { cwd: dir });
  return join(dir, "package");
}

async function main() {
  const packages = await neededPackages();
  const version = packages[0].version;
  const work = await mkdtemp(join(tmpdir(), "provenancepath-action-"));
  try {
    const downloads = await Promise.allSettled(packages.map((p) => download(p, work)));
    const error = downloads.find((d) => d.status === "rejected")?.reason;
    if (error) {
      if (error.status === 404) console.log(`npm does not have every package at ${version}: building from source.`);
      else console.log(`Could not download ${version} from npm, so building from source. ${error.cause?.message ?? error.message}`);
      return 1;
    }
    const published = downloads.map((d) => d.value);
    for (const [i, p] of packages.entries()) {
      if (!(await sameFiles(join(published[i], "src"), join(root, "packages", p.folder, "src")))) {
        console.log(`This commit's ${p.name} differs from ${version} on npm: building from source.`);
        return 1;
      }
    }
    for (const [i, p] of packages.entries()) {
      const dist = join(root, "packages", p.folder, "dist");
      await rm(dist, { recursive: true, force: true });
      await cp(join(published[i], "dist"), dist, { recursive: true });
    }
    console.log(`Using the ${version} build from npm; its source is the same as this commit's.`);
    return 0;
  } finally {
    await rm(work, { recursive: true, force: true });
  }
}

process.exitCode = await main();
