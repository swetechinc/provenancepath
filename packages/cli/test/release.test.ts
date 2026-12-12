/** Release candidate: every package ships at one version, and the CLI reports it. */
import { readFile, readdir } from "node:fs/promises";
import { join } from "node:path";
import { expect, it } from "vitest";
import { main } from "@provenancepath/cli";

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
});
