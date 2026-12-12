import { mkdtemp, readFile } from "node:fs/promises";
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
let base: string;
beforeAll(async () => {
  dir = await mkdtemp(join(tmpdir(), "pp-cli-remote-"));
  expect(await main(["fixtures", "fx", "--formats", "jpeg", "--cases", "remote,sidecar"], io(dir).io)).toBe(0);
  base = Object.keys(JSON.parse(await readFile(join(dir, "fx", "index.json"), "utf8")).remoteManifests)[0]!;
});

describe("cli and manifests outside the file", () => {
  const trust = ["--trust", "fx/trust/anchors.pem"];
  it("inspect says a link was not looked up, and how to look it up", async () => {
    const t = io(dir);
    expect(await main(["inspect", "fx/jpeg/remote.jpg", ...trust], t.io)).toBe(0);
    expect(t.out()).toContain(`remote       ${base}jpeg/remote.c2pa, not looked up (read it from a folder with --remote-dir`);
  });

  it("inspect reads a mapped folder and a sidecar", async () => {
    const t = io(dir);
    expect(await main(["inspect", "fx/jpeg/remote.jpg", "fx/jpeg/sidecar.jpg", ...trust, "--remote-dir", `${base}=fx/manifests`], t.io)).toBe(0);
    expect(t.out()).toMatch(/checked with the manifest from a local folder/);
    expect(t.out()).toMatch(/\(no link in the file\), checked with the manifest from the sidecar file/);
    expect(t.out().match(/verdict {6}verified/g)).toHaveLength(2);
  });

  it("rejects a --remote-dir without a prefix ending in /", async () => {
    const t = io(dir);
    expect(await main(["inspect", "fx/jpeg/remote.jpg", "--remote-dir", "https://manifests.provenancepath.example=fx/manifests"], t.io)).toBe(2);
    expect(t.err()).toMatch(/--remote-dir needs <url-prefix>=<folder>/);
  });
});
