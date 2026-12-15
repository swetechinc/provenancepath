import { mkdtemp, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { ConfigError, loadConfig, parseConfig } from "@provenancepath/runner";

const ok = {
  version: 1,
  inputs: [{ fixtures: "./fixtures" }],
  pipelines: [{ name: "p", steps: [{ name: "s", use: "sharp", with: { resize: { width: 10 } } }], expect: [{ verdict: ["verified"] }] }],
};

const issues = (doc: unknown): string[] => {
  try {
    parseConfig(doc, "/");
  } catch (e) {
    if (e instanceof ConfigError) return e.issues;
    throw e;
  }
  return [];
};

describe("config", () => {
  it("accepts a minimal config and fills defaults", () => {
    const { config } = parseConfig(ok, "/base");
    expect(config.allowNetwork).toBe(false);
    expect(config.pipelines[0]!.expect[0]!.at).toBe("final");
  });

  it("rejects unknown keys, so typos do not silently disable checks", () => {
    expect(issues({ ...ok, pipelines: [{ ...ok.pipelines[0], expects: [] }] }).join()).toMatch(/expects/);
    expect(issues({ ...ok, pipelines: [{ name: "p", steps: [{ name: "s", use: "sharp", with: { width: 10 } }] }] }).join()).toMatch(/width/);
  });

  it("rejects unknown verdicts and causes", () => {
    expect(issues({ ...ok, pipelines: [{ ...ok.pipelines[0], expect: [{ verdict: ["fine"] }] }] }).join()).toMatch(/verdict/);
    expect(issues({ ...ok, pipelines: [{ ...ok.pipelines[0], expect: [{ causeNot: ["oops"] }] }] }).join()).toMatch(/causeNot/);
  });

  it("requires a check in every expectation and a real step for 'at'", () => {
    expect(issues({ ...ok, pipelines: [{ ...ok.pipelines[0], expect: [{ at: "final" }] }] }).join()).toMatch(/at least one check/);
    expect(issues({ ...ok, pipelines: [{ ...ok.pipelines[0], expect: [{ at: "nope", verdict: ["verified"] }] }] }).join()).toMatch(/'at' must be/);
  });

  it("rejects duplicate and reserved step names", () => {
    const dup = { name: "p", steps: [{ name: "a", use: "copy" }, { name: "a", use: "copy" }] };
    expect(issues({ ...ok, pipelines: [dup] }).join()).toMatch(/unique/);
    expect(issues({ ...ok, pipelines: [{ name: "p", steps: [{ name: "original", use: "copy" }] }] }).join()).toMatch(/reserved/);
  });

  it("refuses http steps unless allowNetwork is set", () => {
    const http = { ...ok, pipelines: [{ name: "p", steps: [{ name: "u", use: "http", with: { url: "https://example.com/upload" } }] }] };
    expect(issues(http).join()).toMatch(/allowNetwork/);
    expect(issues({ ...http, allowNetwork: true })).toEqual([]);
  });

  it("loads YAML and resolves paths against the config's folder", async () => {
    const d = await mkdtemp(join(tmpdir(), "pp-cfg-"));
    await writeFile(
      join(d, "provenancepath.yml"),
      "version: 1\ninputs:\n  - files: [a.jpg]\npipelines:\n  - name: p\n    steps:\n      - name: c\n        use: copy\n",
    );
    const loaded = await loadConfig(join(d, "provenancepath.yml"));
    expect(loaded.baseDir).toBe(d);
    await writeFile(join(d, "bad.yml"), "version: 1\ninputs: [\n");
    await expect(loadConfig(join(d, "bad.yml"))).rejects.toThrow(/Cannot parse YAML/);
    await expect(loadConfig(join(d, "missing.yml"))).rejects.toThrow(/Cannot read config .*missing\.yml: there is no such file\. Make one with "provenancepath init"/);
    await expect(loadConfig(d)).rejects.toThrow(/it is a folder, not a YAML file/);
  });
});
