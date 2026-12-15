import { existsSync } from "node:fs";
import { mkdtemp, readFile, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeAll, describe, expect, it } from "vitest";
import { main } from "@provenancepath/cli";
import { TRUST_LISTS, TRUST_MAX_AGE_MS, TrustListError, c2paTrustLists, downloadTrustLists, trustCacheDir } from "../src/trustlists.js";

function io(cwd: string) {
  const out: string[] = [];
  const err: string[] = [];
  return { io: { stdout: (s: string) => out.push(s), stderr: (s: string) => err.push(s), cwd, color: false }, out: () => out.join(""), err: () => err.join("") };
}

let dir: string;
let pem: string;
beforeAll(async () => {
  dir = await mkdtemp(join(tmpdir(), "pp-trustlists-"));
  const t = io(dir);
  expect(await main(["fixtures", "fx", "--formats", "jpeg", "--cases", "captured,ai-generated"], t.io)).toBe(0);
  pem = await readFile(join(dir, "fx/trust/anchors.pem"), "utf8");
});

const saved = process.env.PROVENANCEPATH_TRUST_DIR;
afterEach(() => {
  if (saved === undefined) delete process.env.PROVENANCEPATH_TRUST_DIR;
  else process.env.PROVENANCEPATH_TRUST_DIR = saved;
});

/** A stand-in for the network that records what was asked for. */
function fetcher(body: (url: string) => string | Error = () => pem) {
  const asked: string[] = [];
  const f = async (url: string) => {
    asked.push(url);
    const b = body(url);
    if (b instanceof Error) throw b;
    return b;
  };
  return { f, asked };
}

describe("C2PA trust lists", () => {
  it("downloads all four lists into an empty cache and sorts them by kind", async () => {
    const cache = join(await mkdtemp(join(tmpdir(), "pp-cache-")), "trust");
    const net = fetcher();
    const lists = await c2paTrustLists({ dir: cache, fetcher: net.f });
    expect(net.asked).toEqual(TRUST_LISTS.map((l) => l.url));
    expect(lists).toMatchObject({ dir: cache, downloaded: true });
    expect(lists.anchors).toHaveLength(2);
    expect(lists.allowed).toHaveLength(1);
    expect(lists.tsa).toHaveLength(1);
    expect(lists.stale).toBeUndefined();
    for (const l of TRUST_LISTS) expect(existsSync(join(cache, l.file))).toBe(true);
    const meta = JSON.parse(await readFile(join(cache, "fetched.json"), "utf8"));
    expect(Object.keys(meta.files)).toEqual(TRUST_LISTS.map((l) => l.file));
  });

  it("uses a copy younger than a week without asking the network, and refreshes an older one", async () => {
    const cache = await mkdtemp(join(tmpdir(), "pp-cache-"));
    const t0 = new Date("2026-12-01T00:00:00Z");
    await downloadTrustLists(cache, fetcher().f, t0);
    const quiet = fetcher(() => new Error("no network in this test"));
    const fresh = await c2paTrustLists({ dir: cache, fetcher: quiet.f, now: new Date(t0.getTime() + TRUST_MAX_AGE_MS - 1000) });
    expect(quiet.asked).toEqual([]);
    expect(fresh).toMatchObject({ downloaded: false, fetchedAt: t0 });
    const later = new Date(t0.getTime() + TRUST_MAX_AGE_MS + 1000);
    const net = fetcher();
    const refreshed = await c2paTrustLists({ dir: cache, fetcher: net.f, now: later });
    expect(net.asked).toHaveLength(4);
    expect(refreshed).toMatchObject({ downloaded: true, fetchedAt: later });
  });

  it("falls back to an old copy when a refresh fails, and says why", async () => {
    const cache = await mkdtemp(join(tmpdir(), "pp-cache-"));
    const t0 = new Date("2026-11-01T00:00:00Z");
    await downloadTrustLists(cache, fetcher().f, t0);
    const down = fetcher(() => new Error("getaddrinfo ENOTFOUND"));
    const lists = await c2paTrustLists({ dir: cache, fetcher: down.f, now: new Date("2026-12-15T00:00:00Z") });
    expect(lists.downloaded).toBe(false);
    expect(lists.fetchedAt).toEqual(t0);
    expect(lists.stale).toMatch(/could not download the C2PA conformance program trust list .*ENOTFOUND/);
    expect(lists.anchors).toHaveLength(2);
  });

  it("refuses with a way forward when there is no copy and the network fails", async () => {
    const cache = await mkdtemp(join(tmpdir(), "pp-cache-"));
    await expect(c2paTrustLists({ dir: cache, fetcher: fetcher(() => new Error("timed out")).f })).rejects.toThrow(TrustListError);
    await expect(c2paTrustLists({ dir: cache, fetcher: fetcher(() => new Error("timed out")).f })).rejects.toThrow(/timed out\. Check the network, or pass trust lists you already have with --trust/);
  });

  it("writes nothing when a list is not PEM, such as an error page", async () => {
    const cache = await mkdtemp(join(tmpdir(), "pp-cache-"));
    const page = fetcher((url) => (url.endsWith("allowed.pem") ? "<html>rate limited</html>" : pem));
    await expect(c2paTrustLists({ dir: cache, fetcher: page.f })).rejects.toThrow(/Verify interim known end-entity certificates .* is not a PEM certificate list/);
    expect(existsSync(join(cache, "fetched.json"))).toBe(false);
    expect(existsSync(join(cache, "C2PA-TRUST-LIST.pem"))).toBe(false);
  });

  it("downloads again when a cached list was changed or cut short", async () => {
    const cache = await mkdtemp(join(tmpdir(), "pp-cache-"));
    const t0 = new Date();
    await downloadTrustLists(cache, fetcher().f, t0);
    await writeFile(join(cache, "C2PA-TRUST-LIST.pem"), pem.slice(0, 200));
    const net = fetcher();
    const lists = await c2paTrustLists({ dir: cache, fetcher: net.f, now: new Date(t0.getTime() + 1000) });
    expect(net.asked).toHaveLength(4);
    expect(lists.downloaded).toBe(true);
    expect(await readFile(join(cache, "C2PA-TRUST-LIST.pem"), "utf8")).toBe(pem);
  });

  it("keeps the cache under PROVENANCEPATH_TRUST_DIR, else the user's cache folder", () => {
    expect(trustCacheDir({ PROVENANCEPATH_TRUST_DIR: "/x/trust" })).toBe("/x/trust");
    expect(trustCacheDir({ XDG_CACHE_HOME: "/c" })).toBe(join("/c", "provenancepath", "trust"));
  });
});

describe("cli --c2pa-trust and trust-lists", () => {
  it("inspect --c2pa-trust judges the signer against the cached lists", async () => {
    const cache = await mkdtemp(join(tmpdir(), "pp-cache-"));
    // The fixtures' test CA stands in for the real lists, so no network is needed.
    await downloadTrustLists(cache, fetcher().f);
    process.env.PROVENANCEPATH_TRUST_DIR = cache;
    const without = io(dir);
    expect(await main(["inspect", "fx/jpeg/ai-generated.jpg"], without.io)).toBe(0);
    expect(without.out()).toMatch(/verdict {6}untrusted/);
    const withLists = io(dir);
    expect(await main(["inspect", "fx/jpeg/ai-generated.jpg", "--c2pa-trust"], withLists.io)).toBe(0);
    expect(withLists.out()).toMatch(/verdict {6}verified/);
    expect(withLists.err()).toBe("");
    const json = io(dir);
    expect(await main(["inspect", "fx/jpeg/captured.jpg", "--c2pa-trust", "--json"], json.io)).toBe(0);
    expect(JSON.parse(json.out())[0]).toMatchObject({ verdict: "verified" });
  });

  it("trust-lists copies the lists into a folder and prints config lines that a test run accepts", async () => {
    const cache = await mkdtemp(join(tmpdir(), "pp-cache-"));
    await downloadTrustLists(cache, fetcher().f);
    process.env.PROVENANCEPATH_TRUST_DIR = cache;
    const t = io(dir);
    expect(await main(["trust-lists", "lists"], t.io)).toBe(0);
    expect(t.out()).toMatch(/Using the C2PA trust lists in/);
    for (const l of TRUST_LISTS) expect(await readFile(join(dir, "lists", l.file), "utf8")).toBe(pem);
    const yaml = t.out().slice(t.out().indexOf("trust:\n"), t.out().indexOf("Refresh"));
    expect(yaml).toMatch(/anchors: \[lists\/C2PA-TRUST-LIST\.pem, lists\/verify-anchors\.pem\]/);
    await writeFile(
      join(dir, "with-lists.yml"),
      [
        "version: 1",
        yaml.trimEnd(),
        "inputs:",
        "  - fixtures: ./fx",
        "pipelines:",
        "  - name: as-is",
        "    steps:",
        "      - name: copy",
        "        use: command",
        "        with:",
        `          run: [node, -e, "require('fs').copyFileSync(process.argv[1], process.argv[2])", "{input}", "{output}"]`,
        "    expect:",
        "      - id: trusted",
        "        verdict: [verified]",
        "",
      ].join("\n"),
    );
    const run = io(dir);
    expect(await main(["test", "--config", "with-lists.yml"], run.io)).toBe(0);
    expect(run.out()).toMatch(/2 passed, 0 failed/);
  });

  it("refuses an extra argument", async () => {
    const t = io(dir);
    expect(await main(["trust-lists", "a", "b"], t.io)).toBe(2);
    expect(t.err()).toMatch(/at most one folder/);
  });
});
