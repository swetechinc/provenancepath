import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { classifyDisclosure, deriveVerdict, diagnose } from "@provenancepath/core";
import { C2paVerifier } from "@provenancepath/verifier-c2pa";
import { describe, expect, it } from "vitest";
import { observe } from "@provenancepath/runner";

/**
 * Real-world files (see corpus/corpus.json). Run `node scripts/fetch-corpus.mjs`
 * first; CI does. Skipped when the corpus has not been downloaded.
 */
const root = join(__dirname, "..", "..", "..");
const corpus = JSON.parse(readFileSync(join(root, "corpus", "corpus.json"), "utf8")) as {
  trust: Array<{ file: string; kind: "anchors" | "allowed" | "tsa" }>;
  files: Array<{
    id: string;
    file: string;
    optional?: boolean;
    /** When the signing certificate expires (its notAfter, as an ISO time); from then on afterExpiry applies on top of expect. */
    expires?: string;
    afterExpiry?: Partial<Expected>;
    /** What changes when the time-stamp authority list is left out. */
    withoutTimestampAnchors?: Partial<Expected>;
    /** What changes without the list once the certificate has expired. */
    withoutTimestampAnchorsAfterExpiry?: Partial<Expected>;
    expect: Expected;
  }>;
};
interface Expected {
  verdict: string;
  presence?: string;
  integrity?: string;
  trust?: string;
  timestamp?: string;
  format?: string;
  disclosure?: string;
  disclosureBasis?: string;
  failures?: string[];
  credentialProblems?: string[];
  ingredientProblems?: string[];
}
const dir = join(root, ".corpus");
const ready = corpus.files.every((f) => f.optional || existsSync(join(dir, f.file))) && corpus.trust.every((t) => existsSync(join(dir, t.file)));
const present = corpus.files.filter((f) => existsSync(join(dir, f.file)));
const expectedFor = (f: (typeof corpus.files)[number], now = new Date(), withoutTsa = false): Expected => {
  const expired = !!f.expires && now >= new Date(f.expires);
  return {
    ...f.expect,
    ...(expired ? f.afterExpiry : {}),
    ...(withoutTsa ? f.withoutTimestampAnchors : {}),
    ...(withoutTsa && expired ? f.withoutTimestampAnchorsAfterExpiry : {}),
  };
};

const pem = (kind: string) => corpus.trust.filter((t) => t.kind === kind && existsSync(join(dir, t.file))).map((t) => readFileSync(join(dir, t.file), "utf8"));

describe.skipIf(!ready)("real-world corpus", () => {
  const verifier = new C2paVerifier({ trustAnchors: pem("anchors"), allowedList: pem("allowed"), timestampAnchors: pem("tsa") });
  const withoutTsa = new C2paVerifier({ trustAnchors: pem("anchors"), allowedList: pem("allowed") });

  const check = async (f: (typeof corpus.files)[number], e: Expected, v: C2paVerifier) => {
    const obs = await observe(f.file, new Uint8Array(readFileSync(join(dir, f.file))), v);
    return { obs, v: obs.verification, e };
  };

  // Every file, so the list is shown to change nothing it should not.
  it.each(present.map((f) => [f.id, f] as const))("%s without the time-stamp authority list", async (_id, f) => {
    const { v, e } = await check(f, expectedFor(f, new Date(), true), withoutTsa);
    expect(deriveVerdict(v)).toBe(e.verdict);
    if (e.trust) expect(v.trust).toBe(e.trust);
    if (e.integrity) expect(v.integrity).toBe(e.integrity);
    if (e.timestamp) expect(v.timestamp).toBe(e.timestamp);
    if (e.failures) expect(v.codes.failure).toEqual(expect.arrayContaining(e.failures));
    if (e.credentialProblems) expect(v.credentialProblems).toEqual(e.credentialProblems);
  });

  it.each(present.map((f) => [f.id, f] as const))("%s", async (_id, f) => {
    const { obs, v, e } = await check(f, expectedFor(f), verifier);
    expect(deriveVerdict(v)).toBe(e.verdict);
    if (e.presence) expect(v.presence).toBe(e.presence);
    if (e.integrity) expect(v.integrity).toBe(e.integrity);
    if (e.trust) expect(v.trust).toBe(e.trust);
    if (e.timestamp) expect(v.timestamp).toBe(e.timestamp);
    if (e.format) expect(v.format).toBe(e.format);
    if (e.failures) expect(v.codes.failure).toEqual(expect.arrayContaining(e.failures));
    if (e.credentialProblems) expect(v.credentialProblems).toEqual(e.credentialProblems);
    if (e.ingredientProblems) expect(v.ingredientProblems?.flatMap((p) => p.failures)).toEqual(expect.arrayContaining(e.ingredientProblems));
    const d = classifyDisclosure(v);
    if (e.disclosure) expect(d.class).toBe(e.disclosure);
    if (e.disclosureBasis) expect(d.basis).toBe(e.disclosureBasis);
    // Every real file is parsed without the container being called malformed when the engine accepts it.
    if (v.presence === "embedded" && v.integrity === "valid") expect(obs.carrier.wellFormed).toBe(true);
  });
});

describe("corpus expiry", () => {
  it("switches to the after-expiry result at the certificate's notAfter, not at midnight", () => {
    const f = { id: "x", file: "x.jpg", expires: "2027-02-20T15:15:53Z", expect: { verdict: "verified", trust: "trusted" }, afterExpiry: { verdict: "untrusted", trust: "untrusted" } };
    expect(expectedFor(f, new Date("2027-02-20T15:15:52Z")).verdict).toBe("verified");
    expect(expectedFor(f, new Date("2027-02-20T15:15:53Z"))).toMatchObject({ verdict: "untrusted", trust: "untrusted" });
    expect(expectedFor({ ...f, expires: undefined }, new Date("2099-01-01")).verdict).toBe("verified");
    // Without the TSA list, the after-expiry result for that case applies on top.
    const g = { ...f, afterExpiry: undefined, withoutTimestampAnchors: { timestamp: "untrusted" }, withoutTimestampAnchorsAfterExpiry: { verdict: "untrusted" } };
    expect(expectedFor(g, new Date("2027-02-21"))).toMatchObject({ verdict: "verified" });
    expect(expectedFor(g, new Date("2027-02-21"), true)).toMatchObject({ verdict: "untrusted", timestamp: "untrusted" });
    expect(expectedFor(g, new Date("2027-01-01"), true)).toMatchObject({ verdict: "verified", timestamp: "untrusted" });
  });
});

const hasJpegtran = spawnSync("jpegtran", ["-version"]).error === undefined;

describe.skipIf(!ready || !hasJpegtran)("real-world corpus through a lossless optimizer", () => {
  const verifier = new C2paVerifier({ trustAnchors: pem("anchors"), allowedList: pem("allowed"), timestampAnchors: pem("tsa") });
  const aiJpegs = present.filter((f) => f.file.endsWith(".jpg") && expectedFor(f).disclosure?.startsWith("ai-"));

  it.each(aiJpegs.map((f) => [f.id, f] as const))("jpegtran -copy all -optimize keeps every pixel of %s but breaks its credential", async (_id, f) => {
    const tmp = mkdtempSync(join(tmpdir(), "pp-corpus-"));
    try {
      const out = join(tmp, "out.jpg");
      const r = spawnSync("jpegtran", ["-copy", "all", "-optimize", "-outfile", out, join(dir, f.file)]);
      expect(r.status).toBe(0);
      const before = await observe("original", new Uint8Array(readFileSync(join(dir, f.file))), verifier);
      const after = await observe("jpegtran", new Uint8Array(readFileSync(out)), verifier);
      const d = diagnose(before, after);
      expect(d.pixelsChanged).toBe(false);
      expect(d.storeChanged).toBe(false);
      expect(deriveVerdict(after.verification)).toBe("broken");
      expect(["carried-lossless", "carried-container-rewritten"]).toContain(d.cause);
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });
});

