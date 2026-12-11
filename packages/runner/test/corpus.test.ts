import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { classifyDisclosure, deriveVerdict } from "@provenancepath/core";
import { C2paVerifier } from "@provenancepath/verifier-c2pa";
import { describe, expect, it } from "vitest";
import { observe } from "@provenancepath/runner";

/**
 * Real-world files (see corpus/corpus.json). Run `node scripts/fetch-corpus.mjs`
 * first; CI does. Skipped when the corpus has not been downloaded.
 */
const root = join(__dirname, "..", "..", "..");
const corpus = JSON.parse(readFileSync(join(root, "corpus", "corpus.json"), "utf8")) as {
  trust: Array<{ file: string; kind: "anchors" | "allowed" }>;
  files: Array<{
    id: string;
    file: string;
    expect: {
      verdict: string;
      presence?: string;
      integrity?: string;
      trust?: string;
      format?: string;
      disclosure?: string;
      disclosureBasis?: string;
      failures?: string[];
      credentialProblems?: string[];
      ingredientProblems?: string[];
    };
  }>;
};
const dir = join(root, ".corpus");
const ready = corpus.files.every((f) => existsSync(join(dir, f.file))) && corpus.trust.every((t) => existsSync(join(dir, t.file)));

describe.skipIf(!ready)("real-world corpus", () => {
  const pem = (kind: string) => corpus.trust.filter((t) => t.kind === kind).map((t) => readFileSync(join(dir, t.file), "utf8"));
  const verifier = new C2paVerifier({ trustAnchors: pem("anchors"), allowedList: pem("allowed") });

  it.each(corpus.files.map((f) => [f.id, f] as const))("%s", async (_id, f) => {
    const obs = await observe(f.file, new Uint8Array(readFileSync(join(dir, f.file))), verifier);
    const v = obs.verification;
    const e = f.expect;
    expect(deriveVerdict(v)).toBe(e.verdict);
    if (e.presence) expect(v.presence).toBe(e.presence);
    if (e.integrity) expect(v.integrity).toBe(e.integrity);
    if (e.trust) expect(v.trust).toBe(e.trust);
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
