import { existsSync, readFileSync } from "node:fs";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { beforeAll, describe, expect, it } from "vitest";
import { generateFixtures } from "@provenancepath/fixtures";
import { ConfigError, parseConfig, run } from "@provenancepath/runner";
import { C2paVerifier, classifyTimestamp } from "@provenancepath/verifier-c2pa";

describe("time-stamp authority trust", () => {
  let dir: string;
  beforeAll(async () => {
    dir = await mkdtemp(join(tmpdir(), "pp-r8-"));
    await generateFixtures({ outDir: join(dir, "fixtures"), formats: ["jpeg"], cases: ["captured"] });
  });

  it("refuses a time-stamp authority list without signer trust", () => {
    expect(() => parseConfig({ version: 1, trust: { timestampAnchors: "tsa.pem" }, inputs: [{ fixtures: "fixtures" }], pipelines: [{ name: "p", steps: [{ name: "c", use: "copy" }] }] }, dir)).toThrow(ConfigError);
  });

  it("checks the timestamp of each output, and says the list was used", async () => {
    const config = (timestamp: string[]) =>
      parseConfig(
        {
          version: 1,
          trust: { anchors: "fixtures/trust/anchors.pem", timestampAnchors: "fixtures/trust/anchors.pem" },
          inputs: [{ fixtures: "fixtures" }],
          pipelines: [
            {
              name: "resign",
              steps: [
                { name: "resign", use: "resign", with: { parent: "original", actions: ["c2pa.resized"] } },
                { name: "strip", use: "simulate", with: { action: "strip" } },
              ],
              expect: [
                { id: "timestamp", at: "resign", timestamp },
                { id: "stripped", at: "strip", timestamp },
              ],
            },
          ],
        },
        dir,
      );
    // The test signer adds no timestamp, so a platform that re-signs this way makes credentials that expire with their certificate.
    const none = await run(config(["none"]));
    expect(none.trust).toMatchObject({ kind: "config", timestampAnchors: ["fixtures/trust/anchors.pem"] });
    expect(none.cases[0]!.steps[0]!.verdict).toBe("re-signed");
    expect(none.cases[0]!.expectations[0]).toMatchObject({ status: "pass" });
    // An output without a valid credential has no timestamp to judge.
    expect(none.cases[0]!.expectations[1]).toMatchObject({ status: "skipped" });
    const trusted = await run(config(["trusted"]));
    expect(trusted.cases[0]!.expectations[0]).toMatchObject({ status: "fail" });
    expect(trusted.cases[0]!.expectations[0]!.message).toMatch(/no timestamp, so it will read as untrusted once the signing certificate expires/);
  });

  it("leaves timestamp out when the manifest has none", async () => {
    const v = await new C2paVerifier({ trustAnchors: readFileSync(join(dir, "fixtures", "trust", "anchors.pem"), "utf8") }).verify(new Uint8Array(readFileSync(join(dir, "fixtures", "jpeg", "captured.jpg"))));
    expect(v.trust).toBe("trusted");
    expect(v.timestamp).toBeUndefined();
  });
});

describe("timestamp classification", () => {
  const c = (success: string[], informational: string[] = [], failure: string[] = []) => ({ success, informational, failure });
  it("counts a timestamp as trusted only for a version 2 claim under a trust policy", () => {
    expect(classifyTimestamp(c(["timeStamp.validated", "timeStamp.trusted"]), true, 2)).toBe("trusted");
    expect(classifyTimestamp(c(["timeStamp.validated"], ["timeStamp.untrusted"]), true, 2)).toBe("untrusted");
    // The engine says trusted for every version 1 claim, whatever the trust settings.
    expect(classifyTimestamp(c(["timeStamp.validated", "timeStamp.trusted"]), true, 1)).toBe("unchecked");
    expect(classifyTimestamp(c(["timeStamp.validated", "timeStamp.trusted"]), false, 2)).toBe("unchecked");
    expect(classifyTimestamp(c(["timeStamp.validated"], ["timeStamp.untrusted"]), false, 2)).toBe("unchecked");
  });
  it("calls a timestamp that does not validate invalid, even next to a trusted one", () => {
    expect(classifyTimestamp(c([], ["timeStamp.mismatch"]), true, 1)).toBe("invalid");
    expect(classifyTimestamp(c(["timeStamp.trusted"], [], ["timeStamp.outsideValidity"]), true, 2)).toBe("invalid");
    expect(classifyTimestamp(c(["claimSignature.validated"]), true, 2)).toBeUndefined();
  });
});

const corpus = join(__dirname, "..", "..", "..", ".corpus");
const google = join(corpus, "google-genai-2.2-a.jpg");
const lists = ["C2PA-TRUST-LIST.pem", "verify-anchors.pem", "C2PA-TSA-TRUST-LIST.pem"].map((f) => join(corpus, f));

describe.skipIf(![google, ...lists].every(existsSync))("time-stamp authority trust on a real expired credential", () => {
  it("keeps an expired Google credential valid only with the TSA list", async () => {
    const [c2pa, verify, tsa] = lists.map((f) => readFileSync(f, "utf8"));
    const bytes = new Uint8Array(readFileSync(google));
    const without = await new C2paVerifier({ trustAnchors: [c2pa!, verify!] }).verify(bytes);
    expect(without).toMatchObject({ trust: "untrusted", timestamp: "untrusted", credentialProblems: ["expired"] });
    const withTsa = await new C2paVerifier({ trustAnchors: [c2pa!, verify!], timestampAnchors: tsa! }).verify(bytes);
    expect(withTsa).toMatchObject({ trust: "trusted", timestamp: "trusted" });
    expect(withTsa.credentialProblems).toBeUndefined();
  });
});

describe.skipIf(![google, join(corpus, "gemini-app.jpg"), ...lists].every(existsSync))("time-stamp authority trust in a pipeline run", () => {
  const config = (timestampAnchors: boolean) =>
    parseConfig(
      {
        version: 1,
        trust: { anchors: ["C2PA-TRUST-LIST.pem", "verify-anchors.pem"], ...(timestampAnchors ? { timestampAnchors: "C2PA-TSA-TRUST-LIST.pem" } : {}) },
        inputs: [{ files: ["google-genai-2.2-a.jpg", "gemini-app.jpg"] }],
        pipelines: [{ name: "keep", steps: [{ name: "copy", use: "copy" }], expect: [{ id: "timestamp", timestamp: ["trusted"], verdict: ["verified"] }] }],
      },
      corpus,
    );

  it("passes the list from the config to the verifier", async () => {
    const withTsa = await run(config(true));
    expect(withTsa.cases.map((c) => c.expectations[0]!.status)).toEqual(["pass", "pass"]);
    const without = await run(config(false));
    expect(without.cases.map((c) => c.expectations[0]!.status)).toEqual(["fail", "fail"]);
  });
});
