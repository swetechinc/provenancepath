import { existsSync, readFileSync } from "node:fs";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { beforeAll, describe, expect, it } from "vitest";
import { generateFixtures } from "@provenancepath/fixtures";
import { ConfigError, parseConfig, run } from "@provenancepath/runner";
import { C2paVerifier } from "@provenancepath/verifier-c2pa";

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
              steps: [{ name: "resign", use: "resign", with: { parent: "original", actions: ["c2pa.resized"] } }],
              expect: [{ id: "timestamp", timestamp }],
            },
          ],
        },
        dir,
      );
    // The test signer adds no timestamp, so a platform that re-signs this way makes credentials that expire with their certificate.
    const none = await run(config(["none"]));
    expect(none.trust).toMatchObject({ kind: "config", timestampAnchors: ["fixtures/trust/anchors.pem"] });
    expect(none.cases[0]!.expectations[0]).toMatchObject({ status: "pass" });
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
