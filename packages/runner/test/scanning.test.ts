// Inputs that made the old regular expressions slow (CodeQL's polynomial
// regular expression alerts), and the behaviour each rewrite has to keep.
import { base32, unbase32 } from "@provenancepath/softbinding";
import { pemText } from "@provenancepath/verifier-c2pa";
import { createTestCa } from "@provenancepath/fixtures";
import { beforeAll, describe, expect, it } from "vitest";
import { parseXml } from "../src/stream.js";

const quick = (fn: () => unknown) => {
  const start = performance.now();
  try {
    fn();
  } catch {
    // Only the time matters here.
  }
  return performance.now() - start;
};

describe("PEM blocks", () => {
  let pem: string;
  beforeAll(async () => {
    pem = (await createTestCa()).certPem.trim();
  });

  it("keeps every block and drops text around them", () => {
    expect(pemText(`# a comment\n${pem}\ntrailing text`)).toBe(pem);
    expect(pemText([pem, `x ${pem} y ${pem}`])).toBe(`${pem}\n${pem}\n${pem}`);
  });

  it("refuses text with no complete block", () => {
    expect(() => pemText("-----BEGIN CERTIFICATE-----\nAAAA")).toThrow(/PEM text/);
    expect(() => pemText("-----BEGIN lowercase-----\nAA\n-----END lowercase-----")).toThrow(/PEM text/);
  });

  it("finds the same blocks the old regular expression did", () => {
    const old = (t: string) => t.match(/-----BEGIN [A-Z0-9 ]+-----[\s\S]*?-----END [A-Z0-9 ]+-----/g) ?? [];
    const texts = [
      "-----BEGIN PUBLIC KEY-----\nAA\n-----END bad-----\n-----END PUBLIC KEY-----",
      "-----BEGIN x-----\n-----BEGIN PUBLIC KEY-----\nAA\n-----END PUBLIC KEY-----",
      "-----BEGIN A-----\n-----BEGIN B-----\nAA\n-----END B-----\ntail",
      "pre -----BEGIN A----- one -----END A----- mid -----BEGIN B-----two-----END C-----",
      "-----BEGIN A-----\nAA\n-----END A---- -----END A-----",
      "-----BEGIN -----\n-----END A-----",
    ];
    for (const t of texts) {
      const want = old(t);
      if (want.length) expect(pemText(t)).toBe(want.join("\n"));
      else expect(() => pemText(t)).toThrow(/PEM text/);
    }
  });

  it("stays fast on many BEGIN lines with no END", () => {
    expect(quick(() => pemText("-----BEGIN A-----\n".repeat(50_000)))).toBeLessThan(1000);
    expect(quick(() => pemText("-----BEGIN ".repeat(50_000) + "-----"))).toBeLessThan(1000);
  });
});

describe("DASH manifest markup", () => {
  it("leaves out comments, processing instructions and CDATA", () => {
    const root = parseXml(
      `<?xml version="1.0"?><!-- <BaseURL>no</BaseURL> --><MPD><BaseURL>a/</BaseURL><![CDATA[<BaseURL>no</BaseURL>]]><Period id="1"/></MPD>`,
    );
    const mpd = root.children[0]!;
    expect(mpd.name).toBe("MPD");
    expect(mpd.children.map((c) => c.name)).toEqual(["BaseURL", "Period"]);
    expect(mpd.children[0]!.text).toBe("a/");
  });

  it("does not read what one section leaves behind as the start of another", () => {
    // Removing the comment leaves "<!-" + "-" + ">" around it; none of that is a tag.
    const root = parseXml(`<MPD><!-<!-- x -->-><Period/></MPD>`);
    expect(root.children[0]!.children.map((c) => c.name)).toEqual(["Period"]);
  });

  it("drops the rest of the text after an unclosed comment", () => {
    const root = parseXml(`<MPD><Period/><!-- <Period/>`);
    expect(root.children[0]!.children).toHaveLength(1);
  });

  it("stays fast on many unclosed sections", () => {
    expect(quick(() => parseXml("<!--".repeat(100_000)))).toBeLessThan(1000);
    expect(quick(() => parseXml("<!-- a --><?".repeat(50_000)))).toBeLessThan(1000);
  });
});

describe("base32 padding", () => {
  it("ignores trailing padding only", () => {
    const bytes = new Uint8Array([1, 2, 3, 4, 5, 6, 7]);
    const text = base32(bytes);
    expect(unbase32(`${text}====`)).toEqual(bytes);
    expect(() => unbase32(`${text}=A`)).toThrow(/Invalid base32 character/);
  });

  it("stays fast on a long run of padding before a bad character", () => {
    expect(quick(() => unbase32(`${"=".repeat(100_000)}!`))).toBeLessThan(1000);
  });
});
