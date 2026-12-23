// Inputs that made the old regular expressions slow (CodeQL's polynomial
// regular expression alerts), and the behaviour each rewrite has to keep.
import { base32, unbase32 } from "@provenancepath/softbinding";
import { pemText } from "@provenancepath/verifier-c2pa";
import { createTestCa } from "@provenancepath/fixtures";
import { beforeAll, describe, expect, it } from "vitest";
import { hlsAttrs, parseXml, readAttributes } from "../src/stream.js";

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

describe("attribute lists", () => {
  // The regular expressions these scans replace, as the reference.
  const oldHls = (s: string) => {
    const out: Record<string, string> = {};
    for (const m of s.matchAll(/([A-Z0-9-]+)=("([^"]*)"|[^,]*)/g)) out[m[1]!] = m[3] ?? m[2]!;
    return out;
  };
  const oldXml = (s: string) => [...s.matchAll(/([\w.:-]+)\s*=\s*(?:"([^"]*)"|'([^']*)')/g)].map((a) => [a[1]!, a[2] ?? a[3] ?? ""]);
  const tagAttrs = /<[A-Za-z_][\w.:-]*((?:\s+[\w.:-]+\s*=\s*(?:"[^"]*"|'[^']*'))*)\s*\/?>/;

  // A small seeded generator, so a failure can be reproduced.
  let seed = 1;
  const rand = (n: number) => ((seed = (seed * 1103515245 + 12345) % 2 ** 31), seed % n);
  const pick = (chars: string, len: number) => Array.from({ length: len }, () => chars[rand(chars.length)]).join("");

  it("reads HLS attribute lists as the old regular expression did", () => {
    const fixed = [
      'BANDWIDTH=1280000,CODECS="avc1.4d401f,mp4a.40.2",RESOLUTION=640x360',
      'METHOD=AES-128,URI="key.bin",IV=0x1234',
      'URI="unclosed,BYTERANGE=12@0',
      "=A=1,b=2,X Y=3,,Z=",
      'K="a"junk,L=1',
    ];
    for (const s of fixed) expect(hlsAttrs(s)).toEqual(oldHls(s));
    for (let i = 0; i < 2000; i++) {
      const s = pick('AZ09-=",x ', rand(40));
      expect(hlsAttrs(s), JSON.stringify(s)).toEqual(oldHls(s));
    }
  });

  it("reads XML attributes as the old regular expression did", () => {
    let checked = 0;
    for (let i = 0; i < 4000; i++) {
      const tag = `<a${pick(" a:b=\"'x-", rand(30))}>`;
      const m = tagAttrs.exec(tag);
      if (!m || m.index !== 0) continue;
      checked++;
      expect(readAttributes(m[1]!), JSON.stringify(tag)).toEqual(oldXml(m[1]!));
    }
    expect(checked).toBeGreaterThan(50);
  });

  it("stays fast on long runs of key characters", () => {
    expect(quick(() => hlsAttrs("-".repeat(100_000)))).toBeLessThan(1000);
    expect(quick(() => parseXml(`<a ${"-".repeat(100_000)}>`))).toBeLessThan(1000);
  });
});
