import { classifyDisclosure, freeTextAiHint, sniffFormat, type VerificationResult } from "@provenancepath/core";
import { inspect, provenanceFromXmp } from "@provenancepath/forensics";
import { pemText } from "@provenancepath/verifier-c2pa";
import { createTestCa } from "@provenancepath/fixtures";
import { beforeAll, describe, expect, it } from "vitest";

const ftyp = (major: string, ...compat: string[]) => {
  const b = Buffer.alloc(16 + compat.length * 4);
  b.writeUInt32BE(b.length, 0);
  b.write("ftyp", 4, "latin1");
  b.write(major, 8, "latin1");
  compat.forEach((c, i) => b.write(c, 16 + i * 4, "latin1"));
  return b;
};

describe("format sniffing for real-world containers", () => {
  it("tells AVIF, HEIC and MP4 apart by their brands", () => {
    expect(sniffFormat(ftyp("avif", "mif1", "miaf"))).toBe("avif");
    expect(sniffFormat(ftyp("mif1", "avif"))).toBe("avif");
    expect(sniffFormat(ftyp("heic", "mif1"))).toBe("heic");
    expect(sniffFormat(ftyp("isom", "iso2", "mp41"))).toBe("mp4");
  });
  it("recognises GIF, TIFF and SVG", () => {
    expect(sniffFormat(Buffer.from("GIF87a"))).toBe("gif");
    expect(sniffFormat(Buffer.from("II*\0\x08\0\0\0"))).toBe("tiff");
    expect(sniffFormat(Buffer.from("MM\0*\0\0\0\x08"))).toBe("tiff");
    expect(sniffFormat(Buffer.from('\xEF\xBB\xBF<?xml version="1.0"?>\n<svg xmlns="http://www.w3.org/2000/svg"></svg>', "latin1"))).toBe("svg");
    expect(sniffFormat(Buffer.from("<html><body>not svg</body></html>"))).toBe("unknown");
  });
  it("marks formats it does not parse as limited rather than malformed", () => {
    const r = inspect(Buffer.from("GIF89a\x01\x00\x01\x00"));
    expect(r.format).toBe("gif");
    expect(r.wellFormed).toBe(true);
    expect(r.limited).toMatch(/GIF/);
  });
});

describe("remote references", () => {
  it("ignores dcterms:provenance values that point at the embedded store", () => {
    expect(provenanceFromXmp('<rdf:Description dcterms:provenance="self#jumbf=/c2pa/urn:uuid:1/c2pa.claim"/>')).toBeUndefined();
    expect(provenanceFromXmp('<rdf:Description dcterms:provenance="https://cai-manifests.adobe.com/manifests/x"/>')).toBe("https://cai-manifests.adobe.com/manifests/x");
  });
});

describe("trust settings", () => {
  let a: string;
  beforeAll(async () => {
    a = (await createTestCa()).certPem.trim();
  });
  it("refuses URLs and paths, because the engine would fetch a URL", () => {
    expect(() => pemText("https://example.com/anchors.pem")).toThrow(/PEM text/);
    expect(() => pemText([a, "./anchors.pem"])).toThrow(/PEM text/);
  });
  it("refuses a certificate block that does not parse, and names the setting", () => {
    expect(() => pemText("-----BEGIN CERTIFICATE-----\nAA\n-----END CERTIFICATE-----", "timestampAnchors")).toThrow(/^timestampAnchors hold a certificate block that does not parse/);
  });
  it("joins several PEM texts into one", () => {
    expect(pemText([a, a])).toBe(`${a}\n${a}`);
  });
});

describe("free-text AI disclosure", () => {
  const v = (description?: string, softwareAgent?: string, action = "c2pa.created"): VerificationResult => ({
    engine: { name: "t", version: "0" },
    format: "jpeg",
    assetSha256: "",
    presence: "embedded",
    integrity: "valid",
    trust: "trusted",
    manifestLabels: ["m"],
    codes: { success: [], informational: [], failure: [] },
    activeManifest: { label: "m", actions: [{ action, ...(description ? { description } : {}), ...(softwareAgent ? { softwareAgent } : {}) }], ingredients: [] },
  });
  it("reads a description such as Bing Image Creator's as an AI hint, flagged as not machine-readable", () => {
    const d = classifyDisclosure(v("AI Generated Image", "Image Creator from Designer"));
    expect(d).toMatchObject({ class: "ai-generated", basis: "free-text", sourceTypes: [] });
    expect(d.reason).toMatch(/machine-readable/);
  });
  it("an edit described as AI is ai-modified, not ai-generated", () => {
    expect(classifyDisclosure(v("Generative AI fill", undefined, "c2pa.edited")).class).toBe("ai-modified");
  });
  it("ordinary descriptions are not AI hints", () => {
    expect(freeTextAiHint([v("Cropped and exposure adjusted", "Lightroom").activeManifest])).toBeUndefined();
    expect(classifyDisclosure(v("Photo taken at the beach")).class).toBe("unknown");
  });
});

describe("inputs outside the config's folder", () => {
  it("are named by file name, and by path when two share a name", async () => {
    const { mkdtemp, mkdir, writeFile } = await import("node:fs/promises");
    const { tmpdir } = await import("node:os");
    const { join } = await import("node:path");
    const { parseConfig } = await import("../src/config.js");
    const { resolveInputs } = await import("../src/runner.js");
    const root = await mkdtemp(join(tmpdir(), "pp-inputs-"));
    await mkdir(join(root, "cfg", "local"), { recursive: true });
    await mkdir(join(root, "a"));
    await mkdir(join(root, "b"));
    for (const p of ["a/x.jpg", "b/x.jpg", "cfg/local/y.jpg"]) await writeFile(join(root, p), "x");
    const loaded = parseConfig(
      {
        version: 1,
        inputs: [{ files: ["../a/x.jpg", "../b/x.jpg", "local/y.jpg"] }],
        pipelines: [{ name: "p", steps: [{ name: "c", use: "copy" }] }],
      },
      join(root, "cfg"),
    );
    const ids = (await resolveInputs(loaded)).map((i) => i.id);
    expect(ids).toEqual(["../a/x.jpg", "../b/x.jpg", "local/y.jpg"]);
  });
});
