import { describe, expect, it } from "vitest";
import { deriveVerdict, diffStructure, sniffFormat, type VerificationResult } from "@provenancepath/core";

const base = (over: Partial<VerificationResult>): VerificationResult => ({
  engine: { name: "test", version: "0" },
  format: "jpeg",
  assetSha256: "x",
  presence: "embedded",
  integrity: "valid",
  trust: "trusted",
  manifestLabels: [],
  codes: { success: [], informational: [], failure: [] },
  ...over,
});

const manifest = (label: string, parent?: string) => ({
  label,
  actions: [],
  ingredients: parent ? [{ activeManifest: parent, relationship: "parentOf" }] : [],
});

describe("deriveVerdict", () => {
  it("separates missing from stripped using history", () => {
    const none = base({ presence: "none", integrity: "not-applicable", trust: "not-applicable" });
    expect(deriveVerdict(none)).toBe("missing");
    expect(deriveVerdict(none, { history: [base({})] })).toBe("stripped");
  });

  it("reports broken before anything about trust", () => {
    expect(deriveVerdict(base({ integrity: "invalid", trust: "not-applicable" }))).toBe("broken");
  });

  it("distinguishes trusted, untrusted and unknown trust", () => {
    expect(deriveVerdict(base({ trust: "trusted" }))).toBe("verified");
    expect(deriveVerdict(base({ trust: "untrusted" }))).toBe("untrusted");
    // No trust policy: a valid credential is never promoted to verified.
    expect(deriveVerdict(base({ trust: "unknown" }))).toBe("untrusted");
  });

  it("recognises a re-signed derivative only when it links to an earlier manifest", () => {
    const original = base({ activeManifest: manifest("urn:a") });
    const linked = base({ activeManifest: manifest("urn:b", "urn:a") });
    const unlinked = base({ activeManifest: manifest("urn:c") });
    expect(deriveVerdict(linked, { history: [original] })).toBe("re-signed");
    expect(deriveVerdict(unlinked, { history: [original] })).toBe("verified");
  });

  it("marks unsupported assets", () => {
    expect(deriveVerdict(base({ unsupported: true }))).toBe("unsupported");
  });
});

describe("diffStructure", () => {
  const u = (id: string, c2pa = false) => ({ id, offset: 0, length: 0, ...(c2pa ? { c2pa } : {}) });
  it("flags units inserted ahead of the carrier", () => {
    const before = [u("SOI"), u("APP11", true), u("DQT"), u("SOS"), u("EOI")];
    const after = [u("SOI"), u("APP0"), u("APP11", true), u("DQT"), u("SOS"), u("EOI")];
    expect(diffStructure(before, after)).toEqual([{ kind: "added", id: "APP0", beforeCarrier: true }]);
  });
  it("reports removals when the carrier is gone", () => {
    const before = [u("SOI"), u("APP11", true), u("SOS")];
    const after = [u("SOI"), u("SOS")];
    expect(diffStructure(before, after)).toEqual([{ kind: "removed", id: "APP11", beforeCarrier: false }]);
  });
});

describe("sniffFormat", () => {
  it("reads magic bytes, not names", () => {
    expect(sniffFormat(Uint8Array.from([0xff, 0xd8, 0xff, 0xe0]))).toBe("jpeg");
    expect(sniffFormat(Uint8Array.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]))).toBe("png");
    expect(sniffFormat(Buffer.from("RIFF\0\0\0\0WEBPVP8 "))).toBe("webp");
    expect(sniffFormat(Buffer.from("BM6\x00\x00\x00"))).toBe("unknown");
    expect(sniffFormat(Buffer.from("GIF89a"))).toBe("gif");
  });
});
