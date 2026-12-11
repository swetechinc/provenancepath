import { beforeAll, describe, expect, it } from "vitest";
import { deriveVerdict } from "@provenancepath/core";
import { inspect } from "@provenancepath/forensics";
import { makeFixtureSet, type FixtureSet } from "./helpers.js";

let set: FixtureSet;
beforeAll(async () => {
  set = await makeFixtureSet();
});

/** Flip one bit in the middle of the embedded manifest store. */
function corruptStore(bytes: Buffer): Buffer {
  const r = inspect(bytes);
  const range = r.c2pa.ranges[0]!;
  const out = Buffer.from(bytes);
  const i = range.offset + Math.floor(range.length / 2);
  out[i] = out[i]! ^ 0x01;
  return out;
}

describe("C2paVerifier edge cases", () => {
  it.each(["jpeg", "png", "webp"])("%s: a corrupted manifest store is broken, never missing", async (fmt) => {
    const r = await set.verifier.verify(corruptStore(await set.read(`${fmt}-captured`)));
    expect(r.presence).not.toBe("none");
    expect(r.integrity).toBe("invalid");
    expect(deriveVerdict(r)).toBe("broken");
  });

  it("a truncated unsigned file is missing, not an engine crash", async () => {
    const bytes = await set.read("jpeg-unsigned");
    const r = await set.verifier.verify(bytes.subarray(0, Math.floor(bytes.length / 2)));
    expect(r.presence).toBe("none");
  });

  it("unknown formats are unsupported", async () => {
    const r = await set.verifier.verify(Buffer.from("BM6\x00\x00\x00\x00\x00"));
    expect(r.unsupported).toBe(true);
    expect(deriveVerdict(r)).toBe("unsupported");
  });

  it("records the engine and its version for reproducibility", async () => {
    const r = await set.verifier.verify(await set.read("png-captured"));
    expect(r.engine.name).toMatch(/c2pa/);
    expect(r.engine.version).toMatch(/^\d+\.\d+\.\d+/);
    expect(r.activeManifest?.signer?.commonName).toBe("ProvenancePath Test Signer");
  });
});
