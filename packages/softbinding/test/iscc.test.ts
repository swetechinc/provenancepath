import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import {
  ContentSubType,
  MainType,
  compareSeqs,
  decodeSeq,
  encodeSeq,
  encodeUnit,
  hashInstance,
  isFeaturelessImage,
  normalizeImage,
  softHashData,
  softHashImage,
  unitFromString,
  unitToString,
  xxh32,
} from "../src/index.js";

const dir = new URL("./vectors/", import.meta.url);
const vectors = JSON.parse(readFileSync(new URL("iscc-vectors.json", dir), "utf8"));
const hex = (s: string) => Uint8Array.from(Buffer.from(s.replace(/^(stream|bytes):/, ""), "hex"));

/** Same generator as lcg_bytes in scripts/iscc-vectors.py. */
function lcgBytes(seed: number, n: number): Uint8Array {
  const out = new Uint8Array(n);
  let x = BigInt(seed);
  for (let i = 0; i < n; i++) {
    x = (x * 1103515245n + 12345n) % 2n ** 31n;
    out[i] = Number(x >> 23n);
  }
  return out;
}

const unit = (mainType: number, subType: number, bits: number, body: Uint8Array) => unitToString({ mainType, subType, version: 0, bits, body });

describe("ISCC conformance (iscc-core vectors)", () => {
  it("Image-Code", () => {
    for (const [name, t] of Object.entries<any>(vectors.conformance.gen_image_code_v0)) {
      const [pixels, bits] = t.inputs;
      expect(unit(MainType.CONTENT, ContentSubType.IMAGE, bits, softHashImage(pixels, bits)), name).toBe(t.outputs.iscc);
    }
  });

  it("Data-Code", () => {
    for (const [name, t] of Object.entries<any>(vectors.conformance.gen_data_code_v0)) {
      const [stream, bits] = t.inputs;
      expect(unit(MainType.DATA, 0, bits, softHashData(hex(stream))), name).toBe(t.outputs.iscc);
    }
  });

  it("Instance-Code", () => {
    for (const [name, t] of Object.entries<any>(vectors.conformance.gen_instance_code_v0)) {
      const [stream, bits] = t.inputs;
      expect(unit(MainType.INSTANCE, 0, bits, hashInstance(hex(stream))), name).toBe(t.outputs.iscc);
    }
  });

  it("ISCC-SEQ encoding and decoding", () => {
    for (const [name, t] of Object.entries<any>(vectors.conformance.encode_seq)) {
      const seq = encodeSeq(t.inputs[0].map(unitFromString));
      expect(Buffer.from(seq).toString("hex"), name).toBe(t.outputs.replace(/^bytes:/, ""));
    }
    for (const [name, t] of Object.entries<any>(vectors.conformance.decode_seq)) {
      expect(decodeSeq(hex(t.inputs[0])).map(unitToString), name).toEqual(t.outputs);
    }
  });

  it("Data-Code and Instance-Code of longer inputs, past iscc-core's 2 MiB read buffer", () => {
    for (const v of vectors.data) {
      const data = lcgBytes(v.seed, v.length);
      expect(unit(MainType.DATA, 0, 256, softHashData(data)), `${v.length} bytes`).toBe(v.data256);
      expect(unit(MainType.INSTANCE, 0, 256, hashInstance(data)), `${v.length} bytes`).toBe(v.instance256);
    }
  });

  it("xxHash32 matches published values", () => {
    expect(xxh32(new Uint8Array())).toBe(0x02cc5d05);
    expect(xxh32(new TextEncoder().encode("a"))).toBe(0x550d7456);
    expect(xxh32(new TextEncoder().encode("Nobody inspects the spammish repetition"))).toBe(0xe2293b2f);
  });
});

describe("image normalization matches iscc-sdk with Pillow", () => {
  for (const v of vectors.images) {
    it(v.file, async () => {
      const bytes = readFileSync(new URL(v.file, dir));
      const pixels = await normalizeImage(bytes);
      const expected = Buffer.from(v.pixels, "base64");
      const diff = pixels.reduce((n, p, i) => n + (p !== expected[i] ? 1 : 0), 0);
      expect(diff, "pixels that differ from Pillow").toBe(0);
      expect(unit(MainType.CONTENT, ContentSubType.IMAGE, 256, softHashImage(pixels))).toBe(v.image256);
    });
  }
});

describe("matching", () => {
  it("scores 100 for identical files and flags a flat image as featureless", async () => {
    const flat = unitFromString(vectors.images.find((v: any) => v.file === "flat.png").image256);
    expect(isFeaturelessImage(flat)).toBe(true);
    const photo = unitFromString(vectors.images.find((v: any) => v.file === "photo.jpg").image256);
    expect(isFeaturelessImage(photo)).toBe(false);
    const data = lcgBytes(9, 5000);
    const seq = [
      photo,
      { mainType: MainType.DATA, subType: 0, version: 0, bits: 256, body: softHashData(data) },
      { mainType: MainType.INSTANCE, subType: 0, version: 0, bits: 256, body: hashInstance(data) },
    ];
    expect(compareSeqs(seq, seq).score).toBe(100);
    const other = [photo, { ...seq[2]!, body: hashInstance(lcgBytes(10, 5000)) }];
    expect(compareSeqs(seq, other).score).toBe(99);
    expect(compareSeqs([flat], [flat]).score).toBe(-1);
    expect(encodeUnit(photo).length).toBe(34);
  });
});
