import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import sharp from "sharp";
import { beforeAll, describe, expect, it } from "vitest";
import { credentialHistory, formatHistory, type ManifestSummary, type VerificationResult } from "@provenancepath/core";
import { generateFixtures } from "@provenancepath/fixtures";
import { inspect, parseBmff } from "@provenancepath/forensics";
import { parseConfig, run } from "@provenancepath/runner";

const m = (label: string, ingredients: ManifestSummary["ingredients"] = [], extra: Partial<ManifestSummary> = {}): ManifestSummary => ({ label, actions: [], ingredients, ...extra });
const result = (active: ManifestSummary, others: ManifestSummary[]): VerificationResult =>
  ({ activeManifest: active, manifests: [active, ...others] }) as unknown as VerificationResult;

describe("credential history", () => {
  it("follows ingredients newest first, with how each relates to the one above", () => {
    const original = m("orig", [], {
      claimGenerator: "Camera/1.0",
      signer: { commonName: "Camera Co" },
      actions: [{ action: "c2pa.created", digitalSourceType: "http://cv.iptc.org/newscodes/digitalsourcetype/digitalCapture" }],
    });
    const edit = m("edit", [{ title: "photo.jpg", relationship: "parentOf", activeManifest: "orig" }, { title: "logo.png", relationship: "componentOf", activeManifest: "gone", failures: ["claimSignature.mismatch"] }], {
      signer: { commonName: "Editor", time: "2026-12-01T10:00:00Z" },
      actions: [{ action: "c2pa.edited" }],
    });
    const h = credentialHistory(result(edit, [original]));
    expect(h.map((e) => [e.depth, e.label, e.relationship])).toEqual([
      [0, "edit", undefined],
      [1, "orig", "parentOf"],
      [1, "gone", "componentOf"],
    ]);
    expect(h[1]).toMatchObject({ title: "photo.jpg", signer: "Camera Co", generator: "Camera/1.0", actions: ["c2pa.created [digitalCapture]"] });
    expect(h[2]).toMatchObject({ missing: true, problems: ["claimSignature.mismatch"] });
    expect(formatHistory(h)).toEqual([
      "edit · signed by Editor · 2026-12-01T10:00:00Z",
      "  c2pa.edited",
      "  parentOf: photo.jpg · signed by Camera Co",
      "    made with Camera/1.0",
      "    c2pa.created [digitalCapture]",
      "  componentOf: logo.png · manifest not in this file",
      "    ! claimSignature.mismatch",
    ]);
  });

  it("stops on a cycle and caps a crafted store", () => {
    const a = m("a", [{ activeManifest: "b" }]);
    const b = m("b", [{ activeManifest: "a" }]);
    expect(credentialHistory(result(a, [b])).map((e) => e.label)).toEqual(["a", "b"]);
    const wide = m("w", Array.from({ length: 500 }, (_, i) => ({ activeManifest: `x${i}` })));
    expect(credentialHistory(result(wide, [])).length).toBe(64);
    const chain = Array.from({ length: 40 }, (_, i) => m(`c${i}`, i < 39 ? [{ activeManifest: `c${i + 1}` }] : []));
    expect(credentialHistory(result(chain[0]!, chain.slice(1))).at(-1)!.depth).toBe(16);
    expect(credentialHistory({} as VerificationResult)).toEqual([]);
  });

  it("keeps a title from the file from faking lines in the terminal", () => {
    const lines = formatHistory([{ depth: 0, label: "urn:x", title: "a.jpg\n  ! forged\u001b[2J", signer: "S\rT", actions: ["c2pa.created\nX"] }]);
    expect(lines).toHaveLength(2);
    expect(lines.join("\n")).not.toMatch(/[\u0000-\u0009\u000b-\u001f]/);
    expect(lines[0]).toContain("a.jpg   ! forged");
  });
});

describe("AVIF image data", () => {
  let avif: Uint8Array;
  beforeAll(async () => {
    const dir = await mkdtemp(join(tmpdir(), "pp-r9-"));
    await generateFixtures({ outDir: dir, formats: ["avif"], cases: ["captured"] });
    avif = new Uint8Array(readFileSync(join(dir, "avif", "captured.avif")));
  });

  it("hashes the image items, so metadata added to mdat is not an image change", () => {
    const mdat = parseBmff(avif).boxes.find((b) => b.type === "mdat")!;
    expect(mdat.offset + mdat.length).toBe(avif.length);
    // What ExifTool does: grow mdat with a metadata item the image items don't reference.
    const grown = new Uint8Array(avif.length + 100);
    grown.set(avif);
    new DataView(grown.buffer).setUint32(mdat.offset, mdat.length + 100);
    expect(inspect(grown).essenceSha256).toBe(inspect(avif).essenceSha256);
    // A change inside the image item is still a change.
    const changed = new Uint8Array(avif);
    changed[avif.length - 10]! ^= 0xff;
    expect(inspect(changed).essenceSha256).not.toBe(inspect(avif).essenceSha256);
  });
});

// A small still HEIF-style file built by hand: a grid item in idat (construction
// method 1), two coded tiles and an Exif item in mdat, and one item property.
function box(type: string, ...parts: Uint8Array[]): Buffer {
  const body = Buffer.concat(parts);
  const h = Buffer.alloc(8);
  h.writeUInt32BE(8 + body.length);
  h.write(type, 4, "latin1");
  return Buffer.concat([h, body]);
}
const full = (type: string, v: number, ...parts: Uint8Array[]) => box(type, Buffer.from([v, 0, 0, 0]), ...parts);
const u16 = (n: number) => Buffer.from([n >> 8, n & 0xff]);
const u32 = (n: number) => {
  const b = Buffer.alloc(4);
  b.writeUInt32BE(n);
  return b;
};
function craftStill(
  extentsPerTile = 1,
  tileSize = 40,
  gridInIdat = true,
  tileDref = 0,
): { file: Buffer; at: Record<"grid" | "tile1" | "tile2" | "exif" | "prop" | "pitm" | "dimg" | "cdsc", number> } {
  const types = [
    [1, "grid"],
    [2, "av01"],
    [3, "av01"],
    [4, "Exif"],
  ] as const;
  const iinf = full("iinf", 0, u16(types.length), ...types.map(([id, t]) => full("infe", 2, u16(id), u16(0), Buffer.from(t, "latin1"), Buffer.from([0]))));
  const ftyp = box("ftyp", Buffer.from("avif"), u32(0), Buffer.from("avifmif1"));
  const idat = box("idat", Buffer.from([0, 0, 0, 1, 0, 64, 0, 32]));
  const iprp = box("iprp", box("ipco", full("irot", 0, Buffer.from([1]))));
  const tile1 = Buffer.alloc(tileSize, 1);
  const tile2 = Buffer.alloc(40, 2);
  const exif = Buffer.alloc(30, 3);
  const build = (mdatData: number) => {
    const item = (id: number, method: number, off: number, len: number, n = 1) =>
      Buffer.concat([u16(id), u16(method), u16(id === 2 ? tileDref : 0), u16(n), ...Array.from({ length: n }, () => Buffer.concat([u32(off), u32(len)]))]);
    const iloc = full(
      "iloc",
      1,
      Buffer.from([0x44, 0x00]),
      u16(4),
      gridInIdat ? item(1, 1, 0, 8) : item(1, 0, mdatData + tileSize, 8),
      item(2, 0, mdatData, tileSize, extentsPerTile),
      item(3, 0, mdatData + tileSize, 40),
      item(4, 0, mdatData + tileSize + 40, 30),
    );
    // The grid shows tiles 2 then 3; the Exif item describes item 1.
    const iref = full("iref", 0, box("dimg", u16(1), u16(2), u16(2), u16(3)), box("cdsc", u16(4), u16(1), u16(1)));
    return full("meta", 0, full("hdlr", 0, u32(0), Buffer.from("pict"), Buffer.alloc(13)), full("pitm", 0, u16(1)), iinf, iloc, iref, idat, iprp);
  };
  let meta = build(0);
  const mdatData = ftyp.length + meta.length + 8;
  meta = build(mdatData);
  const file = Buffer.concat([ftyp, meta, box("mdat", tile1, tile2, exif)]);
  const idatAt = file.indexOf(Buffer.from("idat")) + 4;
  const propAt = file.indexOf(Buffer.from("irot")) + 8;
  const pitmAt = file.indexOf(Buffer.from("pitm")) + 4; // version and flags; the id follows
  const dimgAt = file.indexOf(Buffer.from("dimg")) + 4; // from id, count, then the tiles
  const cdscAt = file.indexOf(Buffer.from("cdsc")) + 4; // from id, count, then the target
  return {
    file,
    at: { grid: idatAt + 7, tile1: mdatData + 5, tile2: mdatData + tileSize + 5, exif: mdatData + tileSize + 45, prop: propAt, pitm: pitmAt, dimg: dimgAt, cdsc: cdscAt },
  };
}
const flip = (b: Buffer, at: number) => {
  const c = Buffer.from(b);
  c[at]! ^= 0xff;
  return new Uint8Array(c);
};

describe("HEIF and AVIF image data, item by item", () => {
  const { file, at } = craftStill();
  const base = inspect(new Uint8Array(file)).essenceSha256;

  it("leaves metadata items out and counts every image item, its layout and its properties", () => {
    expect(base).toBeDefined();
    expect(inspect(flip(file, at.exif)).essenceSha256).toBe(base);
    for (const where of ["grid", "tile1", "tile2", "prop"] as const) {
      expect(inspect(flip(file, at[where])).essenceSha256, where).not.toBe(base);
    }
  });

  it("counts which item is shown, how the items link up, and which id holds which data", () => {
    const edits: Array<[string, (b: Buffer) => void]> = [
      ["primary item 1 -> 2", (b) => b.writeUInt16BE(2, at.pitm + 4)],
      ["grid tiles 2,3 -> 3,2", (b) => (b.writeUInt16BE(3, at.dimg + 4), b.writeUInt16BE(2, at.dimg + 6))],
      ["tile data swapped between items 2 and 3", (b) => {
        const entry = (id: number) => b.indexOf(Buffer.concat([u16(id), u16(0), u16(0), u16(1)]), b.indexOf(Buffer.from("iloc")));
        const [two, three] = [entry(2), entry(3)];
        expect(two > 0 && three > 0).toBe(true);
        b.writeUInt16BE(3, two);
        b.writeUInt16BE(2, three);
      }],
      ["tile 2 hidden", (b) => (b[b.indexOf(Buffer.from("av01")) - 16 + 11]! |= 1)], // the first av01 infe's flags
    ];
    for (const [what, edit] of edits) {
      const b = Buffer.from(file);
      edit(b);
      expect(inspect(new Uint8Array(b)).essenceSha256, what).not.toBe(base);
    }
    // A reference from the Exif item (ExifTool adds one) is metadata too.
    const exifRef = Buffer.from(file);
    exifRef.writeUInt16BE(3, at.cdsc + 4);
    expect(inspect(new Uint8Array(exifRef)).essenceSha256).toBe(base);
  });

  it("falls back to the whole mdat when an item's data is in another file", () => {
    const { file: external } = craftStill(1, 40, true, 1);
    const ext = inspect(new Uint8Array(external)).essenceSha256;
    // The Exif bytes now count, because the whole mdat is hashed.
    expect(inspect(flip(external, at.exif)).essenceSha256).not.toBe(ext);
  });

  it("stays fast on a file that points thousands of extents at the same data", () => {
    const { file: crafted } = craftStill(60_000, 200_000, false);
    const t = Date.now();
    expect(inspect(new Uint8Array(crafted)).essenceSha256).toBeDefined();
    expect(Date.now() - t).toBeLessThan(2000);
  });
});

const hasAvifenc = spawnSync("avifenc", ["--version"]).error === undefined;

describe.skipIf(!hasAvifenc)("animated AVIF", () => {
  it("counts every frame, not only the still item", async () => {
    const dir = await mkdtemp(join(tmpdir(), "pp-r9-anim-"));
    const frames: string[] = [];
    for (const n of [1, 2]) {
      const path = join(dir, `f${n}.png`);
      await sharp({ create: { width: 16, height: 16, channels: 3, background: { r: n * 90, g: 40, b: 200 - n * 60 } } })
        .png()
        .toFile(path);
      frames.push(path);
    }
    const out = join(dir, "anim.avif");
    const r = spawnSync("avifenc", ["-q", "60", ...frames, out]);
    expect(r.status, String(r.stderr)).toBe(0);
    const buf = readFileSync(out);
    expect(parseBmff(new Uint8Array(buf)).boxes.some((b) => b.type === "moov")).toBe(true);
    const base = inspect(new Uint8Array(buf)).essenceSha256;
    // The last bytes of the file are the second frame, which no item points at.
    expect(inspect(flip(buf, buf.length - 3)).essenceSha256).not.toBe(base);
  });
});

const hasExiftool = spawnSync("exiftool", ["-ver"]).error === undefined;

describe.skipIf(!hasExiftool)("ExifTool on AVIF", () => {
  it("is a container rewrite, like ExifTool on JPEG", async () => {
    const dir = await mkdtemp(join(tmpdir(), "pp-r9-exif-"));
    await generateFixtures({ outDir: join(dir, "fixtures"), formats: ["avif"], cases: ["captured"] });
    const r = await run(
      parseConfig(
        {
          version: 1,
          inputs: [{ fixtures: "fixtures" }],
          pipelines: [{ name: "tag", steps: [{ name: "tag", use: "command", with: { run: ["exiftool", "-q", "-o", "{output}", "-Artist=ProvenancePath", "{input}"] } }] }],
        },
        dir,
      ),
    );
    const step = r.cases[0]!.steps[0]!;
    expect(step.verdict).toBe("broken");
    expect(step.diagnosis?.cause).toBe("carried-container-rewritten");
    expect(step.diagnosis?.essenceChanged).toBe(false);
  });
});
