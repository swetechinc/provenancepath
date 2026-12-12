/** Fixes for the independent review of Round 5. Each test reproduces a finding. */
import { createServer, type Server } from "node:http";
import { connect } from "node:net";
import { mkdir, mkdtemp, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { classifyDisclosure, sniffFormat, type ManifestSummary, type VerificationResult } from "@provenancepath/core";
import { ilocExtents, parseBmff, stripBmff } from "@provenancepath/forensics";
import { createTestCa } from "@provenancepath/fixtures";
import { pemText } from "@provenancepath/verifier-c2pa";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { createAdapter } from "../src/adapters.js";
import { parseConfig } from "../src/config.js";
import { resolveInputs } from "../src/runner.js";

const enc = (s: string) => new TextEncoder().encode(s);
const cat = (...a: Uint8Array[]) => Buffer.concat(a);
const u16 = (v: number) => { const b = Buffer.alloc(2); b.writeUInt16BE(v); return b; };
const u32 = (v: number) => { const b = Buffer.alloc(4); b.writeUInt32BE(v); return b; };
const box = (type: string, ...payload: Uint8Array[]) => { const body = cat(...payload); return cat(u32(8 + body.length), enc(type), body); };
const ftyp = box("ftyp", enc("heic"), u32(0), enc("mif1"), enc("heic"));
const c2pa = box("uuid", Buffer.from("d8fec3d61b0e483c92975828877ec481", "hex"), u32(0), enc("manifest\0"), Buffer.alloc(8), Buffer.alloc(40));

describe("trust settings never reach the engine as a URL", () => {
  it("drops text before the first PEM block, so a URL can't lead", async () => {
    const pem = (await createTestCa()).certPem.trim();
    expect(pemText(`http://127.0.0.1:1/x ${pem}`)).toBe(pem);
    expect(pemText([`# from http://example.test/list\n${pem}`, pem])).toBe(`${pem}\n${pem}`);
    expect(() => pemText("http://127.0.0.1:1/x -----BEGIN CERTIFICATE-----")).toThrow(/PEM/);
  });
});

describe("serveInput cannot be held open by the service", () => {
  let svc: Server;
  let port = 0;
  beforeAll(async () => {
    // Opens a connection to the served input, sends half a request, then answers with an image.
    svc = createServer((req, res) => {
      const src = new URL(decodeURIComponent(new URL(req.url ?? "/", "http://x").searchParams.get("url")!));
      const sock = connect(Number(src.port), "127.0.0.1", () => {
        sock.write(`GET ${src.pathname} HTTP/1.1\r\nHost: x\r\n`);
        setTimeout(() => res.writeHead(200, { "content-type": "image/gif" }).end(Buffer.from("GIF89a\x01\x00\x01\x00\x00\x00\x00;", "latin1")), 100);
      });
      sock.on("error", () => {});
    });
    await new Promise<void>((r) => svc.listen(0, "127.0.0.1", r));
    port = (svc.address() as { port: number }).port;
  });
  afterAll(() => new Promise<void>((r) => svc.close(() => r())));

  it("returns once the service answers, even with a half-sent request open", async () => {
    const adapter = createAdapter({ use: "http", with: { url: `http://127.0.0.1:${port}/img?url={input_url}`, method: "GET", serveInput: true, timeoutMs: 3000 } } as never);
    const started = Date.now();
    const out = await adapter.run({ bytes: Buffer.from("GIF89a\x01\x00\x01\x00\x00\x00\x00;", "latin1"), format: "gif" } as never);
    expect(out.bytes.length).toBeGreaterThan(0);
    expect(Date.now() - started).toBeLessThan(3000);
  });
});

describe("BMFF stripping", () => {
  it("shifts item offsets that point past the box, even after an earlier mdat", () => {
    const build = (mdat2Off: number, mdat1Off: number) =>
      box("meta", u32(0), box("iloc", u32(0), Buffer.from([0x44, 0x00]), u16(2), u16(1), u16(0), u16(1), u32(mdat1Off), u32(4), u16(2), u16(0), u16(1), u32(mdat2Off), u32(4)));
    const mdat1 = box("mdat", enc("AAAA"));
    const mdat2 = box("mdat", enc("BBBB"));
    const metaLen = build(0, 0).length;
    const mdat1Data = ftyp.length + metaLen + 8;
    const mdat2Data = ftyp.length + metaLen + mdat1.length + c2pa.length + 8;
    const file = cat(ftyp, build(mdat2Data, mdat1Data), mdat1, c2pa, mdat2);
    const out = stripBmff(file);
    const meta = parseBmff(out).boxes.find((b) => b.type === "meta")!;
    const read = ilocExtents(out, meta).map((x) => Buffer.from(out.subarray(x.off, x.off + x.len)).toString());
    expect(read).toEqual(["AAAA", "BBBB"]);
  });

  it("refuses media data after the box with no movie or item table to update", () => {
    const file = cat(box("ftyp", enc("isom"), u32(0), enc("isom")), box("free", Buffer.alloc(8)), c2pa, box("mdat", enc("CCCC")));
    expect(() => stripBmff(file)).toThrow();
    // Round 10: a movie's chunk offsets are moved instead (see round10.test.ts).
  });

  it("rejects an iloc box that claims more extents than it holds", () => {
    const items: Uint8Array[] = [];
    for (let i = 0; i < 3000; i++) items.push(u16(i), u16(0), u16(65535));
    const iloc = box("iloc", u32(0), Buffer.from([0x00, 0x00]), u16(3000), ...items);
    const file = cat(ftyp, c2pa, box("meta", u32(0), iloc), box("mdat", enc("CCCC")));
    expect(() => stripBmff(file)).toThrow(/iloc/);
  });

  it("rejects an iloc box whose item count runs past its end", () => {
    const iloc = box("iloc", u32(0), Buffer.from([0x44, 0x00]), u16(50), u16(1), u16(0), u16(1), u32(0), u32(4));
    const file = cat(ftyp, c2pa, box("meta", u32(0), iloc), box("mdat", enc("CCCC")));
    expect(() => stripBmff(file)).toThrow(/malformed iloc/);
  });
});

describe("format sniffing", () => {
  const ftypOf = (major: string, ...compat: string[]) => box("ftyp", enc(major), u32(0), ...compat.map(enc));
  it("does not take an HTML page with an inline SVG for an SVG", () => {
    expect(sniffFormat(enc('<!DOCTYPE html><html><body><svg width="1"></svg>502 Bad Gateway'))).toBe("unknown");
    expect(sniffFormat(enc('<?xml version="1.0"?>\n<!-- logo -->\n<!DOCTYPE svg PUBLIC "-//W3C//DTD SVG 1.1//EN" "x">\n<svg xmlns="http://www.w3.org/2000/svg"/>'))).toBe("svg");
  });
  it("lets the major brand decide, leaves audio out and tells QuickTime apart", () => {
    expect(sniffFormat(ftypOf("heic", "avif"))).toBe("heic");
    expect(sniffFormat(ftypOf("mif1", "avif"))).toBe("avif");
    expect(sniffFormat(ftypOf("M4A ", "M4A "))).toBe("unknown");
    expect(sniffFormat(ftypOf("qt  ", "qt  "))).toBe("mov");
    expect(sniffFormat(ftypOf("isom", "iso2", "mp41"))).toBe("mp4");
  });
});

describe("free-text AI labels", () => {
  const manifest = (label: string, description: string, ingredients: ManifestSummary["ingredients"] = [], action = "c2pa.created"): ManifestSummary =>
    ({ label, actions: [{ action, description }], ingredients }) as unknown as ManifestSummary;
  const result = (active: ManifestSummary, manifests: ManifestSummary[] = [active]): VerificationResult =>
    ({ presence: "embedded", integrity: "valid", trust: "trusted", activeManifest: active, manifests }) as unknown as VerificationResult;

  it("ignores Spanish 'imagen' and statements that AI was not used", () => {
    for (const text of ["Imagen recortada y ajustada", "No generative AI was used", "AI-generated content removed", "Made without AI"]) {
      expect(classifyDisclosure(result(manifest("m", text))).class, text).toBe("unknown");
    }
  });
  it("catches common wordings it missed", () => {
    for (const text of ["Created with ChatGPT", "Made with AI", "Generated using Google Imagen"]) {
      expect(classifyDisclosure(result(manifest("m", text))).class, text).toBe("ai-generated");
    }
  });
  it("calls a composite with an AI-made component AI-modified, not AI-generated", () => {
    const part = manifest("part", "Generated with Firefly");
    const whole = manifest("whole", "Composited", [{ activeManifest: "part", relationship: "componentOf" }] as never);
    const d = classifyDisclosure(result(whole, [whole, part]));
    expect(d.class).toBe("ai-modified");
    expect(d.basis).toBe("free-text");
  });
});

describe("input ids", () => {
  it("never gives two inputs the same id", async () => {
    const root = await mkdtemp(join(tmpdir(), "pp-ids-"));
    await mkdir(join(root, "cfg"), { recursive: true });
    await mkdir(join(root, "outside"));
    await writeFile(join(root, "outside", "a.jpg"), "x");
    await writeFile(join(root, "cfg", "a.jpg"), "x");
    await writeFile(join(root, "outside", "b.jpg"), "x");
    const loaded = parseConfig(
      { version: 1, inputs: [{ files: ["../outside/a.jpg", "../outside/b.jpg"] }, { files: ["a.jpg"] }], pipelines: [{ name: "p", steps: [{ name: "c", use: "copy" }] }] },
      join(root, "cfg"),
    );
    const ids = (await resolveInputs(loaded)).map((i) => i.id);
    expect(ids).toEqual(["../outside/a.jpg", "b.jpg", "a.jpg"]);
    expect(new Set(ids).size).toBe(ids.length);
  });
});
