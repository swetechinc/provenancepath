import { describe, expect, it } from "vitest";
import { COMPAT_TOOLS, outcomeOf, renderCompatMarkdown, renderCompatTerminal, runCompat, type CaseResult } from "@provenancepath/runner";

describe("compat", () => {
  it("measures the control and sharp with the real engine", async () => {
    const r = await runCompat({ tools: ["control", "sharp"], formats: ["jpeg", "png"] });
    expect(r.schema).toBe("provenancepath.compat/v1");
    expect(r.engine).toMatch(/c2pa/);
    const control = r.cells.filter((c) => c.tool === "control");
    expect(control).toHaveLength(8); // 2 formats x (small store, > 64 KB store, remote manifest, soft binding)
    expect(control.every((c) => c.outcome === "kept" && c.cause === "unchanged")).toBe(true);
    const sharp = r.cells.filter((c) => c.tool === "sharp");
    expect(sharp.length).toBe(4 * 8); // 4 operations x 2 formats x 4 fixtures
    expect(sharp.filter((c) => c.fixture !== "remote").every((c) => c.outcome === "removed")).toBe(true);
    // keepMetadata keeps a JPEG's XMP, and with it the link to a remote manifest that no longer matches.
    const keep = (f: string) => sharp.find((c) => c.operation === "resize-keep" && c.fixture === "remote" && c.format === f)!;
    expect([keep("jpeg").outcome, keep("jpeg").cause]).toEqual(["broken", "carried-reencoded"]);
    expect(sharp.find((c) => c.operation === "resize" && c.fixture === "remote" && c.format === "jpeg")!.outcome).toBe("removed");
    // sharp removes the manifest, but a lookup by fingerprint still finds it.
    const soft = sharp.filter((c) => c.fixture === "soft-binding");
    expect(soft).toHaveLength(4 * 2);
    expect(soft.every((c) => c.findable?.matches)).toBe(true);
    expect(control.filter((c) => c.fixture === "soft-binding").every((c) => c.findable!.score >= 99)).toBe(true);
    const md = renderCompatMarkdown(r);
    expect(md).toMatch(/\| Byte copy \(control\) \| copy \| ✅ kept \| ✅ kept \| · \|/);
    expect(md).toMatch(/With a remote manifest/);
    expect(md).toMatch(/\| resize, keepMetadata\(\) \| ⚠️ link kept, now invalid \|/);
    expect(md).not.toMatch(/Not installed here/);
    expect(md).toMatch(/Found again by fingerprint/);
    expect(md).toMatch(/\| sharp [^|]+\| resize \| 🔎 found \(\d+\) \| 🔎 found \(\d+\) \|/);
    expect(renderCompatTerminal(r)).toMatch(/resize, keepMetadata\(\)\s+jpeg: removed {2}png: removed/);
    expect(renderCompatTerminal(r)).toMatch(/remote manifest: jpeg: LINK KEPT BUT INVALID/);
  });

  it("adds an AVIF column only when AVIF was measured", async () => {
    const r = await runCompat({ tools: ["control"], formats: ["png", "avif"] });
    expect(r.cells.filter((c) => c.format === "avif").every((c) => c.outcome === "kept")).toBe(true);
    const md = renderCompatMarkdown(r);
    expect(md).toMatch(/\| Tool \| Operation \| JPEG \| PNG \| WebP \| AVIF \|/);
    expect(md).toMatch(/\| Byte copy \(control\) \| copy \| · \| ✅ kept \| · \| ✅ kept \|/);
    expect(renderCompatTerminal(r)).toMatch(/copy\s+png: kept {2}avif: kept/);
  });

  it("reports tools that are not installed instead of failing", async () => {
    const fake = { id: "nope", name: "Nope", probe: async () => undefined, operations: async () => [] };
    COMPAT_TOOLS.push(fake);
    try {
      const r = await runCompat({ tools: ["nope"] });
      expect(r.tools).toEqual([{ id: "nope", name: "Nope", available: false }]);
      expect(r.cells).toEqual([]);
      expect(renderCompatMarkdown(r)).toMatch(/Not installed here: Nope/);
    } finally {
      COMPAT_TOOLS.pop();
    }
  });

  it("maps causes to outcomes, and an unreadable store is not just broken", () => {
    const c = (cause: string, extra: object = {}) =>
      ({ status: "fail", steps: [{ step: "s", adapter: "x", durationMs: 0, diagnosis: { cause }, verdict: "broken", observation: { carrier: { c2pa: extra } } }] }) as unknown as CaseResult;
    expect(outcomeOf(c("carried-reencoded")).outcome).toBe("broken");
    expect(outcomeOf(c("carried-modified", { unreadable: "re-split" })).outcome).toBe("unreadable");
    expect(outcomeOf(c("stripped-container-only")).outcome).toBe("removed");
    expect(outcomeOf(c("preserved")).outcome).toBe("kept");
    expect(outcomeOf({ status: "error", steps: [{ step: "s", adapter: "x", durationMs: 0, error: "boom" }] } as unknown as CaseResult)).toEqual({ outcome: "error", detail: "boom" });
  });
});
