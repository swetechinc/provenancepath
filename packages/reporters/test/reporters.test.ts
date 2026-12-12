import { describe, expect, it } from "vitest";
import { REPORTERS, render, renderHtml, renderJunit, renderMarkdown } from "@provenancepath/reporters";
import type { CaseResult, RunReport } from "@provenancepath/runner";

const evil = `<img src=x onerror=alert(1)>|"&'`;

function report(): RunReport {
  const c: CaseResult = {
    id: `p/${evil}`,
    pipeline: "p",
    input: { id: evil, path: `/tmp/${evil}`, format: "jpeg" },
    steps: [{ step: "resize", adapter: "sharp", durationMs: 3, verdict: "stripped", error: `boom ${evil}` }],
    finalVerdict: "stripped",
    firstBreak: { step: "resize", cause: "stripped-and-reencoded", summary: `summary ${evil}`, remediation: `fix ${evil}` },
    expectations: [{ id: "survives", description: "verdict is verified after the last step", status: "fail", at: "resize", message: `msg ${evil}\u0001` }],
    status: "fail",
    durationMs: 5,
  };
  const ok: CaseResult = { ...c, id: "p/ok", input: { id: "ok", path: "/tmp/ok", format: "png" }, steps: [], expectations: [], status: "pass" };
  delete (ok as Partial<CaseResult>).firstBreak;
  return {
    schema: "provenancepath.report/v1",
    tool: { name: "provenancepath", version: "test" },
    engine: { name: "engine", version: "1" },
    startedAt: "2026-01-01T00:00:00.000Z",
    finishedAt: "2026-01-01T00:00:01.000Z",
    durationMs: 1000,
    trust: { kind: "none" },
    pipelines: [{ name: "p", steps: [{ name: "resize", use: "sharp" }] }],
    cases: [c, ok],
    summary: { total: 2, passed: 1, failed: 1, errored: 0, expectationsFailed: 1, byFinalVerdict: { stripped: 1 }, byBreakCause: { "stripped-and-reencoded": 1 } },
  };
}

describe("reporters", () => {
  it("HTML escapes every value and blocks scripts with a CSP", () => {
    const html = renderHtml(report());
    expect(html).not.toContain("<img src=x");
    expect(html).toContain("&lt;img src=x onerror=alert(1)&gt;");
    expect(html).toContain(`content="default-src 'none'; style-src 'unsafe-inline'; img-src data:"`);
    expect(html).not.toMatch(/<script/i);
    expect(html).toContain("no trust policy");
  });

  it("JUnit escapes attributes and strips characters XML cannot hold", () => {
    const xml = renderJunit(report());
    expect(xml).not.toContain("<img");
    expect(xml).not.toContain("\u0001");
    expect(xml).toContain('tests="2" failures="1" errors="0"');
    expect(xml).toMatch(/<failure message="survives: msg &lt;img/);
    // Balanced elements: one suite, two cases.
    expect(xml.match(/<testcase /g)!.length).toBe(2);
    expect(xml.match(/<\/testcase>/g)!.length).toBe(2);
  });

  it("Markdown escapes table pipes and HTML", () => {
    const md = renderMarkdown(report());
    expect(md).toContain("\\|");
    expect(md).not.toContain("<img");
    expect(md).toMatch(/^### ❌ ProvenancePath: 1 of 2 passed/);
  });

  it("terminal output groups the cause and its fix once, without color by default", () => {
    const out = render("terminal", report());
    expect(out).not.toContain("\x1b[");
    expect(out.match(/fix: /g)!.length).toBe(1);
    expect(out).toContain("stripped-and-reencoded at resize");
    expect(render("terminal", report(), { color: true })).toContain("\x1b[31m");
  });

  it("JSON round-trips", () => {
    expect(JSON.parse(render("json", report())).summary.failed).toBe(1);
    expect(REPORTERS).toEqual(["terminal", "json", "junit", "markdown", "html"]);
  });
});

describe("provenance notes", () => {
  it("says when an AI label is lost and when lineage is not verified", async () => {
    const { provenanceNotes } = await import("@provenancepath/reporters");
    const base = { original: { disclosure: { class: "ai-generated" } } };
    const lost = { ...base, steps: [{ disclosure: { class: "unknown" } }] } as never;
    expect(provenanceNotes(lost)).toBe("  ai-generated label lost");
    const kept = { ...base, steps: [{ disclosure: { class: "ai-generated" }, lineage: { lineage: "verified" } }] } as never;
    expect(provenanceNotes(kept)).toBe("  lineage verified");
    const broken = { ...base, steps: [{ disclosure: { class: "ai-modified" }, lineage: { lineage: "broken" } }] } as never;
    expect(provenanceNotes(broken)).toBe("  lineage broken, ai-generated now reads ai-modified");
    expect(provenanceNotes({ original: { disclosure: { class: "unknown" } }, steps: [{}] } as never)).toBe("");
  });
});

describe("credential history in the HTML report", () => {
  it("shows where a re-signed output's credential came from, escaped", () => {
    const manifests = [
      { label: "new", actions: [{ action: "c2pa.resized" }], ingredients: [{ title: evil, relationship: "parentOf", activeManifest: "old" }], signer: { commonName: "Platform" } },
      { label: "old", actions: [{ action: "c2pa.created" }], ingredients: [], signer: { commonName: "Camera" } },
    ];
    const r = report();
    r.cases[0]!.steps[0]!.observation = {
      step: "resize",
      carrier: { format: "jpeg", size: 1 },
      verification: { presence: "embedded", integrity: "valid", trust: "trusted", codes: { success: [], informational: [], failure: [] }, activeManifest: manifests[0], manifests },
    } as never;
    const html = renderHtml(r);
    expect(html).toContain("Credential history: 2 manifests");
    expect(html).toMatch(/parentOf: &lt;img src=x onerror=alert\(1\)&gt;/);
    expect(html).not.toContain("<img src=x");
  });
});
