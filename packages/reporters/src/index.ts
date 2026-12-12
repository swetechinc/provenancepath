import { credentialHistory, essenceNoun, formatHistory, formatTrackChanges } from "@provenancepath/core";
import type { CaseResult, RunReport, StepRecord } from "@provenancepath/runner";

export type ReporterName = "terminal" | "json" | "junit" | "markdown" | "html";
export const REPORTERS: ReporterName[] = ["terminal", "json", "junit", "markdown", "html"];

export function render(name: ReporterName, report: RunReport, opts: { color?: boolean } = {}): string {
  switch (name) {
    case "terminal":
      return renderTerminal(report, opts);
    case "json":
      return renderJson(report);
    case "junit":
      return renderJunit(report);
    case "markdown":
      return renderMarkdown(report);
    case "html":
      return renderHtml(report);
  }
}

/* ------------------------------------------------------------------ */
/* Shared helpers                                                      */
/* ------------------------------------------------------------------ */

export function trustLabel(report: RunReport): string {
  const t = report.trust;
  if (t.kind === "config") {
    const from = [...(t.anchors ?? []), ...(t.allowedList ?? [])].join(", ");
    return `trust anchors from ${from}${t.timestampAnchors ? `; time-stamp authorities from ${t.timestampAnchors.join(", ")}` : "; no time-stamp authority list (timestampAnchors)"}`;
  }
  if (t.kind === "fixtures-test-ca") return `TEST trust anchors from ${t.anchors} (fixtures only)`;
  return "no trust policy: signers read as unknown, so nothing can be fully verified";
}

function chain(c: CaseResult): string[] {
  return [c.original?.verdict ?? "?", ...c.steps.map((s) => (s.error ? "error" : (s.verdict ?? "?")))];
}

function failedExpectations(c: CaseResult) {
  return c.expectations.filter((e) => e.status === "fail");
}

/* ------------------------------------------------------------------ */
/* Terminal                                                            */
/* ------------------------------------------------------------------ */

const AI = new Set(["ai-generated", "ai-modified", "synthetic"]);

/** Short lineage and disclosure notes for one case: only what a reader would act on. */
export function provenanceNotes(cs: CaseResult, paint: { red: (s: string) => string; dim: (s: string) => string } = { red: (s) => s, dim: (s) => s }): string {
  const notes: string[] = [];
  const lineage = [...cs.steps].reverse().find((s) => s.lineage && s.lineage.lineage !== "none")?.lineage;
  if (lineage) notes.push(lineage.lineage === "verified" ? paint.dim(`lineage ${lineage.lineage}`) : paint.red(`lineage ${lineage.lineage}`));
  const before = cs.original?.disclosure?.class;
  const after = cs.steps.at(-1)?.disclosure?.class;
  if (before && AI.has(before) && after && after !== before) notes.push(paint.red(after === "unknown" ? `${before} label lost` : `${before} now reads ${after}`));
  return notes.length ? `  ${notes.join(", ")}` : "";
}

export function renderTerminal(report: RunReport, opts: { color?: boolean } = {}): string {
  const c = opts.color ?? false;
  const paint = (code: string) => (s: string) => (c ? `\x1b[${code}m${s}\x1b[0m` : s);
  const red = paint("31");
  const green = paint("32");
  const yellow = paint("33");
  const dim = paint("2");
  const bold = paint("1");
  const lines: string[] = [];
  lines.push(bold(`ProvenancePath ${report.tool.version}`) + dim(`  engine ${report.engine.name} ${report.engine.version}`));
  lines.push(dim(trustLabel(report)));
  for (const p of report.pipelines) {
    lines.push("");
    lines.push(bold(`${p.name}`) + dim(`  original → ${p.steps.map((s) => `${s.name} (${s.use})`).join(" → ")}`));
    const groups = new Map<string, { summary: string; remediation?: string; ids: string[] }>();
    for (const cs of report.cases.filter((x) => x.pipeline === p.name)) {
      const mark = cs.status === "pass" ? green("✓") : cs.status === "fail" ? red("✗") : yellow("!");
      const why = cs.status !== "pass" && cs.firstBreak ? red(`  ${cs.firstBreak.cause} at ${cs.firstBreak.step}`) : "";
      lines.push(`  ${mark} ${cs.input.id.padEnd(28)} ${chain(cs).join(" → ")}${why}${provenanceNotes(cs, { red, dim })}`);
      if (cs.status === "error") lines.push(`      ${yellow(cs.error ?? "error")}`);
      const failed = failedExpectations(cs);
      if (failed.length) lines.push(dim(`      failed: ${failed.map((e) => e.id).join(", ")}`));
      for (const w of cs.warnings ?? []) lines.push(`      ${yellow("warning")} ${w}`);
      if (cs.status !== "pass" && cs.firstBreak) {
        const key = `${cs.firstBreak.cause}@${cs.firstBreak.step}`;
        const g = groups.get(key) ?? { summary: cs.firstBreak.summary, ...(cs.firstBreak.remediation ? { remediation: cs.firstBreak.remediation } : {}), ids: [] };
        g.ids.push(cs.input.id);
        groups.set(key, g);
      }
    }
    const expectations = new Map<string, string>();
    for (const cs of report.cases.filter((x) => x.pipeline === p.name)) {
      for (const e of failedExpectations(cs)) if (!expectations.has(e.id)) expectations.set(e.id, e.description);
    }
    if (groups.size || expectations.size) lines.push("");
    for (const [key, g] of groups) {
      lines.push(`  ${red(key.split("@")[0]!)} (${g.ids.length} case${g.ids.length === 1 ? "" : "s"}): ${g.summary}`);
      if (g.remediation) lines.push(dim(`    fix: ${g.remediation}`));
    }
    for (const [id, d] of expectations) lines.push(dim(`  ${id}: ${d}`));
  }
  if (report.baseline) {
    const b = report.baseline;
    lines.push("");
    lines.push(bold(`Baseline ${b.path}: ${b.regressions.length} regression(s), ${b.known.length} known failure(s), ${b.fixed.length} fixed`));
    for (const r of b.regressions) {
      const was = r.was ? `${r.was.status}${r.was.breakCause ? ` (${r.was.breakCause})` : ""}${r.was.finalVerdict ? `, ended ${r.was.finalVerdict}` : ""}` : "not in baseline";
      lines.push(`  ${red("regressed")} ${r.id}: was ${was}, now ${r.now.status}${r.now.breakCause ? ` (${r.now.breakCause} at ${r.now.breakStep})` : ""}${r.now.finalVerdict ? `, ended ${r.now.finalVerdict}` : ""}`);
    }
    for (const f of b.fixed) lines.push(`  ${green("fixed")} ${f.id}`);
    for (const c of b.changed ?? []) lines.push(`  ${yellow("changed")} ${c.id}: still passes, but ended ${c.now.finalVerdict} instead of ${c.was?.finalVerdict}`);
    if (b.added?.length) lines.push(dim(`  ${b.added.length} passing case(s) are not in the baseline`));
    if (b.missing.length) lines.push(dim(`  ${b.missing.length} baseline case(s) did not run`));
  }
  const s = report.summary;
  lines.push("");
  const tally = `${s.passed} passed, ${s.failed} failed, ${s.errored} errored (${s.total} cases, ${(report.durationMs / 1000).toFixed(1)}s)`;
  const failing = report.baseline ? report.baseline.regressions.length > 0 : s.failed + s.errored > 0;
  lines.push(failing ? red(tally) : green(tally));
  const causes = Object.entries(s.byBreakCause);
  if (causes.length) lines.push(dim(`where credentials broke: ${causes.map(([k, v]) => `${k} ×${v}`).join(", ")}`));
  return lines.join("\n") + "\n";
}

/* ------------------------------------------------------------------ */
/* JSON                                                                */
/* ------------------------------------------------------------------ */

export function renderJson(report: RunReport): string {
  return JSON.stringify(report, null, 2) + "\n";
}

/* ------------------------------------------------------------------ */
/* JUnit XML                                                           */
/* ------------------------------------------------------------------ */

export function xmlEscape(s: string): string {
  return s
    .replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\uFFFE\uFFFF]/g, "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&apos;");
}

export function renderJunit(report: RunReport): string {
  const out: string[] = ['<?xml version="1.0" encoding="UTF-8"?>'];
  const known = new Set(report.baseline?.known.map((k) => k.id) ?? []);
  const s = report.summary;
  const counted = (cs: CaseResult[], st: CaseResult["status"]) => cs.filter((c) => c.status === st && !known.has(c.id)).length;
  out.push(
    `<testsuites name="provenancepath" tests="${s.total}" failures="${counted(report.cases, "fail")}" errors="${counted(report.cases, "error")}" time="${(report.durationMs / 1000).toFixed(3)}">`,
  );
  for (const p of report.pipelines) {
    const cases = report.cases.filter((c) => c.pipeline === p.name);
    const time = cases.reduce((n, c) => n + c.durationMs, 0) / 1000;
    out.push(
      `  <testsuite name="${xmlEscape(p.name)}" tests="${cases.length}" failures="${counted(cases, "fail")}" errors="${counted(cases, "error")}" time="${time.toFixed(3)}">`,
    );
    for (const c of cases) {
      out.push(`    <testcase classname="${xmlEscape(p.name)}" name="${xmlEscape(c.input.id)}" time="${(c.durationMs / 1000).toFixed(3)}">`);
      if (known.has(c.id)) {
        out.push(`      <skipped message="${xmlEscape(`known failure in baseline: ${c.firstBreak?.cause ?? c.error ?? c.status}`)}"/>`);
      } else if (c.status === "error") {
        out.push(`      <error message="${xmlEscape(c.error ?? "error")}"/>`);
      } else if (c.status === "fail") {
        const failed = failedExpectations(c);
        const msg = failed.map((e) => `${e.id}: ${e.message}`).join("; ");
        const body = [
          `chain: ${chain(c).join(" -> ")}`,
          ...(c.firstBreak ? [`first break at "${c.firstBreak.step}": ${c.firstBreak.cause}. ${c.firstBreak.summary}`] : []),
          ...(c.firstBreak?.remediation ? [`fix: ${c.firstBreak.remediation}`] : []),
          ...failed.map((e) => `expected ${e.description}: ${e.message}`),
        ].join("\n");
        out.push(`      <failure message="${xmlEscape(msg)}" type="${xmlEscape(c.firstBreak?.cause ?? "expectation")}">${xmlEscape(body)}</failure>`);
      } else if (c.expectations.length > 0 && c.expectations.every((e) => e.status === "skipped")) {
        out.push(`      <skipped message="${xmlEscape(c.expectations[0]!.message)}"/>`);
      }
      out.push(`    </testcase>`);
    }
    out.push(`  </testsuite>`);
  }
  out.push(`</testsuites>`);
  return out.join("\n") + "\n";
}

/* ------------------------------------------------------------------ */
/* Markdown (GitHub job summary, PR comments)                          */
/* ------------------------------------------------------------------ */

function mdCell(s: string): string {
  return s.replace(/\\/g, "\\\\").replace(/\|/g, "\\|").replace(/[\r\n]+/g, " ").replace(/[<>]/g, (ch) => (ch === "<" ? "&lt;" : "&gt;"));
}

export function renderMarkdown(report: RunReport): string {
  const s = report.summary;
  const lines: string[] = [];
  // With a baseline, only regressions fail the run (as the exit code and JUnit say), so the headline follows them.
  const failing = report.baseline ? report.baseline.regressions.length > 0 : s.failed + s.errored > 0;
  const icon = failing ? "❌" : "✅";
  const known = report.baseline ? `, ${report.baseline.regressions.length} regression(s) against the baseline` : "";
  lines.push(`### ${icon} ProvenancePath: ${s.passed} of ${s.total} passed${known}`);
  lines.push("");
  lines.push(`Engine ${mdCell(report.engine.name)} ${mdCell(report.engine.version)}. ${mdCell(trustLabel(report))}.`);
  lines.push("");
  lines.push("| Pipeline | Passed | Failed | Errored |");
  lines.push("| --- | ---: | ---: | ---: |");
  for (const p of report.pipelines) {
    const cs = report.cases.filter((c) => c.pipeline === p.name);
    lines.push(`| ${mdCell(p.name)} | ${cs.filter((c) => c.status === "pass").length} | ${cs.filter((c) => c.status === "fail").length} | ${cs.filter((c) => c.status === "error").length} |`);
  }
  if (report.baseline) {
    const b = report.baseline;
    lines.push("");
    lines.push(`Baseline \`${mdCell(b.path)}\`: **${b.regressions.length} regression(s)**, ${b.known.length} known failure(s), ${b.fixed.length} fixed, ${b.changed?.length ?? 0} passing with another verdict, ${b.added?.length ?? 0} new, ${b.missing.length} missing.`);
  }
  const regressed = new Set(report.baseline?.regressions.map((r) => r.id));
  const bad = report.cases.filter((c) => c.status !== "pass" && (!report.baseline || regressed.has(c.id)));
  if (bad.length) {
    lines.push("");
    lines.push("| Case | Chain | Broke at | Cause |");
    lines.push("| --- | --- | --- | --- |");
    for (const c of bad.slice(0, 50)) {
      lines.push(
        `| ${mdCell(c.id)} | ${mdCell(chain(c).join(" → "))} | ${mdCell(c.firstBreak?.step ?? (c.error ? "error" : "-"))} | ${mdCell(c.firstBreak?.cause ?? c.error ?? failedExpectations(c)[0]?.message ?? "-")} |`,
      );
    }
    if (bad.length > 50) lines.push(`\n${bad.length - 50} more not shown; see the full report.`);
  }
  return lines.join("\n") + "\n";
}

/* ------------------------------------------------------------------ */
/* HTML: one self-contained file, no scripts, strict CSP               */
/* ------------------------------------------------------------------ */

export function htmlEscape(s: unknown): string {
  return String(s ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

const VERDICT_CLASS: Record<string, string> = {
  verified: "ok",
  "re-signed": "ok",
  untrusted: "warn",
  missing: "muted",
  stripped: "bad",
  broken: "bad",
  unsupported: "muted",
  error: "bad",
};

function badge(v: string): string {
  return `<span class="b ${VERDICT_CLASS[v] ?? "muted"}">${htmlEscape(v)}</span>`;
}

function stepDetail(s: StepRecord): string {
  const d = s.diagnosis;
  const o = s.observation;
  const rows: string[] = [];
  if (s.error) rows.push(`<p class="bad-t">Step failed: ${htmlEscape(s.error)}</p>`);
  if (d) {
    rows.push(`<p><b>${htmlEscape(d.cause)}</b> (${htmlEscape(d.severity)}): ${htmlEscape(d.summary)}</p>`);
    if (d.remediation) rows.push(`<p class="fix">Fix: ${htmlEscape(d.remediation)}</p>`);
    const facts = [
      d.essenceChanged === null ? null : `${essenceNoun(d)} ${d.essenceChanged ? "changed" : "unchanged"}`,
      d.trackChanges?.length ? `tracks: ${formatTrackChanges(d.trackChanges)}` : null,
      d.pixelsChanged == null ? null : `decoded pixels ${d.pixelsChanged ? "changed" : "identical"}`,
      d.profileChanged ? "colour profile changed" : null,
      d.storeChanged === null ? null : `manifest bytes ${d.storeChanged ? "changed" : "unchanged"}`,
      d.formatChanged ? `format ${d.formatChanged.from} → ${d.formatChanged.to}` : null,
      d.structuralChanges.length
        ? `container: ${d.structuralChanges.map((c) => `${c.kind === "added" ? "+" : "−"}${c.id}${c.beforeCarrier ? " (before manifest)" : ""}`).join(", ")}`
        : null,
    ].filter(Boolean);
    if (facts.length) rows.push(`<p class="facts">${htmlEscape(facts.join(" · "))}</p>`);
  }
  const prov = [
    s.disclosure ? `disclosure: ${s.disclosure.class}${s.disclosure.basis === "ingredient-chain" ? " (from an ingredient only)" : s.disclosure.basis === "free-text" ? " (free text only, no machine-readable label)" : ""}${s.disclosure.class !== "unknown" && !s.disclosure.trusted ? " (untrusted signer)" : ""}` : null,
    s.lineage && s.lineage.lineage !== "none" ? `lineage: ${s.lineage.lineage}, ${s.lineage.reason}` : null,
  ].filter(Boolean);
  if (prov.length) rows.push(`<p class="facts">${htmlEscape(prov.join(" · "))}</p>`);
  if (o) {
    const v = o.verification;
    const m = v.activeManifest;
    rows.push(
      `<p class="facts">${htmlEscape(`${o.carrier.format.toUpperCase()}, ${o.carrier.size} bytes · presence ${v.presence} · integrity ${v.integrity} · trust ${v.trust}${v.timestamp ? ` · timestamp ${v.timestamp}` : ""}`)}${
        m ? htmlEscape(` · manifest ${m.label}${m.signer?.commonName ? ` signed by ${m.signer.commonName}` : ""}`) : ""
      }</p>`,
    );
    if (v.codes.failure.length) rows.push(`<p class="facts">failure codes: ${htmlEscape(v.codes.failure.join(", "))}</p>`);
    const history = credentialHistory(v);
    if (history.length > 1) {
      rows.push(`<details class="history"><summary>Credential history: ${history.length} manifests</summary><pre>${htmlEscape(formatHistory(history).join("\n"))}</pre></details>`);
    }
  }
  if (s.details) rows.push(`<p class="facts">${htmlEscape(Object.entries(s.details).map(([k, val]) => `${k}: ${val}`).join(" · "))}</p>`);
  return `<div class="step"><h4>${htmlEscape(s.step)} <small>${htmlEscape(s.adapter)}, ${s.durationMs} ms</small> ${badge(s.error ? "error" : (s.verdict ?? "?"))}</h4>${rows.join("")}</div>`;
}

function caseBlock(c: CaseResult): string {
  const statusCls = c.status === "pass" ? "ok" : c.status === "fail" ? "bad" : "warn";
  const exp = c.expectations
    .map((e) => `<li class="${e.status === "pass" ? "ok-t" : e.status === "fail" ? "bad-t" : "muted-t"}">${htmlEscape(e.status)}: ${htmlEscape(e.description)}. ${htmlEscape(e.message)}</li>`)
    .join("");
  const orig = c.original
    ? `<div class="step"><h4>original ${badge(c.original.verdict)}</h4><p class="facts">${htmlEscape(
        `${c.original.observation.carrier.format.toUpperCase()}, ${c.original.observation.carrier.size} bytes${
          c.original.observation.verification.activeManifest?.signer?.commonName ? ` · signed by ${c.original.observation.verification.activeManifest.signer.commonName}` : ""
        }`,
      )}</p></div>`
    : "";
  return `<details class="case"><summary><span class="b ${statusCls}">${htmlEscape(c.status)}</span> <code>${htmlEscape(c.input.id)}</code> ${chain(c)
    .map(badge)
    .join(" → ")}${c.firstBreak ? ` <span class="why">${htmlEscape(c.firstBreak.cause)} at ${htmlEscape(c.firstBreak.step)}</span>` : ""}${(() => {
    const n = provenanceNotes(c).trim();
    return n ? ` <span class="why">${htmlEscape(n)}</span>` : "";
  })()}</summary>
<div class="body">${c.error ? `<p class="bad-t">${htmlEscape(c.error)}</p>` : ""}${(c.warnings ?? []).map((w) => `<p class="warn-t">${htmlEscape(w)}</p>`).join("")}${orig}${c.steps.map(stepDetail).join("")}${exp ? `<ul>${exp}</ul>` : ""}</div></details>`;
}

export function renderHtml(report: RunReport): string {
  const s = report.summary;
  const pipelines = report.pipelines
    .map((p) => {
      const cases = report.cases.filter((c) => c.pipeline === p.name);
      return `<section><h2>${htmlEscape(p.name)}</h2><p class="facts">original → ${htmlEscape(p.steps.map((st) => `${st.name} (${st.use})`).join(" → "))}</p>${cases
        .map(caseBlock)
        .join("\n")}</section>`;
    })
    .join("\n");
  const causes = Object.entries(s.byBreakCause)
    .map(([k, v]) => `<li><b>${htmlEscape(k)}</b> ×${v}</li>`)
    .join("");
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>ProvenancePath report</title>
<style>
:root{color-scheme:light dark;--ok:#1a7f37;--bad:#cf222e;--warn:#9a6700;--muted:#6e7781}
body{font:14px/1.5 system-ui,sans-serif;margin:2rem auto;max-width:1100px;padding:0 1rem}
h1{font-size:1.4rem;margin:0}h2{font-size:1.1rem;margin-top:2rem}h4{margin:.2rem 0}
.facts{color:var(--muted);margin:.2rem 0}.fix{margin:.2rem 0}.history{margin:.2rem 0}.history pre{margin:.2rem 0 0 1rem;white-space:pre-wrap}
.cards{display:flex;gap:1rem;margin:1rem 0;flex-wrap:wrap}.card{border:1px solid #8884;border-radius:8px;padding:.6rem 1rem;min-width:7rem}.card b{display:block;font-size:1.5rem}
.b{display:inline-block;border-radius:999px;padding:0 .55rem;font-size:12px;border:1px solid currentColor}
.ok{color:var(--ok)}.bad{color:var(--bad)}.warn{color:var(--warn)}.muted{color:var(--muted)}
.ok-t{color:var(--ok)}.bad-t{color:var(--bad)}.warn-t{color:var(--warn)}.muted-t{color:var(--muted)}
details.case{border-top:1px solid #8883;padding:.35rem 0}summary{cursor:pointer}.why{color:var(--bad);margin-left:.5rem}
.body{padding:.5rem 0 .5rem 1.5rem}.step{border-left:3px solid #8884;padding-left:.8rem;margin:.6rem 0}
code{font-size:13px}
</style></head><body>
<h1>ProvenancePath report</h1>
<p class="facts">${htmlEscape(`${report.tool.name} ${report.tool.version} · ${report.engine.name} ${report.engine.version} · ${report.startedAt}`)}</p>
<p class="${report.trust.kind === "config" ? "facts" : "warn-t"}">${htmlEscape(trustLabel(report))}</p>
<div class="cards"><div class="card"><b>${s.total}</b>cases</div><div class="card ok"><b>${s.passed}</b>passed</div><div class="card bad"><b>${s.failed}</b>failed</div><div class="card warn"><b>${s.errored}</b>errored</div></div>
${causes ? `<p>Where credentials broke:</p><ul>${causes}</ul>` : ""}
${pipelines}
<p class="facts">This report describes what happened to C2PA Content Credentials in the tested pipelines. It is not a legal or compliance opinion.</p>
</body></html>
`;
}
