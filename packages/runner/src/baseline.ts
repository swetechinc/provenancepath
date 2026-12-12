import { readFile, writeFile } from "node:fs/promises";
import type { CaseResult, RunReport } from "./report.js";

/**
 * A baseline records the known state of every case, so CI can fail only on
 * regressions: a case that passed and now fails, or one that now breaks for a
 * different reason. Teams can adopt ProvenancePath on a pipeline that already
 * loses credentials without turning CI red on day one.
 */
export interface Baseline {
  schema: "provenancepath.baseline/v1";
  createdAt: string;
  cases: Record<string, BaselineEntry>;
}

export interface BaselineEntry {
  status: CaseResult["status"];
  finalVerdict?: string;
  breakCause?: string;
  breakStep?: string;
}

export interface BaselineChange {
  id: string;
  was?: BaselineEntry;
  now: BaselineEntry;
}

export interface BaselineComparison {
  /** Failing now, and passing (or failing differently, or absent) in the baseline. These fail the run. */
  regressions: BaselineChange[];
  /** Failing in the baseline and failing the same way now. Reported, not failed. */
  known: BaselineChange[];
  /** Failing in the baseline, passing now. */
  fixed: BaselineChange[];
  /** In the baseline but not in this run. */
  missing: string[];
  /** Passing in both, but ending with a different verdict (say, broken became missing). Fails only a strict comparison. */
  changed: BaselineChange[];
  /** Passing now and not in the baseline. Fails only a strict comparison. */
  added: string[];
}

function entry(c: CaseResult): BaselineEntry {
  return {
    status: c.status,
    ...(c.finalVerdict ? { finalVerdict: c.finalVerdict } : {}),
    ...(c.firstBreak && !c.firstBreak.repairedAt ? { breakCause: c.firstBreak.cause, breakStep: c.firstBreak.step } : {}),
  };
}

export function makeBaseline(report: RunReport): Baseline {
  return {
    schema: "provenancepath.baseline/v1",
    createdAt: report.finishedAt,
    cases: Object.fromEntries([...report.cases].sort((a, b) => a.id.localeCompare(b.id)).map((c) => [c.id, entry(c)])),
  };
}

export function compareBaseline(report: RunReport, baseline: Baseline): BaselineComparison {
  const out: BaselineComparison = { regressions: [], known: [], fixed: [], missing: [], changed: [], added: [] };
  const seen = new Set<string>();
  for (const c of report.cases) {
    seen.add(c.id);
    const now = entry(c);
    const was = baseline.cases[c.id];
    const failing = now.status !== "pass";
    // Older baselines may lack a final verdict; only compare it when recorded.
    const sameVerdict = !was || was.finalVerdict === undefined || was.finalVerdict === now.finalVerdict;
    if (!failing) {
      if (!was) out.added.push(c.id);
      else if (was.status !== "pass") out.fixed.push({ id: c.id, was, now });
      else if (!sameVerdict) out.changed.push({ id: c.id, was, now });
      continue;
    }
    const same = was && was.status === now.status && was.breakCause === now.breakCause && was.breakStep === now.breakStep && sameVerdict;
    (same ? out.known : out.regressions).push({ id: c.id, ...(was ? { was } : {}), now });
  }
  out.missing = Object.keys(baseline.cases).filter((id) => !seen.has(id));
  return out;
}

export async function readBaseline(path: string): Promise<Baseline> {
  const b = JSON.parse(await readFile(path, "utf8")) as Baseline;
  if (b.schema !== "provenancepath.baseline/v1" || typeof b.cases !== "object") throw new Error(`${path} is not a ProvenancePath baseline`);
  return b;
}

/** Differences that a strict comparison fails on: anything but known failures and unchanged passes. */
export function strictDifferences(c: BaselineComparison): number {
  return c.regressions.length + c.fixed.length + c.missing.length + c.changed.length + c.added.length;
}

export async function writeBaseline(path: string, report: RunReport): Promise<Baseline> {
  const b = makeBaseline(report);
  await writeFile(path, JSON.stringify(b, null, 2) + "\n");
  return b;
}
