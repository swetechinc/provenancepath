import { classifyDisclosure } from "@provenancepath/core";
import type { Disclosure, Observation, Verdict, WatermarkCheck } from "@provenancepath/core";
import type { Expectation } from "./config.js";
import type { ExpectationResult, StepRecord } from "./report.js";

const DEFAULT_FOR: Verdict[] = ["verified", "untrusted"];
const CREDENTIALED = new Set<Verdict>(["verified", "untrusted", "re-signed"]);

export interface ExpectationContext {
  original: Observation;
  originalVerdict: Verdict;
  /** Defaults to "unknown" when not given. */
  originalDisclosure?: Disclosure;
  steps: StepRecord[];
  /** False when a step failed and the pipeline stopped early. */
  finished: boolean;
  stepNames: string[];
  /** What the watermark decoder read from the input itself, when the pipeline checks watermarks. */
  originalWatermark?: WatermarkCheck;
}

type Check = { status: "pass" | "fail" | "skipped"; message: string };

export function describeExpectation(e: Expectation): string {
  const parts: string[] = [];
  if (e.verdict) parts.push(`verdict is ${e.verdict.join(" or ")}`);
  if (e.cause) parts.push(`cause is ${e.cause.join(" or ")}`);
  if (e.causeNot) parts.push(`cause is not ${e.causeNot.join(" or ")}`);
  if (e.digitalSourceTypeKept) parts.push("digital source type is kept");
  if (e.digitalSourceTypeKept === false) parts.push("digital source type may be dropped");
  if (e.disclosureKept) parts.push("disclosure is kept");
  if (e.disclosure) parts.push(`disclosure is ${e.disclosure.join(" or ")}`);
  if (e.timestamp) parts.push(`timestamp is ${e.timestamp.join(" or ")}`);
  if (e.lineage) parts.push(`lineage is ${e.lineage.join(" or ")}`);
  if (e.findable) parts.push("its manifest can be found again by fingerprint");
  if (e.findable === false) parts.push("its manifest can no longer be found by fingerprint");
  if (e.watermark) parts.push(`watermark is ${[e.watermark].flat().join(" or ")}`);
  const at = e.at === "final" ? "after the last step" : e.at === "each" ? "after every step" : `after "${e.at}"`;
  return `${parts.join(", ")} ${at}`;
}

function sourceTypes(obs: Observation | undefined): string[] {
  return [
    ...new Set(
      (obs?.verification.activeManifest?.actions ?? [])
        .map((a) => a.digitalSourceType)
        .filter((t): t is string => typeof t === "string"),
    ),
  ];
}

const short = (uri: string) => uri.slice(uri.lastIndexOf("/") + 1);

/** Whether every wanted source type is still declared somewhere in the output's ingredient chain. */
function keptInChain(rec: StepRecord, wanted: string[]): boolean {
  const d = rec.disclosure ?? (rec.observation ? classifyDisclosure(rec.observation.verification) : undefined);
  return !!d && d.basis === "ingredient-chain" && wanted.every((w) => d.sourceTypes.includes(short(w)));
}

function checkStep(e: Expectation, rec: StepRecord, ctx: ExpectationContext): Check[] {
  const checks: Check[] = [];
  const v = rec.verdict;
  if (e.verdict) {
    checks.push(
      v && e.verdict.includes(v)
        ? { status: "pass", message: `"${rec.step}" reads as ${v}` }
        : { status: "fail", message: `"${rec.step}" reads as ${v ?? "nothing"}, expected ${e.verdict.join(" or ")}` },
    );
  }
  const cause = rec.diagnosis?.cause;
  if (e.cause) {
    checks.push(
      cause && e.cause.includes(cause)
        ? { status: "pass", message: `"${rec.step}": ${cause}` }
        : { status: "fail", message: `"${rec.step}": ${cause ?? "no diagnosis"}, expected ${e.cause.join(" or ")}` },
    );
  }
  if (e.causeNot) {
    checks.push(
      cause && excludes(e.causeNot, cause)
        ? { status: "fail", message: `"${rec.step}": ${cause}. ${rec.diagnosis?.summary ?? ""}`.trim() }
        : { status: "pass", message: `"${rec.step}": ${cause ?? "no diagnosis"}` },
    );
  }
  if (e.digitalSourceTypeKept) {
    const wanted = sourceTypes(ctx.original);
    if (wanted.length === 0) {
      checks.push({ status: "skipped", message: "the input declares no digital source type" });
    } else if (!v || !CREDENTIALED.has(v)) {
      checks.push({ status: "fail", message: `"${rec.step}" reads as ${v ?? "nothing"}, so the digital source type (${wanted.map(short).join(", ")}) is lost` });
    } else {
      const have = sourceTypes(rec.observation);
      const missing = wanted.filter((w) => !have.includes(w));
      if (missing.length === 0) {
        checks.push({ status: "pass", message: `"${rec.step}" still declares ${wanted.map(short).join(", ")} in its active manifest` });
      } else if (v === "re-signed" && keptInChain(rec, missing)) {
        checks.push({
          status: "pass",
          message: `"${rec.step}" keeps ${missing.map(short).join(", ")} only through its ingredient chain; tools that read just the active manifest will not see it`,
        });
      } else {
        checks.push({
          status: "fail",
          message: `"${rec.step}" no longer declares ${missing.map(short).join(", ")}${v === "re-signed" ? ", in its active manifest or its ingredient chain" : ""}`,
        });
      }
    }
  }
  const d = rec.disclosure?.class ?? "unknown";
  if (e.disclosure) {
    checks.push(
      e.disclosure.includes(d)
        ? { status: "pass", message: `"${rec.step}" can be disclosed as ${d}` }
        : { status: "fail", message: `"${rec.step}" can be disclosed as ${d} (${rec.disclosure?.reason ?? "no credential"}), expected ${e.disclosure.join(" or ")}` },
    );
  }
  if (e.disclosureKept) {
    const was = ctx.originalDisclosure?.class ?? "unknown";
    if (was === "unknown") checks.push({ status: "skipped", message: "the input allows no disclosure to keep" });
    else if (d === was) {
      checks.push({
        status: "pass",
        message: `"${rec.step}" still discloses ${d}${rec.disclosure?.basis === "ingredient-chain" ? ", but only through its ingredient chain" : ""}`,
      });
    } else checks.push({ status: "fail", message: `"${rec.step}" discloses ${d} where the input disclosed ${was}: ${rec.disclosure?.reason ?? "no credential"}` });
  }
  if (e.timestamp) {
    if (!v || !CREDENTIALED.has(v)) {
      checks.push({ status: "skipped", message: `"${rec.step}" reads as ${v ?? "nothing"}, so there is no valid credential whose timestamp could be checked` });
    } else {
      const ts = rec.observation?.verification.timestamp ?? "none";
      const what: Record<string, string> = {
        trusted: "a timestamp from a trusted time-stamp authority",
        untrusted: "a timestamp from an untrusted time-stamp authority, so it will read as untrusted once the signing certificate expires",
        invalid: "a timestamp that does not validate",
        unchecked: "a timestamp whose authority was not checked",
        none: "no timestamp, so it will read as untrusted once the signing certificate expires",
      };
      checks.push(
        e.timestamp.includes(ts)
          ? { status: "pass", message: `"${rec.step}" has ${what[ts]}` }
          : { status: "fail", message: `"${rec.step}" has ${what[ts]}; expected ${e.timestamp.join(" or ")}` },
      );
    }
  }
  if (e.lineage) {
    const l = rec.lineage?.lineage ?? "none";
    checks.push(
      e.lineage.includes(l)
        ? { status: "pass", message: `"${rec.step}" lineage ${l}` }
        : { status: "fail", message: `"${rec.step}" lineage ${l} (${rec.lineage?.reason ?? "no new manifest"}), expected ${e.lineage.join(" or ")}` },
    );
  }
  if (e.findable !== undefined) {
    const sb = rec.softBinding;
    if (!sb) checks.push({ status: "skipped", message: rec.softBindingSkipped ? `"${rec.step}": ${rec.softBindingSkipped}` : "the input's manifest has no ISCC soft binding" });
    else if (sb.imageNote === "undecodable" && !sb.matches)
      checks.push({ status: "skipped", message: `"${rec.step}" wrote an image this machine could not decode, so its fingerprint could not be compared (score ${Math.max(0, sb.score)} on bytes alone)` });
    else if (sb.contentNote === "undecodable" && !sb.matches)
      checks.push({ status: "skipped", message: `"${rec.step}" wrote audio or video this machine could not decode (it needs fpcalc and FFmpeg), so its fingerprint could not be compared (score ${Math.max(0, sb.score)} on bytes alone)` });
    else {
      const how = `scores ${sb.score} against the input's soft binding (threshold ${sb.threshold})`;
      checks.push(
        sb.matches === e.findable
          ? { status: "pass", message: `"${rec.step}" ${how}` }
          : { status: "fail", message: `"${rec.step}" ${how}, so a lookup by fingerprint ${sb.matches ? "would still" : "would not"} find the input's manifest` },
      );
    }
  }
  if (e.watermark) checks.push(checkWatermarkExpectation([e.watermark].flat(), rec, ctx));
  return checks;
}

function checkWatermarkExpectation(want: string[], rec: StepRecord, ctx: ExpectationContext): Check {
  const w = rec.watermark;
  if (!w) return { status: "skipped", message: "the input's manifest records no watermark" };
  if (w.error) return { status: "fail", message: `"${rec.step}": ${w.error}` };
  const orig = ctx.originalWatermark;
  // A step's result means little when the input itself does not decode to its recorded watermark.
  const note = orig && orig.status !== "kept" && !orig.error && orig.status !== "not-checked" ? ` (the input itself reads as ${orig.status})` : "";
  if (w.status === "not-checked" && !want.includes("not-checked")) return { status: "skipped", message: `"${rec.step}": watermark not checked, ${w.detail ?? "no decoder"}` };
  const conf = w.decoded?.confidence !== undefined ? `, confidence ${w.decoded.confidence}` : "";
  const what =
    w.status === "kept"
      ? `"${rec.step}" still decodes to the input's ${w.alg} watermark${conf}`
      : w.status === "lost"
        ? `"${rec.step}": no ${w.alg} watermark found; the input's manifest records ${w.expected}`
        : w.status === "changed"
          ? `"${rec.step}" decodes to ${w.decoded?.value} (${w.decoded?.alg}${conf}), not the input's ${w.expected}: another watermark, or a false positive`
          : `"${rec.step}": watermark not checked, ${w.detail ?? "no decoder"}`;
  return want.includes(w.status) ? { status: "pass", message: what + note } : { status: "fail", message: `${what}${note}; expected ${want.join(" or ")}` };
}

function combine(checks: Check[]): Check {
  const failed = checks.filter((c) => c.status === "fail");
  if (failed.length) return { status: "fail", message: failed.map((c) => c.message).join("; ") };
  const passed = checks.filter((c) => c.status === "pass");
  if (passed.length) return { status: "pass", message: passed.map((c) => c.message).join("; ") };
  return { status: "skipped", message: checks.map((c) => c.message).join("; ") || "nothing to check" };
}

export function evaluateExpectations(expectations: Expectation[], ctx: ExpectationContext): ExpectationResult[] {
  return expectations.map((e, i) => {
    const id = e.id ?? `expect-${i + 1}`;
    const description = describeExpectation(e);
    const appliesTo = e.for ?? DEFAULT_FOR;
    const result = (status: ExpectationResult["status"], at: string, message: string): ExpectationResult => ({
      id,
      description,
      status,
      at,
      message,
    });

    if (!appliesTo.includes(ctx.originalVerdict)) {
      return result("skipped", "original", `input reads as ${ctx.originalVerdict}; this check applies to ${appliesTo.join(", ")} inputs`);
    }
    const done = ctx.steps.filter((s) => !s.error);
    if (e.at === "final") {
      if (!ctx.finished) return result("fail", ctx.steps.at(-1)?.step ?? "original", "the pipeline did not finish, so the final output cannot be checked");
      const last = done.at(-1)!;
      const c = combine(checkStep(e, last, ctx));
      return result(c.status, last.step, c.message);
    }
    if (e.at === "each") {
      const per = done.map((s) => ({ s, c: combine(checkStep(e, s, ctx)) }));
      const firstFail = per.find((p) => p.c.status === "fail");
      if (firstFail) return result("fail", firstFail.s.step, firstFail.c.message);
      if (!ctx.finished) return result("fail", ctx.steps.at(-1)?.step ?? "original", "the pipeline did not finish");
      const c = combine(per.map((p) => p.c));
      return result(c.status, done.at(-1)?.step ?? "original", c.message);
    }
    const rec = done.find((s) => s.step === e.at);
    if (!rec) return result("fail", e.at, `step "${e.at}" did not run`);
    const c = combine(checkStep(e, rec, ctx));
    return result(c.status, rec.step, c.message);
  });
}

/**
 * Causes split off from the re-encode causes: the lossless kinds in 0.1 and the
 * video cuts in Round 10. Before that, both were reported as a re-encode, so a
 * config that rules out the re-encode cause also rules out its narrower kinds
 * and keeps catching them.
 */
const REFINES: Readonly<Record<string, string>> = {
  "carried-lossless": "carried-reencoded",
  "stripped-lossless": "stripped-and-reencoded",
  "carried-edited": "carried-reencoded",
  "stripped-and-edited": "stripped-and-reencoded",
};

function excludes(causeNot: readonly string[], cause: string): boolean {
  if (causeNot.includes(cause)) return true;
  const broader = REFINES[cause];
  return broader !== undefined && causeNot.includes(broader);
}
