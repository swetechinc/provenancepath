import type { Cause, Diagnosis, Disclosure, EngineInfo, LineageCheck, MediaFormat, Observation, SoftBindingCheck, Verdict, WatermarkCheck } from "@provenancepath/core";

/** Where the trust policy for a run came from. Reports always say, because "verified" means nothing without it. */
export type TrustSource =
  | { kind: "config"; anchors?: string[]; allowedList?: string[]; timestampAnchors?: string[]; fixtureAnchors?: string }
  | { kind: "fixtures-test-ca"; anchors: string }
  | { kind: "none" };

export interface StepRecord {
  step: string;
  adapter: string;
  durationMs: number;
  details?: Record<string, string | number>;
  observation?: Observation;
  verdict?: Verdict;
  diagnosis?: Diagnosis;
  /** What the output's credential lets a platform say about how it was made. */
  disclosure?: Disclosure;
  /** Whether a new manifest really descends from the input's. Present when the step created a manifest. */
  lineage?: LineageCheck;
  /**
   * When the input's manifest carries an ISCC soft binding: whether this
   * step's output still matches it, so a lookup by fingerprint would find the
   * input's manifest even if the output lost its own.
   */
  softBinding?: SoftBindingCheck;
  /** Why no soft binding score was computed for this step, when the input has one. */
  softBindingSkipped?: string;
  /**
   * When the pipeline checks watermarks and the input's manifest records one:
   * what the watermark decoder read from this step's output.
   */
  watermark?: WatermarkCheck;
  /** Path of the step's output when artifacts are kept. */
  artifact?: string;
  error?: string;
}

export interface ExpectationResult {
  id: string;
  description: string;
  status: "pass" | "fail" | "skipped";
  /** The step the result is about ("original" when skipped before any step). */
  at: string;
  message: string;
}

export interface CaseResult {
  /** "<pipeline>/<input id>" */
  id: string;
  pipeline: string;
  input: { id: string; path: string; format: MediaFormat; fixtureCase?: string; expectedVerdict?: Verdict };
  original?: { verdict: Verdict; observation: Observation; disclosure: Disclosure; watermark?: WatermarkCheck };
  steps: StepRecord[];
  finalVerdict?: Verdict;
  /** The first step whose diagnosis is an error: where the credential was lost or broken. */
  firstBreak?: { step: string; cause: Cause; summary: string; remediation?: string; repairedAt?: string };
  expectations: ExpectationResult[];
  status: "pass" | "fail" | "error";
  error?: string;
  warnings?: string[];
  durationMs: number;
}

export interface RunReport {
  schema: "provenancepath.report/v1";
  tool: { name: string; version: string };
  engine: EngineInfo;
  startedAt: string;
  finishedAt: string;
  durationMs: number;
  config?: string;
  trust: TrustSource;
  pipelines: Array<{ name: string; steps: Array<{ name: string; use: string }> }>;
  cases: CaseResult[];
  /** Present when the run was compared with a baseline. */
  baseline?: import("./baseline.js").BaselineComparison & { path: string };
  summary: {
    total: number;
    passed: number;
    failed: number;
    errored: number;
    expectationsFailed: number;
    byFinalVerdict: Record<string, number>;
    byBreakCause: Record<string, number>;
  };
}
