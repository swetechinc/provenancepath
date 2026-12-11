import type { Observation, Verdict, VerificationResult } from "./types.js";

export interface VerdictContext {
  /** Observations for earlier steps of the same pipeline, oldest first. */
  history?: VerificationResult[];
}

/**
 * Derive the one-word verdict for an asset.
 *
 * Rules, in order:
 * 1. The engine could not evaluate the asset -> unsupported.
 * 2. No credential: stripped if any earlier step had one, else missing.
 *    A missing credential says nothing about who or what made the content.
 * 3. Credential fails validation -> broken.
 * 4. Valid credential whose active manifest is new, and which lists an
 *    earlier step's active manifest as an ingredient -> re-signed.
 * 5. Valid and trusted -> verified; valid but not trusted -> untrusted.
 */
export function deriveVerdict(result: VerificationResult, ctx: VerdictContext = {}): Verdict {
  const history = ctx.history ?? [];
  if (result.unsupported) return "unsupported";
  if (result.presence === "none") {
    return history.some((h) => h.presence !== "none") ? "stripped" : "missing";
  }
  if (result.integrity === "invalid") return "broken";
  if (result.integrity !== "valid") return "unsupported";

  const earlierLabels = new Set(
    history.map((h) => h.activeManifest?.label).filter((l): l is string => typeof l === "string"),
  );
  const active = result.activeManifest;
  if (active && earlierLabels.size > 0 && !earlierLabels.has(active.label)) {
    const linked = active.ingredients.some((i) => i.activeManifest && earlierLabels.has(i.activeManifest));
    if (linked) return "re-signed";
  }
  return result.trust === "trusted" ? "verified" : "untrusted";
}

/** Convenience: verdicts for a whole pipeline run, in order. */
export function deriveVerdicts(observations: Observation[]): Verdict[] {
  return observations.map((o, i) =>
    deriveVerdict(o.verification, { history: observations.slice(0, i).map((p) => p.verification) }),
  );
}

/** Whether a verdict should fail a default "credential must survive" assertion. */
export function isCredentialLoss(v: Verdict): boolean {
  return v === "stripped" || v === "broken";
}
