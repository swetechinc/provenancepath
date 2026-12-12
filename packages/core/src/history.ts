import type { ManifestSummary, VerificationResult } from "./types.js";
import { shortSourceType } from "./disclosure.js";

/**
 * One manifest in an asset's credential history: who signed it, with what
 * tool, what it says was done, and how it relates to the manifest above it.
 * The history starts at the active manifest and follows ingredients that carry
 * their own manifest, so it shows where a credential came from: the camera or
 * AI model that made the original, and each edit or re-sign after it.
 */
export interface HistoryEntry {
  /** 0 for the active manifest, 1 for its ingredients' manifests, and so on. */
  depth: number;
  label: string;
  /** How this manifest's asset relates to the one above it (parentOf, componentOf, inputTo). Absent for the active manifest. */
  relationship?: string;
  /** The ingredient's title as the manifest above records it, or this manifest's own title. */
  title?: string;
  signer?: string;
  issuer?: string;
  /** Signing time, when the manifest has a timestamp. */
  time?: string;
  generator?: string;
  /** Actions, shortened: "c2pa.created [trainedAlgorithmicMedia]". */
  actions: string[];
  /** Failure codes the engine reported for this ingredient's manifest. */
  problems?: string[];
  /** The ingredient names a manifest that is not in the store, so the history stops here. */
  missing?: boolean;
}

/** Enough for any real file; a crafted store can't make the history unbounded. */
const MAX_ENTRIES = 64;
const MAX_DEPTH = 16;

function actionText(m: ManifestSummary): string[] {
  return m.actions.map((a) => `${a.action}${a.digitalSourceType ? ` [${shortSourceType(a.digitalSourceType)}]` : ""}`);
}

/**
 * The credential history of an asset, newest first, depth-first through
 * ingredients. Each manifest appears once, under the first ingredient that
 * names it.
 */
export function credentialHistory(v: VerificationResult): HistoryEntry[] {
  const active = v.activeManifest;
  if (!active) return [];
  const byLabel = new Map((v.manifests ?? []).map((m) => [m.label, m]));
  const out: HistoryEntry[] = [];
  const seen = new Set<string>();
  const visit = (m: ManifestSummary, depth: number, from?: { relationship?: string; title?: string; failures?: string[] }) => {
    seen.add(m.label);
    out.push({
      depth,
      label: m.label,
      ...(from?.relationship ? { relationship: from.relationship } : {}),
      ...((from?.title ?? m.title) ? { title: (from?.title ?? m.title)! } : {}),
      ...(m.signer?.commonName ? { signer: m.signer.commonName } : {}),
      ...(m.signer?.issuer ? { issuer: m.signer.issuer } : {}),
      ...(m.signer?.time ? { time: m.signer.time } : {}),
      ...(m.claimGenerator ? { generator: m.claimGenerator } : {}),
      actions: actionText(m),
      ...(from?.failures?.length ? { problems: from.failures } : {}),
    });
    if (depth >= MAX_DEPTH) return;
    for (const ing of m.ingredients) {
      if (out.length >= MAX_ENTRIES) return;
      const label = ing.activeManifest;
      if (!label || seen.has(label)) continue;
      const child = byLabel.get(label);
      if (!child) {
        seen.add(label);
        out.push({
          depth: depth + 1,
          label,
          ...(ing.relationship ? { relationship: ing.relationship } : {}),
          ...(ing.title ? { title: ing.title } : {}),
          actions: [],
          ...(ing.failures?.length ? { problems: ing.failures } : {}),
          missing: true,
        });
        continue;
      }
      visit(child, depth + 1, { ...(ing.relationship ? { relationship: ing.relationship } : {}), ...(ing.title ? { title: ing.title } : {}), ...(ing.failures ? { failures: ing.failures } : {}) });
    }
  };
  visit(active, 0);
  return out;
}

/** The history as indented lines, for a terminal or a plain-text report. */
export function formatHistory(entries: HistoryEntry[], indent = ""): string[] {
  const lines: string[] = [];
  // Titles and names come from the file, so a newline or terminal escape in one could fake a line.
  const clean = (t: string) => t.replace(/[\u0000-\u001f\u007f-\u009f\u2028\u2029]/g, " ");
  for (const raw of entries) {
    const e: HistoryEntry = {
      ...raw,
      label: clean(raw.label),
      actions: raw.actions.map(clean),
      ...(raw.relationship ? { relationship: clean(raw.relationship) } : {}),
      ...(raw.title ? { title: clean(raw.title) } : {}),
      ...(raw.signer ? { signer: clean(raw.signer) } : {}),
      ...(raw.time ? { time: clean(raw.time) } : {}),
      ...(raw.generator ? { generator: clean(raw.generator) } : {}),
      ...(raw.problems ? { problems: raw.problems.map(clean) } : {}),
    };
    const pad = indent + "  ".repeat(e.depth);
    const head = e.depth === 0 ? "" : `${e.relationship ?? "ingredient"}: `;
    const who = e.signer ? `signed by ${e.signer}` : e.missing ? "manifest not in this file" : "signer unknown";
    lines.push(`${pad}${head}${e.title ?? e.label} · ${who}${e.time ? ` · ${e.time}` : ""}`);
    if (e.generator) lines.push(`${pad}  made with ${e.generator}`);
    if (e.actions.length) lines.push(`${pad}  ${e.actions.join(", ")}`);
    if (e.problems?.length) lines.push(`${pad}  ! ${e.problems.join(", ")}`);
  }
  return lines;
}
