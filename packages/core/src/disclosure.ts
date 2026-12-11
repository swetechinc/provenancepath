import type { Lineage, ManifestSummary, Observation, VerificationResult } from "./types.js";

/**
 * What a platform could truthfully say about how an asset was made, read from
 * its Content Credential. "unknown" is the honest answer whenever the
 * credential is absent or does not validate: a missing credential is never
 * evidence that content is human-made or camera-captured.
 */
export type DisclosureClass = "ai-generated" | "ai-modified" | "synthetic" | "captured" | "other" | "unknown";

export interface Disclosure {
  class: DisclosureClass;
  /**
   * Where the answer came from. "free-text" means no IPTC digital source type
   * was declared and only an action's description or software agent names AI:
   * a person can read it, but a platform looking for the machine-readable
   * label will not find one.
   */
  basis: "active-manifest" | "ingredient-chain" | "free-text" | "none";
  /** IPTC digital source type codes (short form) behind the answer. */
  sourceTypes: string[];
  /** Whether the signer chains to the active trust policy. A class from an untrusted signer is a claim, not a fact. */
  trusted: boolean;
  reason: string;
}

export const IPTC_DIGITAL_SOURCE_TYPE = "http://cv.iptc.org/newscodes/digitalsourcetype/";

const CLASS_OF: Record<string, DisclosureClass> = {
  trainedAlgorithmicMedia: "ai-generated",
  compositeWithTrainedAlgorithmicMedia: "ai-modified",
  algorithmicMedia: "synthetic",
  compositeSynthetic: "synthetic",
  virtualRecording: "synthetic",
  dataDrivenMedia: "synthetic",
  digitalCapture: "captured",
  computationalCapture: "captured",
  negativeFilm: "captured",
  positiveFilm: "captured",
  print: "captured",
  compositeCapture: "captured",
  screenCapture: "captured",
  digitalArt: "other",
  humanEdits: "other",
  minorHumanEdits: "other",
  algorithmicallyEnhanced: "other",
  composite: "other",
};

/** Most specific AI disclosure wins when one manifest declares several source types. */
const RANK: DisclosureClass[] = ["ai-generated", "ai-modified", "synthetic", "captured", "other", "unknown"];
const best = (classes: DisclosureClass[]): DisclosureClass => RANK.find((r) => classes.includes(r)) ?? "unknown";

export function shortSourceType(uri: string): string {
  return uri.startsWith(IPTC_DIGITAL_SOURCE_TYPE) ? uri.slice(IPTC_DIGITAL_SOURCE_TYPE.length) : uri;
}

export function classOfSourceType(uri: string): DisclosureClass {
  return CLASS_OF[shortSourceType(uri)] ?? "other";
}

function declared(m: ManifestSummary | undefined): string[] {
  return [...new Set((m?.actions ?? []).map((a) => a.digitalSourceType).filter((t): t is string => !!t).map(shortSourceType))];
}

/** Follow ingredients through the store until a manifest declares a source type. */
function fromChain(
  active: ManifestSummary,
  byLabel: Map<string, ManifestSummary>,
  seen: Set<string> = new Set([active.label]),
): { cls: DisclosureClass; types: string[] } | undefined {
  // `seen` is shared across the whole walk, so a cyclic or crafted ingredient graph cannot recurse forever.
  let parentResult: { cls: DisclosureClass; types: string[] } | undefined;
  const componentClasses: DisclosureClass[] = [];
  const componentTypes: string[] = [];
  for (const ing of active.ingredients) {
    const label = ing.activeManifest;
    if (!label || seen.has(label)) continue;
    const m = byLabel.get(label);
    if (!m) continue;
    seen.add(label);
    const own = declared(m);
    const r = own.length ? { cls: best(own.map(classOfSourceType)), types: own } : fromChain(m, byLabel, seen);
    if (!r) continue;
    if ((ing.relationship ?? "parentOf") === "parentOf") parentResult ??= r;
    else if (r.cls === "ai-generated" || r.cls === "ai-modified") {
      componentClasses.push("ai-modified");
      componentTypes.push(...r.types);
    }
  }
  if (parentResult && !componentClasses.length) return parentResult;
  if (componentClasses.length) {
    const cls = parentResult?.cls === "ai-generated" ? "ai-generated" : "ai-modified";
    return { cls, types: [...new Set([...(parentResult?.types ?? []), ...componentTypes])] };
  }
  return parentResult;
}

export function classifyDisclosure(v: VerificationResult): Disclosure {
  const trusted = v.trust === "trusted";
  if (v.unsupported) return { class: "unknown", basis: "none", sourceTypes: [], trusted: false, reason: "the asset could not be evaluated" };
  if (v.presence === "none") {
    return { class: "unknown", basis: "none", sourceTypes: [], trusted: false, reason: "no credential; that says nothing about how the content was made" };
  }
  if (v.integrity !== "valid") {
    return { class: "unknown", basis: "none", sourceTypes: [], trusted: false, reason: "the credential does not validate for this file, so its claims cannot be relied on" };
  }
  const active = v.activeManifest;
  if (!active) return { class: "unknown", basis: "none", sourceTypes: [], trusted, reason: "no active manifest" };
  const own = declared(active);
  if (own.length) {
    return { class: best(own.map(classOfSourceType)), basis: "active-manifest", sourceTypes: own, trusted, reason: "declared in the active manifest" };
  }
  const byLabel = new Map((v.manifests ?? []).map((m) => [m.label, m]));
  const chain = fromChain(active, byLabel);
  if (chain) {
    return {
      class: chain.cls,
      basis: "ingredient-chain",
      sourceTypes: chain.types,
      trusted,
      reason: "inherited from an ingredient; tools that read only the active manifest will not show it",
    };
  }
  const hint = freeTextAiHint([active, ...(v.manifests ?? [])]);
  if (hint) {
    return {
      class: hint.action === "c2pa.created" ? "ai-generated" : "ai-modified",
      basis: "free-text",
      sourceTypes: [],
      trusted,
      reason: `no IPTC digital source type is declared; only free text says ${JSON.stringify(hint.text)}, which tools that read the machine-readable label will miss`,
    };
  }
  return { class: "unknown", basis: "none", sourceTypes: [], trusted, reason: "the credential declares no digital source type" };
}

const AI_WORDS = /\b(ai[- ]generated|generated (by|with) ai|generative ai|artificial intelligence|dall[·.\- ]?e|midjourney|firefly|stable diffusion|imagen|gemini|image creator|sora)\b/i;

/** A description or software agent that names AI, for credentials that carry no IPTC source type. */
export function freeTextAiHint(manifests: Array<ManifestSummary | undefined>): { text: string; action: string } | undefined {
  for (const m of manifests) {
    for (const a of m?.actions ?? []) {
      if (a.action !== "c2pa.created" && a.action !== "c2pa.edited") continue;
      for (const text of [a.description, a.softwareAgent]) if (text && AI_WORDS.test(text)) return { text, action: a.action };
    }
  }
  return undefined;
}

export interface LineageCheck {
  lineage: Lineage;
  reason: string;
}

/**
 * Does the output's credential really descend from the input we hold?
 * A re-signed derivative embeds its parent's manifest; that copy must be
 * byte-identical to the manifest on the input, not just share its label.
 */
export function checkLineage(earlier: Observation | Observation[], next: Observation): LineageCheck {
  const list = Array.isArray(earlier) ? earlier : [earlier];
  const child = next.verification.activeManifest;
  const known = list.map((o) => o.verification.activeManifest?.label).filter((l): l is string => !!l);
  if (!child || known.includes(child.label)) return { lineage: "none", reason: "no new manifest that could descend from an earlier asset" };
  // The most recent earlier asset whose manifest the new one names as an ingredient.
  const prev = [...list].reverse().find((o) => {
    const l = o.verification.activeManifest?.label;
    return !!l && child.ingredients.some((i) => i.activeManifest === l);
  });
  if (!prev) return { lineage: "none", reason: "the new manifest lists no ingredient that is an earlier asset's manifest" };
  const parent = prev.verification.activeManifest!.label;
  const a = prev.carrier.c2pa.manifestSha256?.[parent];
  const b = next.carrier.c2pa.manifestSha256?.[parent];
  const from = `"${prev.step}"`;
  if (!a || !b) return { lineage: "unverified", reason: `the ingredient names the manifest of ${from}, but the manifest bytes could not be compared` };
  if (a !== b) return { lineage: "broken", reason: `the ingredient names the manifest of ${from}, but the copy embedded in the output differs from it` };
  return { lineage: "verified", reason: `the output embeds a byte-identical copy of the manifest of ${from} as an ingredient` };
}
