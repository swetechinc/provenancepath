/**
 * The data behind the badge: a small, plain summary of the Content Credential
 * a file carries, made from the output of `provenancepath inspect --json`.
 *
 * This module has no React and no runtime imports, so a server can make the
 * summary and send only it (a few hundred bytes of JSON) to the page, and a
 * page can read it in any framework. The wording the badge shows is here too
 * (describe, describeAi), so it can be tested, reused and translated without
 * React.
 */
import type { Disclosure, ManifestSummary, Verdict, VerificationResult } from "@provenancepath/core";

/**
 * What the credential says about this file, in one word:
 * - verified: signed, unchanged since signing, and the signer is on the trust list used.
 * - untrusted: signed and unchanged, but the signer is not on the trust list,
 *   no trust list was used, or the certificate has another problem such as revocation.
 * - changed: the file no longer matches its credential (edited, or rewritten harmlessly).
 * - expired: signed and unchanged, but the certificate has expired and no trusted
 *   timestamp shows it was signed while the certificate was valid.
 * - none: no credential was found. This says nothing about how the file was made.
 * - unchecked: a credential may exist but could not be checked here (a remote
 *   manifest that was not fetched, a format the engine can't read).
 */
export type CredentialState = "verified" | "untrusted" | "changed" | "expired" | "none" | "unchecked";

/** How the content was made, as the credential declares it. */
export type AiKind = "ai-generated" | "ai-modified" | "synthetic" | "captured" | "other" | "not-declared";

export interface AiDisclosure {
  kind: AiKind;
  /** IPTC digital source types behind it, short form (trainedAlgorithmicMedia). */
  sourceTypes: string[];
  /**
   * active: the latest manifest declares it. ingredient: it comes from an
   * earlier version of the file (such as an AI-made parent that was later
   * transcoded). free-text: no machine-readable source type, only an action's
   * description or software agent says so.
   */
  basis: "active" | "ingredient" | "free-text";
  /** With basis "ingredient": what the latest manifest itself declares, if anything. */
  latestDeclares?: string[];
  /** With basis "free-text": the text that says so. */
  freeText?: string;
  /** True only when the signer is on the trust list and the file is unchanged: otherwise this is the signer's unconfirmed claim. */
  confirmed: boolean;
  /** The file changed after signing: this is what the credential declared for the file as it was signed. */
  beforeChange?: boolean;
}

export interface SummaryAction {
  /** The C2PA action, such as c2pa.created or c2pa.resized. */
  action: string;
  sourceType?: string;
  softwareAgent?: string;
  description?: string;
}

/** One manifest in the credential's history, newest first. */
export interface SummaryStep {
  /** 0 for the latest manifest, 1 for an ingredient's manifest, and so on. */
  depth: number;
  /** How it relates to the step above: parentOf, componentOf or inputTo. */
  relationship?: string;
  title?: string;
  signer?: string;
  issuer?: string;
  /** When it was signed (ISO 8601), when the manifest has a timestamp. */
  time?: string;
  /** The app or device that made the claim (claim generator). */
  app?: string;
  actions: SummaryAction[];
  /** Validation problems reported for this ingredient's credential (C2PA codes). */
  problems?: string[];
  /** An ingredient names this manifest but it is not in the file, so the history stops here. */
  missing?: boolean;
}

export interface SummaryIngredient {
  title?: string;
  relationship?: string;
  /** Whether the ingredient carried a credential of its own. */
  hasCredential: boolean;
  problems?: string[];
}

export interface CredentialSummary {
  /** The summary format's version. */
  version: 1;
  state: CredentialState;
  /**
   * The trust axis, for state "untrusted": "untrusted" when the signer is not
   * on the trust list or the certificate has a problem, "unknown" when no
   * trust list was used.
   */
  signerTrust?: "trusted" | "untrusted" | "unknown";
  /** Certificate problems (expired, revoked, ...), as ProvenancePath names them. */
  certificateProblems?: string[];
  /** For state "unchecked": why it was not checked. */
  uncheckedReason?: "remote-not-fetched" | "unsupported" | "error";
  /** Media format, such as jpeg or mp4. */
  format?: string;
  /** The title the credential gives the file. */
  title?: string;
  signer?: { name?: string; issuer?: string };
  /** When it was signed (ISO 8601), when the credential has a timestamp. */
  issued?: string;
  /** The timestamp's authority: trusted, untrusted, invalid or unchecked. */
  timestamp?: "trusted" | "untrusted" | "invalid" | "unchecked";
  /** The app or device that made the latest claim. */
  app?: string;
  /** Absent when there is no credential to read it from. */
  ai?: AiDisclosure;
  /** What the latest manifest says was done. */
  actions: SummaryAction[];
  /** Every manifest, newest first, following ingredients. */
  history: SummaryStep[];
  /** The latest manifest's ingredients. */
  ingredients: SummaryIngredient[];
  /** Plain-language notes: certificate problems, ingredients that failed, a history that stops. */
  warnings: string[];
}

/** One entry of `provenancepath inspect --json` (the output is an array of these). */
export interface InspectEntry {
  verdict?: Verdict;
  disclosure?: Disclosure;
  verification?: VerificationResult;
  /** A URL that could not be read. */
  error?: string;
  [key: string]: unknown;
}

const MAX_TEXT = 200;
const MAX_STEPS = 32;
const MAX_ITEMS = 32;
const IPTC = "http://cv.iptc.org/newscodes/digitalsourcetype/";

/** Text from the file goes on a page: keep it short and printable. */
function clean(s: string | undefined): string | undefined {
  if (typeof s !== "string") return undefined;
  const t = s.replace(/[\u0000-\u001f\u007f-\u009f\u2028\u2029]/g, " ").trim();
  if (!t) return undefined;
  return t.length > MAX_TEXT ? `${t.slice(0, MAX_TEXT - 1)}…` : t;
}

const short = (uri: string) => (uri.startsWith(IPTC) ? uri.slice(IPTC.length) : uri);

/** How each IPTC digital source type reads, and how much it says about AI. */
/** A table lookup that only finds the table's own keys: manifest text such as "constructor" or "__proto__" finds nothing. */
function own<T>(table: Record<string, T>, key: string | undefined): T | undefined {
  return key !== undefined && Object.hasOwn(table, key) ? table[key] : undefined;
}

const SOURCE_TYPES: Record<string, { label: string; kind: Exclude<AiKind, "not-declared"> }> = {
  trainedAlgorithmicMedia: { label: "Generated by AI", kind: "ai-generated" },
  compositeWithTrainedAlgorithmicMedia: { label: "Includes AI-generated elements", kind: "ai-modified" },
  algorithmicMedia: { label: "Generated by software without AI training data", kind: "synthetic" },
  compositeSynthetic: { label: "A composite of computer-generated elements", kind: "synthetic" },
  virtualRecording: { label: "A recording of a virtual scene", kind: "synthetic" },
  dataDrivenMedia: { label: "Generated from data", kind: "synthetic" },
  digitalCapture: { label: "Captured with a digital camera or recorder", kind: "captured" },
  computationalCapture: { label: "Captured with computational processing", kind: "captured" },
  negativeFilm: { label: "Scanned from negative film", kind: "captured" },
  positiveFilm: { label: "Scanned from positive film", kind: "captured" },
  print: { label: "Scanned from a print", kind: "captured" },
  compositeCapture: { label: "A composite of captured elements", kind: "captured" },
  screenCapture: { label: "A screen capture", kind: "captured" },
  digitalArt: { label: "Digital art made by a person", kind: "other" },
  humanEdits: { label: "Edited by a person", kind: "other" },
  minorHumanEdits: { label: "Minor edits by a person", kind: "other" },
  algorithmicallyEnhanced: { label: "Enhanced by software", kind: "other" },
  composite: { label: "A composite of several elements", kind: "other" },
};

/** The plain-language label of an IPTC digital source type (short or full form). */
export function sourceTypeLabel(type: string): string {
  return own(SOURCE_TYPES, short(type))?.label ?? short(type);
}

const RANK: AiKind[] = ["ai-generated", "ai-modified", "synthetic", "captured", "other", "not-declared"];
const AI_KINDS: AiKind[] = ["ai-generated", "ai-modified", "synthetic"];
const kindOf = (types: string[]): AiKind => RANK.find((k) => types.some((t) => (own(SOURCE_TYPES, t)?.kind ?? "other") === k)) ?? "not-declared";

const ACTIONS: Record<string, string> = {
  "c2pa.created": "Created",
  "c2pa.opened": "Opened",
  "c2pa.placed": "Added content",
  "c2pa.edited": "Edited",
  "c2pa.edited.metadata": "Edited its metadata",
  "c2pa.resized": "Resized",
  "c2pa.cropped": "Cropped",
  "c2pa.orientation": "Rotated or flipped",
  "c2pa.color_adjustments": "Adjusted colors",
  "c2pa.filtered": "Applied a filter",
  "c2pa.drawing": "Drew on it",
  "c2pa.converted": "Converted to another format",
  "c2pa.transcoded": "Re-encoded",
  "c2pa.repackaged": "Repackaged",
  "c2pa.published": "Published",
  "c2pa.removed": "Removed content",
  "c2pa.redacted": "Redacted content",
  "c2pa.translated": "Translated",
  "c2pa.watermarked": "Watermarked",
  "c2pa.watermarked.bound": "Watermarked",
  "c2pa.watermarked.unbound": "Watermarked",
  "c2pa.unknown": "Changed in an unrecorded way",
};

/** The plain-language label of a C2PA action. */
export function actionLabel(action: string): string {
  const known = own(ACTIONS, action);
  if (known) return known;
  const name = action.replace(/^c2pa\./, "").replace(/[._-]+/g, " ").trim();
  return name ? name[0]!.toUpperCase() + name.slice(1) : action;
}

const RELATIONSHIPS: Record<string, string> = { parentOf: "Earlier version", componentOf: "Part of it", inputTo: "Used as input" };

/** How an ingredient relates to the file, in plain words. */
export function relationshipLabel(relationship: string | undefined): string {
  return own(RELATIONSHIPS, relationship) ?? "Ingredient";
}

const CODES: Record<string, string> = {
  "signingCredential.untrusted": "its signer was not on the trust list",
  "signingCredential.expired": "its certificate had expired",
  "signingCredential.revoked": "its certificate was revoked",
  "signingCredential.ocsp.revoked": "its certificate was revoked",
  "assertion.dataHash.mismatch": "it was changed after signing",
  "assertion.bmffHash.mismatch": "it was changed after signing",
  "assertion.boxesHash.mismatch": "it was changed after signing",
  "assertion.hashedURI.mismatch": "its credential was altered",
  "claimSignature.mismatch": "its signature does not match",
};

function plainCodes(codes: string[]): string {
  return [...new Set(codes.map((c) => own(CODES, c) ?? c))].join("; ");
}

const CERTIFICATE: Record<string, string> = {
  expired: "The signing certificate has expired.",
  revoked: "The signing certificate has been revoked.",
  "signed outside the certificate's validity": "It was signed while its certificate was not valid.",
  "certificate not valid for C2PA signing": "The signing certificate is not valid for Content Credentials.",
  "timestamp authority not trusted": "Its timestamp comes from an authority that is not on the trust list.",
  "timestamp outside its validity": "Its timestamp falls outside the timestamp certificate's validity.",
  "deprecated signing algorithm": "It was signed with an outdated algorithm.",
};

function actionsOf(m: ManifestSummary | undefined): SummaryAction[] {
  return (m?.actions ?? []).slice(0, MAX_ITEMS).map((a) => ({
    action: clean(a.action) ?? "unknown",
    ...(a.digitalSourceType ? { sourceType: clean(short(a.digitalSourceType))! } : {}),
    ...(clean(a.softwareAgent) ? { softwareAgent: clean(a.softwareAgent)! } : {}),
    ...(clean(a.description) ? { description: clean(a.description)! } : {}),
  }));
}

/** Every manifest from the latest back through ingredients that carry their own, depth first, each once. */
function historyOf(v: VerificationResult): SummaryStep[] {
  const active = v.activeManifest;
  if (!active) return [];
  const byLabel = new Map((v.manifests ?? []).map((m) => [m.label, m]));
  const out: SummaryStep[] = [];
  const seen = new Set<string>();
  const visit = (m: ManifestSummary, depth: number, from?: { relationship?: string; title?: string; failures?: string[] }) => {
    seen.add(m.label);
    const title = clean(from?.title ?? m.title);
    out.push({
      depth,
      ...(from?.relationship ? { relationship: clean(from.relationship)! } : {}),
      ...(title ? { title } : {}),
      ...(clean(m.signer?.commonName) ? { signer: clean(m.signer?.commonName)! } : {}),
      ...(clean(m.signer?.issuer) ? { issuer: clean(m.signer?.issuer)! } : {}),
      ...(clean(m.signer?.time) ? { time: clean(m.signer?.time)! } : {}),
      ...(clean(m.claimGenerator) ? { app: clean(m.claimGenerator)! } : {}),
      actions: actionsOf(m),
      ...(from?.failures?.length ? { problems: from.failures.map((f) => clean(f)!).filter(Boolean) } : {}),
    });
    for (const ing of m.ingredients) {
      if (out.length >= MAX_STEPS || depth >= 16) return;
      const label = ing.activeManifest;
      if (!label || seen.has(label)) continue;
      const child = byLabel.get(label);
      const via = { ...(ing.relationship ? { relationship: ing.relationship } : {}), ...(ing.title ? { title: ing.title } : {}), ...(ing.failures ? { failures: ing.failures } : {}) };
      if (child) {
        visit(child, depth + 1, via);
        continue;
      }
      seen.add(label);
      const t = clean(ing.title);
      out.push({
        depth: depth + 1,
        ...(ing.relationship ? { relationship: clean(ing.relationship)! } : {}),
        ...(t ? { title: t } : {}),
        actions: [],
        ...(ing.failures?.length ? { problems: ing.failures.map((f) => clean(f)!).filter(Boolean) } : {}),
        missing: true,
      });
    }
  };
  visit(active, 0);
  return out;
}

const typesOf = (step: SummaryStep) => [...new Set(step.actions.map((a) => a.sourceType).filter((t): t is string => !!t))];

/**
 * What the credential declares, read from the history alone: the latest
 * manifest's own source types, unless an earlier version (a parent or a
 * component) declares something more AI-made, which an edit on top doesn't
 * undo. Used when inspect gave no disclosure (a changed file, or input made
 * without inspect).
 */
function declaredFromHistory(history: SummaryStep[]): Omit<AiDisclosure, "confirmed"> {
  const [latest, ...earlier] = history;
  const own = latest ? typesOf(latest) : [];
  const ownKind = kindOf(own);
  let best: { kind: AiKind; types: string[] } | undefined;
  for (const step of earlier) {
    const types = typesOf(step);
    let kind = kindOf(types);
    if (!AI_KINDS.includes(kind)) continue;
    // An AI-made component makes the whole partly AI-made, not AI-generated.
    if (step.relationship && step.relationship !== "parentOf" && kind === "ai-generated") kind = "ai-modified";
    if (!best || RANK.indexOf(kind) < RANK.indexOf(best.kind)) best = { kind, types };
  }
  if (best && RANK.indexOf(best.kind) < RANK.indexOf(ownKind)) {
    return { kind: best.kind, sourceTypes: [...new Set([...best.types, ...own])], basis: "ingredient", ...(own.length ? { latestDeclares: own } : {}) };
  }
  return { kind: ownKind, sourceTypes: own, basis: "active" };
}

function fromDisclosure(d: Disclosure, history: SummaryStep[]): Omit<AiDisclosure, "confirmed"> {
  const sourceTypes = d.sourceTypes.map((t) => clean(short(t))!).filter(Boolean);
  const kind: AiKind = d.class === "unknown" ? "not-declared" : d.class;
  if (d.basis === "free-text") {
    // The reason quotes the text as JSON: only free text says "AI Generated Image", ...
    const quoted = /free text says ("(?:[^"\\]|\\.)*")/.exec(d.reason)?.[1];
    let text: string | undefined;
    try {
      text = quoted ? (JSON.parse(quoted) as string) : undefined;
    } catch {
      text = undefined;
    }
    text ??= history.flatMap((s) => s.actions).find((a) => a.description)?.description;
    return { kind, sourceTypes, basis: "free-text", ...(clean(text) ? { freeText: clean(text)! } : {}) };
  }
  if (d.basis === "ingredient-chain") {
    const own = history[0] ? typesOf(history[0]) : [];
    return { kind, sourceTypes, basis: "ingredient", ...(own.length ? { latestDeclares: own } : {}) };
  }
  return { kind, sourceTypes, basis: "active" };
}

/**
 * Make a CredentialSummary from one entry of `provenancepath inspect --json`
 * (or an array holding exactly one). The entry's `disclosure` is used for the
 * AI label when present, as inspect computes it with every rule ProvenancePath
 * knows; without it, the label is read from the declared source types.
 *
 * The summary leaves out the file's path, hashes and byte layout, so it can go
 * to a page as is.
 */
export function toSummary(input: InspectEntry | InspectEntry[]): CredentialSummary {
  const entry = Array.isArray(input) ? input : [input];
  if (entry.length !== 1) throw new TypeError(`toSummary takes one inspect result, got ${entry.length}; map over the array instead`);
  const r = entry[0]!;
  const v = r.verification;
  const base = { version: 1 as const, actions: [], history: [], ingredients: [], warnings: [] as string[] };
  if (!v) return { ...base, state: "unchecked", uncheckedReason: "error" };

  const history = historyOf(v);
  const active = v.activeManifest;
  const latest = history[0];
  const certificateProblems = [...new Set((v.credentialProblems ?? []).map((p) => clean(p)!).filter(Boolean))];
  const details = {
    ...(v.format && v.format !== "unknown" ? { format: v.format } : {}),
    ...(clean(active?.title) ? { title: clean(active?.title)! } : {}),
    ...(latest?.signer || latest?.issuer ? { signer: { ...(latest.signer ? { name: latest.signer } : {}), ...(latest.issuer ? { issuer: latest.issuer } : {}) } } : {}),
    ...(latest?.time ? { issued: latest.time } : {}),
    ...(v.timestamp ? { timestamp: v.timestamp } : {}),
    ...(latest?.app ? { app: latest.app } : {}),
    ...(certificateProblems.length ? { certificateProblems } : {}),
    actions: latest?.actions ?? [],
    history,
    ingredients: (active?.ingredients ?? []).slice(0, MAX_ITEMS).map((i) => {
      const title = clean(i.title);
      const problems = (i.failures ?? []).map((f) => clean(f)!).filter(Boolean);
      return {
        ...(title ? { title } : {}),
        ...(i.relationship ? { relationship: clean(i.relationship)! } : {}),
        hasCredential: !!i.activeManifest,
        ...(problems.length ? { problems } : {}),
      };
    }),
  };

  // A file that could not be read is not a file without a credential.
  if (v.presence === "none" && !v.unsupported && !v.error) return { ...base, ...details, state: "none" };
  if (v.unsupported || v.integrity === "not-applicable" || (v.presence === "none" && v.error)) {
    const reason = v.presence === "remote" && v.remote?.status !== "verified" ? "remote-not-fetched" : v.unsupported ? "unsupported" : "error";
    return { ...base, ...details, state: "unchecked", uncheckedReason: reason };
  }

  let state: CredentialState;
  let signerTrust: CredentialSummary["signerTrust"];
  if (v.integrity === "invalid") state = "changed";
  else if (certificateProblems.includes("revoked")) {
    state = "untrusted";
    signerTrust = "untrusted";
  } else if (certificateProblems.includes("expired") && v.timestamp !== "trusted") state = "expired";
  else if (v.trust === "trusted") {
    state = "verified";
    signerTrust = "trusted";
  } else {
    state = "untrusted";
    signerTrust = v.trust === "unknown" ? "unknown" : "untrusted";
  }

  const confirmed = state === "verified";
  const declared = state !== "changed" && r.disclosure && r.disclosure.class !== "unknown" ? fromDisclosure(r.disclosure, history) : declaredFromHistory(history);
  // A store too damaged to read any manifest says nothing about AI either way.
  const unreadable = state === "changed" && !!v.error && !latest;
  const ai: AiDisclosure = { ...declared, confirmed, ...(state === "changed" ? { beforeChange: true } : {}) };

  const warnings: string[] = [];
  for (const p of certificateProblems) {
    if (p === "revoked" && state === "untrusted") continue;
    if (p === "expired" && state === "expired") continue;
    warnings.push(own(CERTIFICATE, p) ?? `Certificate problem: ${p}.`);
  }
  if (v.timestamp === "invalid") warnings.push("Its timestamp does not check out.");
  if (state === "changed" && v.error) warnings.push("The credential is damaged and could not be read in full.");
  for (const step of history.slice(1)) {
    const name = step.title ? `"${step.title}"` : "An earlier version";
    if (step.missing) warnings.push(`The history stops at ${name}: that earlier credential is not included in this file.`);
    else if (step.problems?.length) warnings.push(`${name} (${relationshipLabel(step.relationship).toLowerCase()}): when it was added, ${plainCodes(step.problems)}.`);
  }

  return { ...base, ...details, state, ...(signerTrust ? { signerTrust } : {}), ...(unreadable ? {} : { ai }), warnings };
}

/* ------------------------------------------------------------------------ */
/* Wording. Never "authentic", "real", "verified human" or "safe": a        */
/* credential says who signed a file and what they declared, nothing more.  */
/* ------------------------------------------------------------------------ */

export interface StateText {
  /** The badge's own words, after "Content Credentials" (empty for verified, which needs none). */
  badge: string;
  /** The badge's whole accessible label. */
  label: string;
  headline: string;
  detail: string;
}

const NOT_HOW_MADE = "This doesn't say how it was made.";

/** What the badge and the panel say about the credential's state. */
export function describe(s: CredentialSummary): StateText {
  const who = s.signer?.name ?? "The signer";
  switch (s.state) {
    case "verified":
      return {
        badge: "",
        label: "Content Credentials",
        headline: "Signed, and the signer is on the trust list",
        detail: `${who} signed this file, and it hasn't changed since. The signer's certificate is on the trust list this site checks against. A credential records who signed a file and what they declared; it can't show that what they declared is true.`,
      };
    case "untrusted":
      if (s.certificateProblems?.includes("revoked"))
        return {
          badge: "revoked certificate",
          label: "Content Credentials: revoked certificate",
          headline: "Signed with a revoked certificate",
          detail: "The certificate this file was signed with has been revoked, so the credential can't be relied on. The details below are the signer's own unconfirmed claims.",
        };
      if (s.signerTrust === "unknown")
        return {
          badge: "signer not checked",
          label: "Content Credentials: signer not checked",
          headline: "Signed, but the signer wasn't checked",
          detail: "The file hasn't changed since it was signed, but the signer wasn't checked against a trust list. Anyone can sign a file, so the name and details below are unconfirmed claims.",
        };
      return {
        badge: "unknown signer",
        label: "Content Credentials: unknown signer",
        headline: "Signed by a signer that isn't on the trust list",
        detail: `The file hasn't changed since it was signed, but the signer isn't on the trust list this site checks against${s.certificateProblems?.length ? ", or its certificate has a problem" : ""}. Anyone can sign a file, so the name and details below are unconfirmed claims.`,
      };
    case "changed":
      return {
        badge: "changed after signing",
        label: "Content Credentials: changed after signing",
        headline: "Changed after signing",
        detail:
          "This file no longer matches its Content Credential. Its content may have been edited, but a harmless rewrite causes this too, such as a service re-saving the file or rewriting its metadata. Either way, the details below describe the file as it was signed and can't be relied on for this copy.",
      };
    case "expired":
      return {
        badge: "certificate expired",
        label: "Content Credentials: certificate expired",
        headline: "Signed with a certificate that has expired",
        detail:
          "The file hasn't changed since it was signed, but the signing certificate has expired and there is no trusted timestamp showing it was signed while the certificate was valid. So the signature can't be confirmed, and the details below are unconfirmed claims.",
      };
    case "none":
      return {
        badge: "",
        label: "No Content Credentials",
        headline: "No Content Credentials found",
        detail: `No Content Credentials found. ${NOT_HOW_MADE} Many sites and apps remove credentials when they resize or re-save a file.`,
      };
    case "unchecked":
      return {
        badge: "not checked",
        label: "Content Credentials: not checked",
        headline: "Content Credentials couldn't be checked",
        detail:
          s.uncheckedReason === "remote-not-fetched"
            ? `This file points to a credential stored elsewhere, which wasn't fetched and checked. ${NOT_HOW_MADE}`
            : s.uncheckedReason === "unsupported"
              ? `This kind of file couldn't be checked for Content Credentials. ${NOT_HOW_MADE}`
              : `The file's Content Credentials couldn't be read. ${NOT_HOW_MADE}`,
      };
  }
}

export interface AiText {
  label: string;
  /** The declared source types in plain words. */
  detail?: string;
  /** Where the label comes from and how far to rely on it. */
  notes: string[];
}

const AI_LABEL: Record<AiKind, string> = {
  "ai-generated": "Made with AI",
  "ai-modified": "Made partly with AI",
  synthetic: "Computer-generated",
  captured: "Captured",
  other: "Declared",
  "not-declared": "Not declared",
};

/** What the panel says about how the content was made. Undefined when there is no credential to read it from. */
export function describeAi(s: CredentialSummary): AiText | undefined {
  const ai = s.ai;
  if (!ai) return undefined;
  const notes: string[] = [];
  const labels = ai.sourceTypes.map(sourceTypeLabel);
  let label = AI_LABEL[ai.kind];
  if (ai.kind === "other") label = labels[0] ?? "Declared";
  if (ai.kind === "not-declared") {
    notes.push(ai.beforeChange ? "The credential didn't say whether AI was used." : "The credential doesn't say whether AI was used.");
    return { label, notes };
  }
  if (ai.kind === "ai-modified" && ai.basis === "free-text") label = "Edited with AI";
  if (ai.basis === "ingredient") {
    const latest = ai.latestDeclares?.length ? ` The latest change declares only "${ai.latestDeclares.map(sourceTypeLabel).join(", ")}",` : " The latest change declares nothing about it,";
    notes.push(`This comes from an earlier version of the file (an ingredient).${latest} so tools that read only the latest step may not show it.`);
  }
  if (ai.basis === "free-text")
    notes.push(`Only the credential's description says so${ai.freeText ? ` ("${ai.freeText}")` : ""}, not the standard machine-readable field, so other tools may not show it.`);
  if (ai.beforeChange) notes.push("This is what the credential declared before the file changed. It can't be relied on for this copy.");
  else if (!ai.confirmed) notes.push("The signer isn't confirmed, so this is their own claim.");
  else notes.push("Declared by the signer.");
  return { label, ...(labels.length ? { detail: labels.join("; ") } : {}), notes };
}

/** A date the same on the server and in every browser: 2026-02-10 19:19 UTC. */
export function formatDate(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return `${d.toISOString().slice(0, 10)} ${d.toISOString().slice(11, 16)} UTC`;
}
