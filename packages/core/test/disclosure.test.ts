import { describe, expect, it } from "vitest";
import { checkLineage, classifyDisclosure, IPTC_DIGITAL_SOURCE_TYPE, type ManifestSummary, type Observation, type VerificationResult } from "@provenancepath/core";

const DST = (code: string) => IPTC_DIGITAL_SOURCE_TYPE + code;

function manifest(label: string, opts: { dst?: string[]; ingredients?: { label: string; rel?: string }[] } = {}): ManifestSummary {
  return {
    label,
    actions: (opts.dst ?? []).map((d) => ({ action: "c2pa.created", digitalSourceType: DST(d) })),
    ingredients: (opts.ingredients ?? []).map((i) => ({ title: i.label, activeManifest: i.label, relationship: i.rel ?? "parentOf" })),
  } as ManifestSummary;
}

function verification(active: ManifestSummary | undefined, others: ManifestSummary[] = [], over: Partial<VerificationResult> = {}): VerificationResult {
  const all = active ? [...others, active] : others;
  return {
    engine: { name: "test", version: "0" },
    format: "jpeg",
    assetSha256: "x",
    presence: active ? "embedded" : "none",
    integrity: active ? "valid" : "not-applicable",
    trust: "trusted",
    ...(active ? { activeManifest: active } : {}),
    manifestLabels: all.map((m) => m.label),
    manifests: all,
    codes: { success: [], informational: [], failure: [] },
    ...over,
  } as VerificationResult;
}

describe("classifyDisclosure", () => {
  it("reads the active manifest, and the most specific AI class wins", () => {
    expect(classifyDisclosure(verification(manifest("a", { dst: ["trainedAlgorithmicMedia"] })))).toMatchObject({ class: "ai-generated", basis: "active-manifest", trusted: true });
    expect(classifyDisclosure(verification(manifest("a", { dst: ["digitalCapture", "compositeWithTrainedAlgorithmicMedia"] }))).class).toBe("ai-modified");
    expect(classifyDisclosure(verification(manifest("a", { dst: ["digitalCapture"] }))).class).toBe("captured");
    expect(classifyDisclosure(verification(manifest("a", { dst: ["someFutureCode"] }))).class).toBe("other");
  });

  it("never reads a missing or broken credential as human-made", () => {
    const none = classifyDisclosure(verification(undefined));
    expect(none).toMatchObject({ class: "unknown", basis: "none" });
    expect(none.reason).toMatch(/says nothing about how the content was made/);
    const broken = classifyDisclosure(verification(manifest("a", { dst: ["digitalCapture"] }), [], { integrity: "invalid" }));
    expect(broken.class).toBe("unknown");
    expect(classifyDisclosure(verification(manifest("a"))).reason).toMatch(/declares no digital source type/);
  });

  it("inherits through parent ingredients and marks an AI component as ai-modified", () => {
    const gen = manifest("gen", { dst: ["trainedAlgorithmicMedia"] });
    const photo = manifest("photo", { dst: ["digitalCapture"] });
    const edit = manifest("edit", { ingredients: [{ label: "gen" }] });
    expect(classifyDisclosure(verification(edit, [gen]))).toMatchObject({ class: "ai-generated", basis: "ingredient-chain", sourceTypes: ["trainedAlgorithmicMedia"] });
    const composite = manifest("comp", { ingredients: [{ label: "photo" }, { label: "gen", rel: "componentOf" }] });
    expect(classifyDisclosure(verification(composite, [photo, gen])).class).toBe("ai-modified");
    // Two hops, and a cycle does not loop forever.
    const loopA = manifest("la", { ingredients: [{ label: "lb" }] });
    const loopB = manifest("lb", { ingredients: [{ label: "la" }] });
    expect(classifyDisclosure(verification(manifest("top", { ingredients: [{ label: "edit" }] }), [gen, edit])).class).toBe("ai-generated");
    expect(classifyDisclosure(verification(loopA, [loopB])).class).toBe("unknown");
  });

  it("flags an untrusted signer", () => {
    expect(classifyDisclosure(verification(manifest("a", { dst: ["trainedAlgorithmicMedia"] }), [], { trust: "untrusted" })).trusted).toBe(false);
  });
});

describe("checkLineage", () => {
  const obs = (step: string, v: VerificationResult, sha: Record<string, string> = {}): Observation =>
    ({ step, verification: v, carrier: { c2pa: { manifestSha256: sha } } }) as unknown as Observation;
  const parent = manifest("p", { dst: ["digitalCapture"] });
  const child = manifest("c", { ingredients: [{ label: "p" }] });
  const original = obs("original", verification(parent), { p: "aaa" });

  it("verifies a byte-identical embedded parent", () => {
    expect(checkLineage(original, obs("resign", verification(child, [parent]), { p: "aaa", c: "ccc" })).lineage).toBe("verified");
  });

  it("finds the parent among all earlier steps, not only the previous one", () => {
    const stripped = obs("cdn", verification(undefined));
    expect(checkLineage([original, stripped], obs("resign", verification(child, [parent]), { p: "aaa" })).lineage).toBe("verified");
  });

  it("is broken when the embedded copy differs, unverified when it cannot be compared", () => {
    const r = checkLineage(original, obs("resign", verification(child, [parent]), { p: "bbb" }));
    expect(r.lineage).toBe("broken");
    expect(r.reason).toMatch(/differs/);
    expect(checkLineage(original, obs("resign", verification(child, [parent]))).lineage).toBe("unverified");
  });

  it("is none when nothing new descends from an earlier asset", () => {
    expect(checkLineage(original, obs("copy", verification(parent), { p: "aaa" })).lineage).toBe("none");
    expect(checkLineage(original, obs("replace", verification(manifest("other")))).lineage).toBe("none");
  });
});

describe("an edit declared on top of an AI-made parent (round 7, from Google's C2PA 2.2 samples)", () => {
  it("keeps the parent's AI origin when the active manifest declares only an edit", () => {
    const gen = manifest("gen", { dst: ["trainedAlgorithmicMedia"] });
    const transcode = manifest("t", { dst: ["algorithmicallyEnhanced"], ingredients: [{ label: "gen" }] });
    const d = classifyDisclosure(verification(transcode, [gen]));
    expect(d).toMatchObject({ class: "ai-generated", basis: "ingredient-chain" });
    expect(d.sourceTypes).toEqual(["trainedAlgorithmicMedia", "algorithmicallyEnhanced"]);
    expect(d.reason).toMatch(/declares only algorithmicallyEnhanced/);
    // AI inserted into an AI-generated parent is still AI-generated.
    const inpaint = manifest("i", { dst: ["compositeWithTrainedAlgorithmicMedia"], ingredients: [{ label: "gen" }] });
    expect(classifyDisclosure(verification(inpaint, [gen])).class).toBe("ai-generated");
  });

  it("leaves non-AI origins and a stronger active declaration alone", () => {
    const photo = manifest("photo", { dst: ["digitalCapture"] });
    const edited = manifest("e", { dst: ["humanEdits"], ingredients: [{ label: "photo" }] });
    expect(classifyDisclosure(verification(edited, [photo]))).toMatchObject({ class: "other", basis: "active-manifest" });
    const gen = manifest("gen", { dst: ["trainedAlgorithmicMedia"] });
    const aiEdit = manifest("a", { dst: ["compositeWithTrainedAlgorithmicMedia"], ingredients: [{ label: "photo" }] });
    expect(classifyDisclosure(verification(aiEdit, [photo]))).toMatchObject({ class: "ai-modified", basis: "active-manifest" });
    const regenerated = manifest("r", { dst: ["trainedAlgorithmicMedia"], ingredients: [{ label: "photo" }] });
    expect(classifyDisclosure(verification(regenerated, [photo, gen]))).toMatchObject({ class: "ai-generated", basis: "active-manifest" });
  });
});
