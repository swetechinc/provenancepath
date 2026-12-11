/**
 * The ProvenancePath result model.
 *
 * A single "status" field cannot describe what happens to a Content Credential:
 * a file can carry a manifest whose signature is fine but whose signer is not
 * trusted, or carry a manifest that no longer matches the pixels. So every
 * observation is recorded on separate axes, and a verdict is derived from them
 * by explicit rules (see verdict.ts).
 */

export type MediaFormat = "jpeg" | "png" | "webp" | "unknown";

export const MIME_TYPES: Record<Exclude<MediaFormat, "unknown">, string> = {
  jpeg: "image/jpeg",
  png: "image/png",
  webp: "image/webp",
};

/** Where the credential lives, if anywhere. */
export type Presence = "embedded" | "remote" | "none";

/** Whether the manifest's cryptographic bindings hold for this exact asset. */
export type Integrity = "valid" | "invalid" | "not-applicable";

/** Whether the signer chains to a trust anchor in the active trust policy. */
export type Trust = "trusted" | "untrusted" | "unknown" | "not-applicable";

/** Whether a derivative's ingredient really is the original we hold. */
export type Lineage = "verified" | "unverified" | "broken" | "none";

/** The one-word answer shown in reports. Derived, never stored by a verifier. */
export type Verdict =
  | "verified" // credential present, valid, signer trusted
  | "untrusted" // credential present and valid, signer not trusted
  | "missing" // no credential, and none was seen earlier in the pipeline
  | "stripped" // no credential, but an earlier step had one
  | "broken" // credential present but fails validation for this asset
  | "re-signed" // a new valid manifest that lists the earlier asset as an ingredient
  | "unsupported"; // the format or engine cannot evaluate this asset

export interface ValidationCodes {
  success: string[];
  informational: string[];
  failure: string[];
}

export interface ActionSummary {
  action: string;
  digitalSourceType?: string;
  softwareAgent?: string;
}

export interface IngredientSummary {
  title?: string;
  relationship?: string;
  /** Label of the ingredient's own active manifest, when it carried one. */
  activeManifest?: string;
  instanceId?: string;
  /** Hash of the ingredient asset, as recorded by the signer (base64, algorithm-specific). */
  hash?: string;
  validationState?: string;
}

export interface ManifestSummary {
  label: string;
  title?: string;
  claimGenerator?: string;
  signer?: {
    commonName?: string;
    issuer?: string;
    alg?: string;
    serial?: string;
    time?: string;
  };
  actions: ActionSummary[];
  ingredients: IngredientSummary[];
}

export interface EngineInfo {
  name: string;
  version: string;
}

/** What a verifier reports about one asset. */
export interface VerificationResult {
  engine: EngineInfo;
  format: MediaFormat;
  assetSha256: string;
  presence: Presence;
  integrity: Integrity;
  trust: Trust;
  /** Raw engine state, kept for audit (for c2pa-rs: Trusted, Valid, Invalid). */
  engineState?: string;
  activeManifest?: ManifestSummary;
  /** Labels of every manifest in the store, oldest first as reported by the engine. */
  manifestLabels: string[];
  /** Summaries of every manifest in the store (the active one included), so ingredient chains can be followed. */
  manifests?: ManifestSummary[];
  codes: ValidationCodes;
  remoteUrl?: string;
  /** Set when the engine could not evaluate the asset. */
  error?: string;
  unsupported?: boolean;
}

export interface Verifier {
  readonly engine: EngineInfo;
  verify(bytes: Uint8Array, format?: MediaFormat): Promise<VerificationResult>;
}

/* ------------------------------------------------------------------------ */
/* Carrier forensics: what the container looks like, independent of crypto. */
/* ------------------------------------------------------------------------ */

/** One structural unit: a JPEG marker segment, a PNG chunk or a RIFF chunk. */
export interface StructureUnit {
  /** e.g. "SOI", "APP0", "APP11", "SOS" for JPEG; "IHDR", "caBX" for PNG; "VP8X", "C2PA" for WebP. */
  id: string;
  offset: number;
  length: number;
  /** True when this unit carries (part of) a C2PA manifest store. */
  c2pa?: boolean;
  /** True when this unit carries XMP. */
  xmp?: boolean;
}

export interface CarrierReport {
  format: MediaFormat;
  size: number;
  fileSha256: string;
  /** Hash of the coded image data only (scan data, IDAT, VP8 chunks), so container-only edits can be told apart from re-encodes. */
  essenceSha256: string | null;
  wellFormed: boolean;
  problems: string[];
  structure: StructureUnit[];
  c2pa: {
    present: boolean;
    /** Byte ranges that hold the store. A JPEG store can span many APP11 segments. */
    ranges: Array<{ offset: number; length: number }>;
    storeSha256?: string;
    storeLength?: number;
    /** Manifest labels found by walking the JUMBF superbox, in store order. */
    manifestLabels: string[];
    /** SHA-256 of each manifest superbox in the store, by label. */
    manifestSha256?: Record<string, string>;
    /** Set when the carrier holds manifest data that cannot be reassembled into a store, with the reason. */
    unreadable?: string;
  };
  xmp: {
    present: boolean;
    /** dcterms:provenance, the pointer to a remote manifest. */
    provenanceUrl?: string;
  };
}

/** Everything known about one asset at one point in a pipeline. */
export interface Observation {
  /** Name of the step that produced the asset (e.g. "original", "resize"). */
  step: string;
  carrier: CarrierReport;
  verification: VerificationResult;
}

/* ------------------------------------------------------------------------ */
/* Diagnosis: why the credential changed between two observations.          */
/* ------------------------------------------------------------------------ */

export type Cause =
  | "unchanged" // identical bytes
  | "preserved" // bytes changed, credential still valid (e.g. hash-excluded metadata edit)
  | "no-credential" // neither side had a credential
  | "credential-added" // the step added a credential where there was none
  | "stripped-container-only" // carrier removed, coded image data identical
  | "stripped-and-reencoded" // carrier removed, image re-encoded or transformed
  | "carried-container-rewritten" // manifest bytes kept, image data identical, but bytes moved: data hash broke
  | "carried-reencoded" // manifest bytes kept, image re-encoded: credential now reads as tampered
  | "carried-modified" // manifest bytes themselves changed and no longer validate
  | "re-signed" // new manifest that keeps the previous one as an ingredient
  | "replaced" // a different credential with no link to the previous one
  | "converted-to-remote" // embedded store dropped, remote pointer kept
  | "already-broken" // the input was already invalid
  | "unsupported";

export type Severity = "ok" | "info" | "warning" | "error";

export interface StructuralChange {
  kind: "added" | "removed";
  id: string;
  /** Whether the change sits before the first C2PA carrier, which shifts data-hash offsets. */
  beforeCarrier: boolean;
}

export interface Diagnosis {
  from: string;
  to: string;
  cause: Cause;
  severity: Severity;
  summary: string;
  remediation?: string;
  formatChanged?: { from: MediaFormat; to: MediaFormat };
  essenceChanged: boolean | null;
  storeChanged: boolean | null;
  structuralChanges: StructuralChange[];
}
