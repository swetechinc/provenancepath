/**
 * The ProvenancePath result model.
 *
 * A single "status" field cannot describe what happens to a Content Credential:
 * a file can carry a manifest whose signature is fine but whose signer is not
 * trusted, or carry a manifest that no longer matches the pixels. So every
 * observation is recorded on separate axes, and a verdict is derived from them
 * by explicit rules (see verdict.ts).
 */

export type MediaFormat = "jpeg" | "png" | "webp" | "avif" | "heic" | "gif" | "tiff" | "svg" | "mp4" | "mov" | "m4a" | "mp3" | "wav" | "flac" | "unknown";

export const MIME_TYPES: Record<Exclude<MediaFormat, "unknown">, string> = {
  jpeg: "image/jpeg",
  png: "image/png",
  webp: "image/webp",
  avif: "image/avif",
  heic: "image/heic",
  gif: "image/gif",
  tiff: "image/tiff",
  svg: "image/svg+xml",
  mp4: "video/mp4",
  mov: "video/quicktime",
  m4a: "audio/mp4",
  mp3: "audio/mpeg",
  wav: "audio/wav",
  flac: "audio/flac",
};

/**
 * Formats whose container ProvenancePath parses byte by byte (structure, essence
 * hash, store location). Other known formats are verified by the C2PA engine
 * alone, and their carrier report says so.
 */
export const DEEP_FORMATS = ["jpeg", "png", "webp", "avif", "heic", "mp4", "mov", "m4a", "mp3", "wav", "flac"] as const satisfies readonly MediaFormat[];

/** Movie formats: the essence is track samples, and MP4, QuickTime and M4A compare with each other. */
export const MOVIE_FORMATS = ["mp4", "mov", "m4a"] as const satisfies readonly MediaFormat[];
export function isMovie(format: MediaFormat): format is (typeof MOVIE_FORMATS)[number] {
  return (MOVIE_FORMATS as readonly MediaFormat[]).includes(format);
}

/** Audio-only formats. M4A is also a movie format: its audio is an MP4 track. */
export const AUDIO_FORMATS = ["mp3", "wav", "flac", "m4a"] as const satisfies readonly MediaFormat[];
export function isAudio(format: MediaFormat): format is (typeof AUDIO_FORMATS)[number] {
  return (AUDIO_FORMATS as readonly MediaFormat[]).includes(format);
}

/** Formats whose essence is timed tracks (video, audio or both), compared track by track. */
export function isTimed(format: MediaFormat): boolean {
  return isMovie(format) || isAudio(format);
}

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
  /** Free-text description, e.g. "AI Generated Image". Not machine-readable disclosure. */
  description?: string;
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
  /** Failure codes the engine reported for this ingredient's own manifest. */
  failures?: string[];
}

export interface ManifestSummary {
  label: string;
  title?: string;
  claimGenerator?: string;
  /** The claim's version: 1 for older manifests, 2 from C2PA 2.x. */
  claimVersion?: number;
  signer?: {
    commonName?: string;
    issuer?: string;
    alg?: string;
    serial?: string;
    time?: string;
  };
  actions: ActionSummary[];
  ingredients: IngredientSummary[];
  /** The manifest's soft bindings (c2pa.soft-binding): watermarks or fingerprints that find it again when the file loses it. */
  softBindings?: SoftBindingSummary[];
}

/** One block of a c2pa.soft-binding assertion. */
export interface SoftBindingSummary {
  alg: string;
  /** From the C2PA soft binding algorithm list; "unlisted" when the alg is not on the copy ProvenancePath carries. */
  kind: "watermark" | "fingerprint" | "unlisted";
  /** Base64 of the value's bytes, or the value's text. */
  value: string;
  valueKind: "bytes" | "text";
  /** Why the block can't be used, when it can't. */
  problem?: string;
}

/**
 * Whether the asset still matches its active manifest's ISCC soft binding
 * (io.iscc.v0, IEP-0020): if the file later lost its manifest, would a lookup
 * by fingerprint find it?
 */
export interface SoftBindingCheck {
  alg: "io.iscc.v0";
  /** IEP-0020 score: 100 for identical bytes, else the best unit similarity, capped at 99; -1 when no unit could be compared. */
  score: number;
  threshold: number;
  matches: boolean;
  /** Similarity of the Image-Codes alone, when both have one. */
  imageSimilarity?: number;
  /**
   * Why the file's own image was not compared: "undecodable" when this
   * machine could not decode it (such as HEIC without an HEVC decoder), so
   * only the byte-level codes were compared and the score says little;
   * "featureless" when the image is too flat to fingerprint.
   */
  imageNote?: "undecodable" | "featureless";
  /**
   * Why the file's own audio or video was not compared: "undecodable" when
   * this machine could not read it (fpcalc or FFmpeg missing, no decoder, or
   * too slow), so only the byte-level codes were compared; "featureless" when
   * it gave nothing to hash.
   */
  contentNote?: "undecodable" | "featureless";
}

/** One manifest a soft binding lookup found for a file. */
export interface RecoveredManifest {
  /** The manifest's id as the index or service gave it (the active manifest label). */
  manifestId: string;
  /**
   * 0 to 100. Computed here when the manifest carries an ISCC binding or came
   * from a local index; otherwise the service's own claim (see scoreFrom).
   */
  similarityScore: number;
  /**
   * Where the score comes from: "binding" (this file's fingerprint against the
   * manifest's own io.iscc.v0 binding), "index" (a local index) or "service"
   * (what the resolution service said, unchecked); "watermark" when the
   * watermark decoded from this file equals one the manifest records.
   */
  scoreFrom?: "binding" | "index" | "service" | "watermark";
  /** Where it was found: "index" for a local manifest index, or the resolution service's URL. */
  from: string;
  /** How it was found: by the file's fingerprint, by the watermark decoded from it, or both. */
  foundBy?: Array<"fingerprint" | "watermark">;
  /**
   * The manifest checked against this file as a detached manifest. A file
   * that was changed no longer matches the manifest's hard binding, so
   * integrity is usually invalid: the signature and signer still say who made
   * the claim about the original.
   */
  result?: VerificationResult;
  /**
   * The manifest itself checked out: its claim signature validated and nothing
   * in it failed, apart from the hard binding (the file may have changed) and
   * the signer's trust (see signerTrust).
   */
  signatureValid?: boolean;
  /** The manifest's hard binding was checked and matches this exact file. */
  bindingMatches?: boolean;
  /** Whether the signer chains to the trust policy, judged apart from the binding (unknown without a trust policy). */
  signerTrust?: "trusted" | "untrusted" | "unknown";
  /** Why it could not be fetched or checked. */
  problem?: string;
}

/** What a lookup by fingerprint found for a file that has no manifest of its own. */
export interface RecoveryResult {
  alg: "io.iscc.v0";
  /** The file's ISCC units, as ISCC strings. */
  codes: string[];
  /** Best first. */
  candidates: RecoveredManifest[];
  /** Sources that could not be asked, and why. */
  problems: Array<{ source: string; detail: string }>;
  /** What the watermark decoder read from the file, when one was used. */
  watermark?: WatermarkReading;
}

/**
 * What a watermark decoder (an outside command, such as a TrustMark wrapper)
 * read from a file. `value` is written the way a manifest records it in its
 * c2pa.soft-binding assertion: the text, or base64 for bytes.
 */
export interface WatermarkReading {
  /** The soft binding algorithm, such as com.adobe.trustmark.Q. */
  alg: string;
  found: boolean;
  value?: string;
  /** The decoder's own confidence, when it gives one. */
  confidence?: number;
}

/**
 * Whether a file still carries the watermark its input's manifest records:
 * "kept" (it decodes to the same value), "lost" (no watermark found),
 * "changed" (it decodes to another value or algorithm: another watermark, or a
 * false positive), "not-checked" (no decoder, or it cannot read this one).
 */
export interface WatermarkCheck {
  status: "kept" | "lost" | "changed" | "not-checked";
  /** The recorded binding compared against. */
  alg: string;
  expected: string;
  /** What the decoder read, when it ran. */
  decoded?: WatermarkReading;
  /** Why it was not checked. */
  detail?: string;
  /** The decoder failed (missing, timed out, bad output). */
  error?: string;
}

export interface EngineInfo {
  name: string;
  version: string;
}

/**
 * Whether the active manifest's timestamp comes from a trusted time-stamp
 * authority. A trusted timestamp keeps a credential valid after its signing
 * certificate expires; an untrusted one does not. "invalid" means the
 * timestamp does not validate (it does not match the signature, is malformed
 * or is outside its certificate's validity). "unchecked" means its authority
 * was not checked: there is no trust policy, or the manifest is a claim
 * version 1 manifest, whose timestamps the engine accepts without checking the
 * authority.
 */
export type TimestampTrust = "trusted" | "untrusted" | "invalid" | "unchecked";

/** What a verifier reports about one asset. */
export interface VerificationResult {
  engine: EngineInfo;
  format: MediaFormat;
  assetSha256: string;
  presence: Presence;
  integrity: Integrity;
  trust: Trust;
  /**
   * Raw engine state, kept for audit (for c2pa-rs: Trusted, Valid, Invalid).
   * For a stream signed segment by segment, the state the engine gives the
   * init segment, with ProvenancePath's segment check in place of the BMFF
   * hash the engine cannot check without the segments.
   */
  engineState?: string;
  activeManifest?: ManifestSummary;
  /** Labels of every manifest in the store, oldest first as reported by the engine. */
  manifestLabels: string[];
  /** Summaries of every manifest in the store (the active one included), so ingredient chains can be followed. */
  manifests?: ManifestSummary[];
  codes: ValidationCodes;
  /** The asset's link to a remote manifest (XMP dcterms:provenance), when it has one. */
  remoteUrl?: string;
  /**
   * For a manifest kept outside the file (presence "remote"): where it was
   * looked for and what was found. Set whenever the asset links to a remote
   * manifest or a detached manifest (a sidecar) was supplied.
   */
  remote?: RemoteManifestCheck;
  /**
   * Problems with the signing certificate rather than with the bytes, such as
   * "expired" or "revoked". The bindings can still hold (integrity valid), but
   * the credential is not acceptable, so trust is reported as untrusted.
   */
  credentialProblems?: string[];
  /** The active manifest's timestamp, when it has one. */
  timestamp?: TimestampTrust;
  /** Ingredients whose own manifests failed validation. The active manifest can still be valid. */
  ingredientProblems?: Array<{ title?: string; manifest?: string; failures: string[] }>;
  /**
   * For a stream signed segment by segment (a Merkle tree over the media
   * segments): what checking each segment's proof against the manifest found.
   * The engine checks the init segment; ProvenancePath checks the segments.
   */
  segmentProofs?: SegmentProofCheck;
  /** Set when the active manifest has an ISCC soft binding: whether this asset still matches it. */
  softBindingCheck?: SoftBindingCheck;
  /** Set when the engine could not evaluate the asset. */
  error?: string;
  unsupported?: boolean;
}

/** Where a manifest kept outside the file came from. */
export type RemoteSource =
  /** A .c2pa file next to the asset. */
  | "sidecar"
  /** A local folder the link's URL was mapped to. */
  | "directory"
  /** Fetched over HTTPS from the link's URL. */
  | "https"
  /** Found again by a soft binding lookup, in a manifest index or from a resolution service. */
  | "lookup";

export interface RemoteManifestCheck {
  /** The URL the manifest was looked for at: the asset's own link, or an HTTP Link header's. */
  url?: string;
  /**
   * verified: the manifest was found and checked against this file (integrity says whether it matches).
   * not-fetched: remote manifests are off, or no folder is mapped to the URL.
   * unreachable: fetching failed (network error, timeout, HTTP error, too large).
   * refused: the URL was not followed (not https, or a private or loopback address).
   * not-c2pa: what was found is not a C2PA manifest store.
   */
  status: "verified" | "not-fetched" | "unreachable" | "refused" | "not-c2pa";
  source?: RemoteSource;
  /** Where the URL came from: the file's own link (XMP dcterms:provenance), or an HTTP Link header (rel="c2pa-manifest") on the response that served it. */
  linkFrom?: "xmp" | "link-header";
  /** SHA-256 of the manifest store that was checked. */
  storeSha256?: string;
  /** SHA-256 of each manifest in that store, by label, as for an embedded store (carrier.c2pa.manifestSha256). */
  manifestSha256?: Record<string, string>;
  /** Why it was not verified, or a note about how it was served (e.g. an unexpected content type). */
  detail?: string;
}

/** Extra evidence for one verification, from outside the file's own bytes. */
export interface VerifyOptions {
  /** A detached manifest store for this asset, such as a sidecar .c2pa file. Used when the file has no embedded manifest. */
  manifest?: { bytes: Uint8Array; source: RemoteSource };
  /** A remote manifest URL named outside the file, such as by an HTTP Link header. Used when the file has neither an embedded manifest nor its own link. */
  linkUrl?: string;
}

/** The result of checking a segmented stream's per-segment proofs. */
export interface SegmentProofCheck {
  /** valid: the init segment and every media segment match the signed tree, each once and in order. */
  status: "valid" | "invalid";
  /** The hash assertion's label, e.g. c2pa.hash.bmff.v3. */
  assertion?: string;
  segments: number;
  /** Media segments that carry a proof box. */
  withProof: number;
  problems: Array<{
    /** A C2PA validation code (assertion.bmffHash.mismatch) or a stream code (stream.segment.missing, .duplicated, .outOfOrder). */
    code: string;
    message: string;
    /** The media segment it is about, counted from 1 in playlist order. */
    segment?: number;
  }>;
}

/** A stream read back from a packager: the init segment and media segments, and all of them joined as one file. */
export interface StreamParts {
  bytes: Uint8Array;
  init: Uint8Array;
  segments: Uint8Array[];
}

export interface Verifier {
  readonly engine: EngineInfo;
  verify(bytes: Uint8Array, format?: MediaFormat, options?: VerifyOptions): Promise<VerificationResult>;
  /** Verify a segmented stream. Verifiers without it are given the joined file. */
  verifyStream?(stream: StreamParts): Promise<VerificationResult>;
  /**
   * The manifest store kept outside the file (a sidecar, or the remote
   * manifest its link names) that verify() would check it against, if one is
   * found. Undefined for a file whose store is embedded or that has none.
   */
  detachedManifest?(bytes: Uint8Array, format?: MediaFormat, options?: VerifyOptions): Promise<Uint8Array | undefined>;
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

/** One MP4 track, summarised by its coded samples. */
export interface TrackSummary {
  id: number;
  kind: "video" | "audio" | "text" | "other";
  /** The handler type from hdlr, such as vide or soun. */
  handler: string;
  /** The sample entry type from stsd, such as avc1, hvc1 or mp4a. */
  codec: string;
  samples: number;
  /** Hash of every sample's bytes in decode order. */
  sha256: string;
  /**
   * Hash of how the samples are decoded and shown: codec settings (stsd, with
   * encoder names and bitrate boxes left out), rotation, enabled flag, each
   * sample's timing and the edit list. Same samples with a different
   * presentation means a speed change, rotation, crop or trim without re-encoding.
   */
  presentation?: string;
  /**
   * When the track starts, in milliseconds: for a video or audio track other
   * than the first video track, when its second sample is shown relative to
   * that video's second frame (a change means the sync moved); for the first
   * video track (or the first track when there is no video), how late the whole
   * presentation starts, counted only past a quarter of a second.
   */
  start?: number;
  /** Audio: the first packet's duration in milliseconds. Muxers show or hide this encoder priming, so a start that moves by exactly this much is the same sync. */
  firstSampleMs?: number;
  /** Hash of the presentation without timing and edit list, which a cut changes. */
  setup?: string;
  /**
   * A short hash of each sample, concatenated, for tracks up to 100,000 samples
   * (1,000,000 for audio tracks). Not enumerable, so JSON reports leave it out.
   */
  sampleHashes?: string;
  /**
   * WAV only: the PCM is hashed in fixed blocks, and this says whether the
   * last block is shorter than the others. Not enumerable.
   */
  shortLastBlock?: boolean;
}

export interface CarrierReport {
  format: MediaFormat;
  size: number;
  fileSha256: string;
  /** Hash of the coded image data only (scan data, IDAT, VP8 chunks; an MP4's track samples), so container-only edits can be told apart from re-encodes. */
  essenceSha256: string | null;
  wellFormed: boolean;
  problems: string[];
  /**
   * Set when ProvenancePath does not parse this container byte by byte (GIF,
   * TIFF, SVG). The C2PA engine still verifies it; structure, essence hash and
   * store location are then not available.
   */
  limited?: string;
  structure: StructureUnit[];
  /** MP4: each track's coded samples. The essence hash then covers these, not mdat. */
  tracks?: TrackSummary[];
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
  /** The decoded pixels, when they could be decoded. */
  pixels?: PixelFingerprint;
}

/** A hash of an image's decoded pixels (every frame, with samples as stored and no colour management), independent of how they were compressed. */
export interface PixelFingerprint {
  width: number;
  height: number;
  frames: number;
  depth: 8 | 16;
  /** Hash of the stored samples (as RGBA, or CMYK), the size, the EXIF orientation, and for animations the frame timing. */
  sha256: string;
  /** Hash of the embedded ICC colour profile, or null when there is none. */
  icc: string | null;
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
  | "stripped-lossless" // carrier removed, image re-compressed but the decoded pixels are identical
  | "stripped-and-reencoded" // carrier removed, image re-encoded or transformed
  | "stripped-and-edited" // carrier removed, video edited without re-encoding (frames cut, a track dropped or added, or shown differently)
  | "carried-container-rewritten" // manifest bytes kept, image data identical, but bytes moved: data hash broke
  | "carried-lossless" // manifest bytes kept, image re-compressed with identical pixels: still reads as tampered
  | "carried-reencoded" // manifest bytes kept, image re-encoded: credential now reads as tampered
  | "carried-edited" // manifest bytes kept, video edited without re-encoding: credential now reads as tampered
  | "carried-modified" // manifest bytes themselves changed and no longer validate
  | "re-signed" // new manifest that keeps the previous one as an ingredient
  | "replaced" // a different credential with no link to the previous one
  | "converted-to-remote" // embedded store dropped, remote pointer kept
  | "remote-unverified" // the output links to a remote manifest that could not be fetched or read
  | "detached-unlinked" // the input's manifest was a sidecar file, and nothing in the changed output points to one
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
  /** Whether the decoded pixels differ; null when either side could not be decoded. */
  pixelsChanged: boolean | null;
  /** Whether the embedded colour profile was added, removed or changed; null when either side could not be decoded. */
  profileChanged: boolean | null;
  storeChanged: boolean | null;
  structuralChanges: StructuralChange[];
  /** MP4: what happened to each track, when both sides' samples could be read. */
  trackChanges?: TrackChange[];
}

export interface TrackChange {
  kind: TrackSummary["kind"];
  /**
   * same: every sample and its presentation identical. presentation: the same
   * samples, shown differently (timing, rotation, codec settings, edit list).
   * cut: a run of the input's samples, not re-encoded. changed: different
   * samples (re-encoded or replaced). removed, added: a track gone or new.
   */
  change: "same" | "presentation" | "cut" | "changed" | "removed" | "added";
  codec: { from?: string; to?: string };
  samples: { from?: number; to?: number };
}
