import type { Cause, Diagnosis, Observation, Severity, StructuralChange, StructureUnit, TrackChange, TrackSummary, VerificationResult } from "./types.js";
import { isMovie, isTimed } from "./types.js";

/**
 * Explain what a pipeline step did to a Content Credential.
 *
 * Combines two independent sources of evidence:
 * - the verifier's cryptographic result for the input and the output, and
 * - the carrier report (container structure, manifest bytes, coded image data).
 *
 * The carrier evidence is what makes the explanation actionable: "the manifest
 * bytes survived but an APP0 segment was inserted before them" leads to a very
 * different fix than "the image was re-encoded and the manifest copied over".
 */
const STREAM_FIX =
  "A segmented stream needs a C2PA-aware packager or signer: C2PA puts the manifest in the init segment, with a Merkle tree over the media segments, and a proof in each segment. Sign while packaging, or sign the init segment and segments after packaging. Signing the file before packaging does not carry over.";

const SEGMENTED_FIX =
  "A stream signed segment by segment is signed as segments: the manifest in the init segment holds a Merkle tree with one leaf per media segment. Serve the init segment and every media segment as they were signed, once each and in order. A step that rewrites, re-cuts or joins segments must sign its output as a new asset, with the signed stream as its parent ingredient.";

/** What the step said about its output that the file itself can't. */
export interface DiagnoseContext {
  /** The output is a stream read back from a packager. `kinds` lists the track kinds read, when video and audio were separate renditions and only some were read. */
  stream?: { kinds?: Array<"video" | "audio"> };
}

/**
 * Why the credential changed between `prev` and `next`. `earlier` holds the
 * observations before `prev`, so a re-sign whose parent is an older asset
 * (for example `parent: original` after a resize) is recognised as such.
 */

export function diagnose(prev: Observation, next: Observation, earlier: Observation[] = [], context: DiagnoseContext = {}): Diagnosis {
  const a = prev.verification;
  const b = next.verification;
  const ca = prev.carrier;
  const cb = next.carrier;

  // An MP4 whose tables could be read is hashed by track; one whose tables could
  // not is hashed by mdat. The two hashes can't be compared.
  const sameKind = !!ca.tracks === !!cb.tracks;
  // MP4 and QuickTime hash the same samples the same way, so a remux between them compares too.
  const comparable = ca.format === cb.format || (isMovie(ca.format) && isMovie(cb.format) && !!ca.tracks && !!cb.tracks);
  let essenceChanged =
    ca.essenceSha256 && cb.essenceSha256 && comparable && sameKind ? ca.essenceSha256 !== cb.essenceSha256 : null;
  const pixelsChanged = prev.pixels && next.pixels ? prev.pixels.sha256 !== next.pixels.sha256 : null;
  const profileChanged = prev.pixels && next.pixels ? (prev.pixels.icc ?? null) !== (next.pixels.icc ?? null) : null;
  const profileNote = profileChanged ? ` It also ${!next.pixels?.icc ? "removed" : !prev.pixels?.icc ? "added" : "changed"} the colour profile, so the picture may display differently.` : "";
  // A manifest kept outside the file counts as the store when it was found and checked.
  const storeA = ca.c2pa.storeSha256 ?? (a.remote?.status === "verified" ? a.remote.storeSha256 : undefined);
  const storeB = cb.c2pa.storeSha256 ?? (b.remote?.status === "verified" ? b.remote.storeSha256 : undefined);
  const storeChanged = storeA && storeB ? storeA !== storeB : null;
  const formatChanged = ca.format !== cb.format ? { from: ca.format, to: cb.format } : undefined;
  const structuralChanges = diffStructure(ca.structure, cb.structure);
  // MP4, QuickTime and M4A share their sample tables, so a remux between them compares track by track;
  // an MP3, WAV or FLAC file is one audio track and compares with its own format.
  const isVideo = isTimed(ca.format) && isTimed(cb.format) && (ca.format === cb.format || (isMovie(ca.format) && isMovie(cb.format)));
  // Words for timed media, when both sides are timed (a poster frame or cover art taken out of one is an image): "audio" when neither has a video track.
  const timed = isTimed(ca.format) && isTimed(cb.format);
  const audioOnly = timed && !hasVideo(ca) && !hasVideo(cb);
  const thing = audioOnly ? "audio" : "video";
  const read = context.stream?.kinds;
  // A track's start is measured against the first video track; when only some renditions were read, that reference may be missing.
  let trackChanges = ca.tracks && cb.tracks && (ca.format === cb.format || isVideo) ? compareTracks(ca.tracks, cb.tracks, { sync: !read }) : undefined;
  // A stream whose video and audio are separate renditions was read one rendition at a time:
  // a track kind that wasn't read is not missing, so compare only what was.
  if (read && trackChanges && isVideo)
    trackChanges = trackChanges.filter((t) => !((t.kind === "video" || t.kind === "audio") && !read.includes(t.kind) && t.change === "removed"));
  // The essence hash covers each track's samples and timing; whether the tracks
  // still start together is only known from comparing them, so the track
  // comparison decides for movies.
  if (trackChanges && isVideo && essenceChanged !== null) {
    const avTracks = trackChanges.filter((t) => t.kind === "video" || t.kind === "audio");
    essenceChanged = (avTracks.length ? avTracks : trackChanges).some((t) => t.change !== "same");
  }
  const media = audioOnly ? "audio" : timed ? "video and audio" : "image data";
  // Video or audio that the input has but that sits in a rendition that wasn't read.
  const unread = read ? (["video", "audio"] as const).filter((k) => !read.includes(k) && ca.tracks?.some((t) => t.kind === k)) : [];
  // A stream put back together from an init segment and media segments.
  const stream = isVideo && (context.stream !== undefined || cb.structure.some((u) => u.id === "styp"));
  // An edit without re-encoding: every track kept as it was, cut to a run of its
  // own samples, shown differently, dropped or added, and at least one kept.
  // Only video and audio count where there are any: muxers add and drop chapter,
  // timecode and data tracks on a plain remux.
  const av = trackChanges?.filter((t) => t.kind === "video" || t.kind === "audio");
  const counted = av?.length ? av : trackChanges;
  const edited =
    !!counted &&
    counted.some((t) => t.change !== "same") &&
    counted.some((t) => t.change === "same" || t.change === "cut" || t.change === "presentation") &&
    counted.every((t) => t.change !== "changed");
  // One side's sample tables could be read and the other's could not, so whether the media changed is unknown.
  const unknownVideo = isVideo && essenceChanged === null;
  const base = {
    from: prev.step,
    to: next.step,
    essenceChanged,
    pixelsChanged,
    profileChanged,
    storeChanged,
    structuralChanges,
    ...(formatChanged ? { formatChanged } : {}),
    ...(trackChanges ? { trackChanges } : {}),
  };
  // The input's manifest is kept outside the file, behind a link in its XMP.
  const linkedA = a.presence === "remote" && !!(a.remoteUrl ?? ca.xmp.provenanceUrl);
  const linkB = b.remoteUrl ?? cb.xmp.provenanceUrl;
  const out = (cause: Cause, severity: Severity, summary: string, remediation?: string): Diagnosis => {
    // The causes describe the file; for a remote manifest, say what happened to the link.
    if (linkedA && cause.startsWith("stripped-")) {
      summary += ` The input's manifest is remote, and the output lost the link to it (XMP dcterms:provenance).`;
      remediation = `Keep the XMP packet, or at least dcterms:provenance, through this step; a remote manifest is found only through that link. ${remediation ?? ""}`.trim();
    } else if (linkedA && b.presence === "remote" && cause.startsWith("carried-") && cause !== "carried-modified") {
      // The manifest itself is not in the file: what was kept is the link to it.
      summary = summary
        .replace("kept the old manifest unchanged", "kept the link to the old manifest")
        .replace("kept the old manifest", "kept the link to the old manifest")
        .replace("kept the manifest and the", "kept the link to the manifest and the")
        .replace("kept the manifest", "kept the link to the manifest");
      summary += ` The link${linkB ? ` (${linkB})` : ""} now leads to a manifest that describes the input, not this file.`;
      remediation =
        "A remote manifest's hash covers the whole file, its metadata included, and the link survives most edits, so a changed file still points at the old manifest and reads as tampered. Make metadata edits before signing. After any change, sign the output with the input as a parent ingredient, publish its manifest at a URL of its own, and point the output's link there, or remove the link.";
    }
    return { ...base, cause, severity, summary, ...(remediation ? { remediation } : {}) };
  };

  if (b.unsupported) {
    return out("unsupported", "warning", `The output of "${next.step}" could not be evaluated: ${b.error ?? "unsupported asset"}.`);
  }

  // The input was a stream signed segment by segment; the output is one file, even when its bytes are the joined segments.
  const fromSegments = a.segmentProofs?.status === "valid" && !b.segmentProofs && context.stream === undefined;

  if (ca.fileSha256 === cb.fileSha256 && !fromSegments) {
    return out("unchanged", "ok", `"${next.step}" passed the asset through byte for byte.`);
  }

  const hadCredential = a.presence !== "none";
  const hasCredential = b.presence !== "none";

  if (!hadCredential) {
    if (!hasCredential) return out("no-credential", "info", `Neither the input nor the output of "${next.step}" carries a credential.`);
    return out("credential-added", "info", `"${next.step}" added a credential to an asset that had none.`);
  }

  if (a.integrity === "invalid") {
    return out("already-broken", "warning", `The input to "${next.step}" already failed validation, so this step cannot be judged.`);
  }

  // The input's manifest was a sidecar file, or named only by the HTTP Link header that served it, and the
  // file holds no link to it: a changed copy has nothing that leads back to it.
  const header = a.remote?.linkFrom === "link-header";
  if (!hasCredential && a.presence === "remote" && (a.remote?.source === "sidecar" || header) && !linkedA) {
    return out(
      "detached-unlinked",
      "warning",
      `${header ? "The input's manifest was named only by the HTTP Link header on the response that served it" : "The input's manifest is a sidecar file next to it"}, not part of the file, and nothing in the file points to it. "${next.step}" made a new file, which has no credential of its own and no link to one.`,
      "A sidecar stays with the file only while both are kept together and unchanged. Embed the manifest, or link to it with XMP dcterms:provenance or an HTTP Link header (rel=\"c2pa-manifest\"), and sign each changed output with the input as a parent ingredient.",
    );
  }

  // The credential is gone.
  if (!hasCredential) {
    if (fromSegments && essenceChanged === false && pixelsChanged !== true) {
      return out(
        "stripped-container-only",
        "error",
        `"${next.step}" turned the signed stream into one file without changing the coded video and audio, and dropped the credential.`,
        SEGMENTED_FIX,
      );
    }
    // A decoded difference outranks the essence hash, which can miss how a file assembles its picture.
    if (essenceChanged === false && pixelsChanged !== true && stream) {
      return out(
        "stripped-container-only",
        "error",
        `"${next.step}" ${a.segmentProofs?.status === "valid" ? "re-packaged the signed stream" : "packaged the video for streaming"} without changing the coded ${unread.length ? `${read!.join(" and ")} (the ${unread.join(" and ")} is a separate rendition and was not compared)` : "video and audio"}, but the stream carries no credential.`,
        STREAM_FIX,
      );
    }
    if (essenceChanged === false && pixelsChanged !== true) {
      return out(
        "stripped-container-only",
        "error",
        `"${next.step}" removed the C2PA carrier without changing the coded ${media}${formatChanged ? ` (it moved them from ${formatChanged.from.toUpperCase()} to ${formatChanged.to.toUpperCase()})` : ""}.${profileNote}`,
        `The coded ${media} ${media === "video and audio" ? "are" : "is"} byte-identical, so either the step only rewrote metadata or it re-encoded with the same encoder settings. If it only rewrites metadata, configure it to keep the C2PA carrier. If it decodes and re-encodes, sign the output with the input as a parent ingredient.`,
      );
    }
    const conv = formatChanged ? ` and converted ${formatChanged.from.toUpperCase()} to ${formatChanged.to.toUpperCase()}` : "";
    if (pixelsChanged === false) {
      const how = essenceChanged === null && !formatChanged ? "rewrote the file" : `re-compressed the image${conv}`;
      return out(
        "stripped-lossless",
        "error",
        `"${next.step}" ${how} without changing a single pixel, and dropped the credential.${profileNote}`,
        "The pixels are identical, so this is a lossless optimizer or converter. Configure it to keep the C2PA carrier if it can; otherwise run it before signing, or sign its output with the input as a parent ingredient.",
      );
    }
    if (edited) {
      return out(
        "stripped-and-edited",
        "error",
        `"${next.step}" edited the ${thing} without re-encoding it (${describeEdit(trackChanges!)}) and dropped the credential.`,
        "A cut, a retimed or rotated track, or a dropped track makes a new asset. Sign the output with the input attached as a parent ingredient (c2pa.opened plus c2pa.edited), or keep and serve the original alongside it.",
      );
    }
    return out(
      "stripped-and-reencoded",
      "error",
      unknownVideo
        ? `"${next.step}" rewrote the ${thing} file and dropped the credential. ProvenancePath could not read ${audioOnly ? "the audio frames" : "the sample tables"} of one of the two files, so it cannot tell whether the ${media} changed.`
        : `"${next.step}" re-encoded the ${audioOnly ? "audio" : timed ? "media" : "image"}${conv}${trackNote(trackChanges)} and dropped the credential.`,
      timed
        ? `${audioOnly ? "Re-encoded audio needs" : "A re-encoded video needs"} a new manifest. Sign the output with the input attached as a parent ingredient (c2pa.opened plus an action such as c2pa.transcoded or c2pa.edited), or keep and serve the original alongside it.`
        : "A transformed image needs a new manifest. Sign the output with the input attached as a parent ingredient (c2pa.opened plus an action such as c2pa.resized or c2pa.transcoded), or keep and serve the original alongside the derivative.",
    );
  }

  // The output's manifest is outside the file and could not be checked.
  if (b.presence === "remote" && b.integrity === "not-applicable") {
    const ref = b.remote?.url ?? linkB;
    const why = remoteReason(b.remote);
    if (a.presence === "embedded") {
      return out(
        "converted-to-remote",
        "info",
        `"${next.step}" dropped the embedded manifest but kept a link to a remote manifest${ref ? ` (${ref})` : ""}. ${why}, so this output was not verified.`,
        "Make sure the remote manifest is reachable and still validates for this exact output. To check it here, map its URL to a folder (remoteManifests.directories) or turn on remoteManifests.fetch.",
      );
    }
    return out(
      "remote-unverified",
      "warning",
      `The output of "${next.step}" links to a remote manifest${ref ? ` (${ref})` : ""}, but ${why.charAt(0).toLowerCase()}${why.slice(1)}, so whether it still matches this file is unknown.`,
      b.remote?.status === "not-fetched"
        ? "Map the manifest's URL to a folder of manifests (remoteManifests.directories) or turn on remoteManifests.fetch, so the output can be checked against it."
        : "Make sure the remote manifest is served at its URL (as application/c2pa) and that it describes this exact output.",
    );
  }
  // An embedded manifest moved out of the file, to a remote manifest that still validates.
  if (a.presence === "embedded" && b.presence === "remote" && b.integrity === "valid" && !cb.c2pa.present && a.activeManifest?.label === b.activeManifest?.label) {
    return out(
      "converted-to-remote",
      "ok",
      `"${next.step}" moved the manifest out of the file to a remote manifest${linkB ? ` (${linkB})` : ""}, which validates for the output.`,
    );
  }

  // A credential is present on both sides.
  if (b.integrity === "valid") {
    const prevLabel = a.activeManifest?.label;
    const nextLabel = b.activeManifest?.label;
    if (prevLabel && nextLabel && prevLabel !== nextLabel) {
      const ingredients = new Set((b.activeManifest?.ingredients ?? []).map((i) => i.activeManifest).filter(Boolean));
      if (ingredients.has(prevLabel)) {
        return out("re-signed", "ok", `"${next.step}" signed a new manifest that lists the input as an ingredient.`);
      }
      const ancestor = [...earlier].reverse().find((o) => {
        const l = o.verification.activeManifest?.label;
        return !!l && l !== nextLabel && ingredients.has(l);
      });
      if (ancestor) {
        return out("re-signed", "ok", `"${next.step}" signed a new manifest that lists the asset from "${ancestor.step}" as an ingredient.`);
      }
      return out(
        "replaced",
        "warning",
        `"${next.step}" replaced the credential with an unrelated one; the link to the input's history is lost.`,
        "Add the input as a parent ingredient when signing the new manifest, so the earlier history is kept.",
      );
    }
    return out("preserved", "ok", `"${next.step}" changed the file but the credential still validates.`);
  }

  // Present but invalid.
  // A stream whose segments no longer match its manifest: say which segments, whatever else changed.
  const segs = b.segmentProofs;
  if (segs?.status === "invalid" && storeChanged === false) {
    const order = segs.problems.every((p) => p.code.startsWith("stream.segment."));
    const listed = segs.problems.slice(0, 3).map((p) => p.message);
    const more = segs.problems.length > 3 ? ` (and ${segs.problems.length - 3} more)` : "";
    const cause: Cause = essenceChanged === false ? "carried-container-rewritten" : edited || order ? "carried-edited" : "carried-reencoded";
    return out(
      cause,
      "error",
      `"${next.step}" kept the stream's manifest, but the segments no longer match it: ${listed.join("; ")}${more}. The credential now reads as tampered.`,
      order
        ? "Serve every signed segment once, in the order it was signed. A player that skips, repeats or reorders segments plays a stream the manifest does not describe."
        : SEGMENTED_FIX,
    );
  }
  if (fromSegments && storeChanged === false && essenceChanged === false && pixelsChanged !== true) {
    return out(
      "carried-container-rewritten",
      "error",
      `"${next.step}" turned the signed stream into one file and kept its manifest, which signs each segment separately, so as one file the content hash no longer lines up. The credential now reads as tampered.`,
      SEGMENTED_FIX,
    );
  }
  if (storeChanged === false) {
    if (essenceChanged === false && pixelsChanged !== true) {
      const moved = structuralChanges.filter((c) => c.beforeCarrier).map((c) => `${c.kind === "added" ? "+" : "-"}${c.id}`);
      const where = moved.length ? ` (${moved.join(", ")} before the manifest)` : "";
      return out(
        "carried-container-rewritten",
        "error",
        `"${next.step}" kept the manifest and the ${media}, but ${audioOnly ? `rewrote the tags or the container${where}` : `rewrote the container${where}`}, so the ${timed ? "content hash" : "data hash"} no longer lines up. The credential now reads as tampered.${profileNote}`,
        stream
          ? STREAM_FIX
          : audioOnly && !isMovie(ca.format)
          ? "Edit tags (title, artist, artwork, loudness tags) before signing, not after: the manifest's hash covers the tags as well as the audio, so any tag change after signing reads as tampering. Or re-sign the output with the input as a parent ingredient."
          : timed
          ? "Run fast-start, interleaving and tag edits before signing, not after, or re-sign the output with the input as a parent ingredient. Moving the movie box or media data changes what the content hash covers."
          : "Stop the step from inserting, removing or reordering segments ahead of the manifest, or re-sign the output with the input as a parent ingredient.",
      );
    }
    if (pixelsChanged === false) {
      return out(
        "carried-lossless",
        "error",
        `"${next.step}" re-compressed the image losslessly (every pixel is identical) but kept the old manifest. The manifest's hash covers the compressed bytes, not the pixels, so the credential now reads as tampered.${profileNote}`,
        "Run lossless optimizers before signing, not after. Otherwise remove the stale manifest and sign the optimized file with the input as a parent ingredient.",
      );
    }
    if (edited) {
      return out(
        "carried-edited",
        "error",
        `"${next.step}" edited the ${thing} without re-encoding it (${describeEdit(trackChanges!)}) but kept the old manifest, which describes the original. The credential now reads as tampered.`,
        "Remove the stale manifest from the edited file and sign a new one with the input as a parent ingredient (c2pa.opened plus c2pa.edited).",
      );
    }
    return out(
      "carried-reencoded",
      "error",
      unknownVideo
        ? `"${next.step}" rewrote the ${thing} file but kept the old manifest unchanged, so the credential now reads as tampered. ProvenancePath could not read ${audioOnly ? "the audio frames" : "the sample tables"} of one of the two files, so it cannot tell whether the ${media} changed.`
        : `"${next.step}" changed the coded ${media}${trackNote(trackChanges)} (a re-encode or an edit) but kept the old manifest unchanged. The credential now reads as tampered, which is worse than having none.`,
      "Remove the stale manifest from transformed outputs and sign a new one with the input as a parent ingredient, or serve the original file where provenance matters.",
    );
  }
  if (cb.c2pa.unreadable) {
    return out(
      "carried-modified",
      "error",
      `"${next.step}" rewrote the segments that carry the manifest: ${cb.c2pa.unreadable}. The credential can no longer be read.`,
      "This tool handles APP11 as an opaque metadata profile. Have it copy APP11 segments byte for byte, or strip the manifest and sign a new one with the input as a parent ingredient.",
    );
  }
  return out(
    "carried-modified",
    "error",
    `"${next.step}" changed the manifest bytes themselves and the credential no longer validates.`,
    "Check whether this step edits or re-serializes JUMBF/XMP metadata, and exclude the C2PA carrier from that processing.",
  );
}

/** Why a remote manifest was not checked, as the start of a sentence. */
function remoteReason(r: VerificationResult["remote"]): string {
  switch (r?.status) {
    case "unreachable":
      return `The manifest could not be fetched (${r.detail ?? "no detail"})`;
    case "refused":
      return `The link was not followed (${r.detail ?? "no detail"})`;
    case "not-c2pa":
      return "What the link leads to is not a C2PA manifest";
    default:
      return "Remote manifests are not looked up in this run";
  }
}

/**
 * Match tracks by their sample hashes first (a remux may renumber them), then
 * pair the rest by kind in order and say what changed.
 */
export function compareTracks(before: TrackSummary[], after: TrackSummary[], options: { sync?: boolean } = {}): TrackChange[] {
  const sync = options.sync ?? true;
  const found = new Map<TrackSummary, TrackChange>();
  const right = [...after];
  const take = (match: (b: TrackSummary, a: TrackSummary) => boolean, c: (b: TrackSummary, a: TrackSummary) => TrackChange["change"]) => {
    for (const b of before) {
      if (found.has(b)) continue;
      const i = right.findIndex((a) => a.kind === b.kind && match(b, a));
      if (i < 0) continue;
      const [a] = right.splice(i, 1);
      found.set(b, { kind: b.kind, change: c(b, a!), codec: { from: b.codec, to: a!.codec }, samples: { from: b.samples, to: a!.samples } });
    }
  };
  take((b, a) => a.sha256 === b.sha256 && a.presentation === b.presentation && (!sync || sameStart(b, a)), () => "same");
  take((b, a) => a.sha256 === b.sha256, () => "presentation");
  take((b, a) => isCut(b, a), () => "cut");
  take(() => true, () => "changed");
  // In the input's track order, then any new tracks.
  return [
    ...before.map((b) => found.get(b) ?? { kind: b.kind, change: "removed" as const, codec: { from: b.codec }, samples: { from: b.samples } }),
    ...right.map((a) => ({ kind: a.kind, change: "added" as const, codec: { to: a.codec }, samples: { to: a.samples } })),
  ];
}

/** Starts within this many milliseconds are the same (rounding between timescales). */
const START_SLACK_MS = 2;

/**
 * Whether two tracks with the same samples start at the same time relative to
 * the video: equal, or for audio moved by exactly its first packet, which one
 * muxer shows as encoder priming and another hides.
 */
function sameStart(b: TrackSummary, a: TrackSummary): boolean {
  if (b.start === undefined || a.start === undefined) return b.start === a.start;
  const d = Math.abs(a.start - b.start);
  if (d <= START_SLACK_MS) return true;
  const p = b.firstSampleMs;
  return p !== undefined && p === a.firstSampleMs && Math.abs(d - p) <= START_SLACK_MS;
}

/** Hex characters per sample in TrackSummary.sampleHashes. */
const SAMPLE_HASH = 8;

/**
 * Whether `after` holds a run of `before`'s samples, in order and byte for
 * byte, with the same codec settings: a trim without re-encoding.
 */
function isCut(before: TrackSummary, after: TrackSummary): boolean {
  const whole = before.sampleHashes;
  const part = after.sampleHashes;
  if (!whole || !part || before.codec !== after.codec || before.setup !== after.setup) return false;
  if (part.length === 0 || part.length >= whole.length) return false;
  for (let i = whole.indexOf(part); i >= 0; i = whole.indexOf(part, i + 1)) if (i % SAMPLE_HASH === 0) return true;
  // WAV PCM is hashed in fixed blocks, and a cut at the end rarely falls on a block boundary:
  // the cut's last block is then shorter than a block and is the start of one of the original's.
  // Allow that one short block, as long as the original goes on past it. Its own bytes are not
  // compared, so a change inside the last 10 ms of a cut is not seen.
  if (after.shortLastBlock === true && before.shortLastBlock !== undefined && part.length >= 2 * SAMPLE_HASH) {
    const head = part.slice(0, -SAMPLE_HASH);
    for (let i = whole.indexOf(head); i >= 0; i = whole.indexOf(head, i + 1)) if (i % SAMPLE_HASH === 0 && i + head.length < whole.length) return true;
  }
  return false;
}

/**
 * What a track's samples are called: frames for video and for MP3 and FLAC
 * audio, blocks for WAV (hashed in fixed blocks of PCM), samples otherwise
 * (an MP4 or QuickTime sample).
 */
export function sampleUnit(kind: TrackSummary["kind"], codec?: string): string {
  if (kind === "video") return "frames";
  if (kind === "audio" && codec) {
    if (["mp3", "mp2", "mp1", "flac"].includes(codec)) return "frames";
    if (["pcm", "float", "adpcm"].includes(codec) || codec.startsWith("pcm-") || codec.startsWith("wav-")) return "blocks";
  }
  return "samples";
}

function describeEdit(changes: TrackChange[]): string {
  return changes
    .map((t) => {
      const unit = sampleUnit(t.kind, t.codec.to ?? t.codec.from);
      switch (t.change) {
        case "cut":
          return `${t.kind}: ${t.samples.to ?? 0} of ${t.samples.from ?? 0} ${unit} kept`;
        case "presentation":
          return t.kind === "audio"
            ? `audio: same ${unit}, played differently (codec settings, encoder delay and padding, timing or edit list)`
            : `${t.kind}: same ${unit}, shown differently (codec settings, timing, rotation, crop or edit list)`;
        case "same":
          return `${t.kind} unchanged`;
        case "removed":
          return `${t.kind} track removed`;
        case "added":
          return `${t.kind} track added`;
        default:
          return `${t.kind} changed`;
      }
    })
    .join(", ");
}

/** One short line per diagnosis: "video cut 10 → 7 (avc1), audio same (mp4a)". */
export function formatTrackChanges(changes: TrackChange[]): string {
  return changes
    .map((t) => {
      const codec = t.codec.from && t.codec.to && t.codec.from !== t.codec.to ? ` (${t.codec.from} → ${t.codec.to})` : ` (${t.codec.from ?? t.codec.to})`;
      const n = t.samples.from !== undefined && t.samples.to !== undefined && t.samples.from !== t.samples.to ? ` ${t.samples.from} → ${t.samples.to}` : "";
      return `${t.kind} ${t.change === "presentation" ? "shown differently" : t.change}${n}${codec}`;
    })
    .join(", ");
}

/** What the essence hash covers, in words, for a diagnosis line. */
export function essenceNoun(d: Diagnosis): string {
  if (!d.trackChanges) return "image data";
  return d.trackChanges.some((t) => t.kind === "video") ? "video and audio" : "audio";
}

/** Whether a carrier has a video track; an MP4 or QuickTime file whose tables couldn't be read is assumed to. */
function hasVideo(c: Observation["carrier"]): boolean {
  if (c.tracks) return c.tracks.some((t) => t.kind === "video");
  return c.format === "mp4" || c.format === "mov";
}

/** For a re-encode: name the tracks that came through untouched or went missing. */
function trackNote(changes: TrackChange[] | undefined): string {
  if (!changes) return "";
  const kept = changes.filter((t) => t.change === "same").map((t) => t.kind);
  const gone = changes.filter((t) => t.change === "removed").map((t) => t.kind);
  const codec = changes.find((t) => t.change === "changed" && t.codec.from && t.codec.to && t.codec.from !== t.codec.to);
  const notes = [
    codec ? `${codec.kind} ${codec.codec.from} to ${codec.codec.to}` : "",
    kept.length ? `${kept.join(" and ")} untouched` : "",
    gone.length ? `${gone.join(" and ")} removed` : "",
  ].filter(Boolean);
  return notes.length ? ` (${notes.join("; ")})` : "";
}

/**
 * Multiset diff of structural unit ids (e.g. "+APP0", "-APP1"), noting whether
 * each change sits before the first C2PA carrier in its file.
 */
export function diffStructure(before: StructureUnit[], after: StructureUnit[]): StructuralChange[] {
  const firstCarrier = (units: StructureUnit[]) => {
    const i = units.findIndex((u) => u.c2pa);
    return i === -1 ? Number.POSITIVE_INFINITY : i;
  };
  const fb = firstCarrier(before);
  const fa = firstCarrier(after);
  const count = (units: StructureUnit[], limit: number) => {
    const m = new Map<string, number>();
    units.forEach((u, i) => {
      if (i < limit) m.set(u.id, (m.get(u.id) ?? 0) + 1);
    });
    return m;
  };
  const changes: StructuralChange[] = [];
  const push = (mb: Map<string, number>, ma: Map<string, number>, beforeCarrier: boolean) => {
    const ids = new Set([...mb.keys(), ...ma.keys()]);
    for (const id of ids) {
      const d = (ma.get(id) ?? 0) - (mb.get(id) ?? 0);
      for (let k = 0; k < Math.abs(d); k++) changes.push({ kind: d > 0 ? "added" : "removed", id, beforeCarrier });
    }
  };
  // Prefix up to the carrier (where offsets matter), then the remainder.
  const headLimit = Number.isFinite(fb) && Number.isFinite(fa);
  if (headLimit) {
    push(count(before, fb), count(after, fa), true);
    push(
      count(before.slice(fb), Number.POSITIVE_INFINITY),
      count(after.slice(fa), Number.POSITIVE_INFINITY),
      false,
    );
  } else {
    push(count(before, Number.POSITIVE_INFINITY), count(after, Number.POSITIVE_INFINITY), false);
  }
  return changes;
}
