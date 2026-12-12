import type { Cause, Diagnosis, Observation, Severity, StructuralChange, StructureUnit } from "./types.js";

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
/**
 * Why the credential changed between `prev` and `next`. `earlier` holds the
 * observations before `prev`, so a re-sign whose parent is an older asset
 * (for example `parent: original` after a resize) is recognised as such.
 */
export function diagnose(prev: Observation, next: Observation, earlier: Observation[] = []): Diagnosis {
  const a = prev.verification;
  const b = next.verification;
  const ca = prev.carrier;
  const cb = next.carrier;

  const essenceChanged =
    ca.essenceSha256 && cb.essenceSha256 && ca.format === cb.format ? ca.essenceSha256 !== cb.essenceSha256 : null;
  const pixelsChanged = prev.pixels && next.pixels ? prev.pixels.sha256 !== next.pixels.sha256 : null;
  const profileChanged = prev.pixels && next.pixels ? (prev.pixels.icc ?? null) !== (next.pixels.icc ?? null) : null;
  const profileNote = profileChanged ? ` It also ${!next.pixels?.icc ? "removed" : !prev.pixels?.icc ? "added" : "changed"} the colour profile, so the picture may display differently.` : "";
  const storeChanged =
    ca.c2pa.storeSha256 && cb.c2pa.storeSha256 ? ca.c2pa.storeSha256 !== cb.c2pa.storeSha256 : null;
  const formatChanged = ca.format !== cb.format ? { from: ca.format, to: cb.format } : undefined;
  const structuralChanges = diffStructure(ca.structure, cb.structure);

  const base = {
    from: prev.step,
    to: next.step,
    essenceChanged,
    pixelsChanged,
    profileChanged,
    storeChanged,
    structuralChanges,
    ...(formatChanged ? { formatChanged } : {}),
  };
  const out = (cause: Cause, severity: Severity, summary: string, remediation?: string): Diagnosis => ({
    ...base,
    cause,
    severity,
    summary,
    ...(remediation ? { remediation } : {}),
  });

  if (b.unsupported) {
    return out("unsupported", "warning", `The output of "${next.step}" could not be evaluated: ${b.error ?? "unsupported asset"}.`);
  }

  if (ca.fileSha256 === cb.fileSha256) {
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

  // The credential is gone.
  if (!hasCredential) {
    // A decoded difference outranks the essence hash, which can miss how a file assembles its picture.
    if (essenceChanged === false && pixelsChanged !== true) {
      return out(
        "stripped-container-only",
        "error",
        `"${next.step}" removed the C2PA carrier without changing the coded image data.${profileNote}`,
        "The coded image data is byte-identical, so either the step only rewrote metadata or it re-encoded with the same encoder settings. If it only rewrites metadata, configure it to keep the C2PA carrier. If it decodes and re-encodes, sign the output with the input as a parent ingredient.",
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
    return out(
      "stripped-and-reencoded",
      "error",
      `"${next.step}" re-encoded the image${conv} and dropped the credential.`,
      "A transformed image needs a new manifest. Sign the output with the input attached as a parent ingredient (c2pa.opened plus an action such as c2pa.resized or c2pa.transcoded), or keep and serve the original alongside the derivative.",
    );
  }

  if (b.presence === "remote" && !cb.c2pa.present) {
    const ref = cb.xmp.provenanceUrl ?? b.remoteUrl;
    return out(
      "converted-to-remote",
      "info",
      `"${next.step}" ${a.presence === "remote" ? "kept" : "dropped the embedded manifest but kept"} a remote manifest reference${ref ? ` (${ref})` : ""}. It was not fetched, so this output was not verified.`,
      "Make sure the remote manifest is reachable and still validates for this exact output.",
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
  if (storeChanged === false) {
    if (essenceChanged === false && pixelsChanged !== true) {
      const moved = structuralChanges.filter((c) => c.beforeCarrier).map((c) => `${c.kind === "added" ? "+" : "-"}${c.id}`);
      const where = moved.length ? ` (${moved.join(", ")} before the manifest)` : "";
      return out(
        "carried-container-rewritten",
        "error",
        `"${next.step}" kept the manifest and the image data, but rewrote the container${where}, so the data hash no longer lines up. The credential now reads as tampered.${profileNote}`,
        "Stop the step from inserting, removing or reordering segments ahead of the manifest, or re-sign the output with the input as a parent ingredient.",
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
    return out(
      "carried-reencoded",
      "error",
      `"${next.step}" changed the coded image data (a re-encode or an edit) but kept the old manifest unchanged. The credential now reads as tampered, which is worse than having none.`,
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
