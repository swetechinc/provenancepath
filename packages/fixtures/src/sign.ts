import { createRequire } from "node:module";
import { Builder, Context, LocalSigner, Reader } from "@contentauth/c2pa-node";

/**
 * Signing never touches the network: c2pa-node's default Context would fetch a
 * remote manifest named in an ingredient's XMP, which a crafted input could
 * point at an internal address.
 */
export function offlineContext(): InstanceType<typeof Context> {
  return new Context({ verify: { remoteManifestFetch: false, ocspFetch: false } });
}
import type { MediaFormat } from "@provenancepath/core";
import { mimeTypeOf, sniffFormat } from "@provenancepath/core";
import type { TestSigner } from "./testCa.js";

/** IPTC digital source types used to describe how content was made. */
export const DIGITAL_SOURCE_TYPES = {
  "ai-generated": "http://cv.iptc.org/newscodes/digitalsourcetype/trainedAlgorithmicMedia",
  "ai-edited": "http://cv.iptc.org/newscodes/digitalsourcetype/compositeWithTrainedAlgorithmicMedia",
  captured: "http://cv.iptc.org/newscodes/digitalsourcetype/digitalCapture",
  composite: "http://cv.iptc.org/newscodes/digitalsourcetype/composite",
} as const;
export type SourceType = keyof typeof DIGITAL_SOURCE_TYPES;

/** Any PEM certificate chain and PKCS#8 private key (ES256). */
export type PemSigner = Pick<TestSigner, "certChainPem" | "privateKeyPem">;

export interface SignOptions {
  signer: PemSigner;
  title?: string;
  sourceType?: SourceType;
  /** Extra assertions, e.g. to make a manifest large enough to span several JPEG segments. */
  extraAssertions?: Array<{ label: string; data: unknown }>;
}

/** Names the fixture generator in each manifest, at this package's own version. */
export const CLAIM_GENERATOR = {
  name: "provenancepath-fixtures",
  version: (createRequire(import.meta.url)("../package.json") as { version: string }).version,
};

function mime(bytes: Uint8Array): { format: MediaFormat; mimeType: string } {
  const format = sniffFormat(bytes);
  const mimeType = mimeTypeOf(format);
  if (!mimeType) throw new Error("cannot sign: unsupported media format");
  return { format, mimeType };
}

function localSigner(s: PemSigner) {
  return LocalSigner.newSigner(Buffer.from(s.certChainPem), Buffer.from(s.privateKeyPem), "es256");
}

/** Sign a freshly created asset (no parent) with a c2pa.created action. */
export async function signCreated(bytes: Uint8Array, opts: SignOptions): Promise<Buffer> {
  const { mimeType } = mime(bytes);
  const builder = await createdBuilder(opts);
  const out: { buffer: Buffer | null } = { buffer: null };
  builder.sign(localSigner(opts.signer), { buffer: Buffer.from(bytes), mimeType }, out as never);
  if (!out.buffer) throw new Error("signing produced no output");
  return out.buffer;
}

/**
 * Sign a freshly created asset, keeping the manifest out of the file. With a
 * URL, the file gets a link to it (XMP dcterms:provenance) and the manifest is
 * meant to be served there; without one, the file is unchanged and the
 * manifest is a sidecar.
 */
export async function signDetached(bytes: Uint8Array, opts: SignOptions & { url?: string }): Promise<{ asset: Buffer; manifest: Buffer }> {
  const { mimeType } = mime(bytes);
  const builder = await createdBuilder(opts);
  builder.setNoEmbed(true);
  if (opts.url) builder.setRemoteUrl(opts.url);
  const out: { buffer: Buffer | null } = { buffer: null };
  const manifest = builder.sign(localSigner(opts.signer), { buffer: Buffer.from(bytes), mimeType }, out as never);
  if (!out.buffer) throw new Error("signing produced no output");
  return { asset: out.buffer, manifest: Buffer.from(manifest) };
}

async function createdBuilder(opts: SignOptions) {
  return Builder.withJsonAsync({
    claim_generator_info: [CLAIM_GENERATOR],
    title: opts.title ?? "fixture",
    assertions: [
      {
        label: "c2pa.actions",
        data: {
          actions: [
            {
              action: "c2pa.created",
              digitalSourceType: DIGITAL_SOURCE_TYPES[opts.sourceType ?? "captured"],
            },
          ],
        },
      },
      ...(opts.extraAssertions ?? []),
    ],
  } as never, offlineContext());
}

/**
 * Sign a derived asset: the parent (with its own credential) becomes the
 * parentOf ingredient, and the listed actions describe what changed.
 */
export async function signDerived(
  derived: Uint8Array,
  parent: Uint8Array,
  opts: SignOptions & {
    actions: string[];
    parentTitle?: string;
    /** Digital source type URI to repeat on the c2pa.opened action, so the disclosure is visible in the new active manifest. */
    sourceTypeUri?: string;
    /**
     * The parent's manifest store, when it is kept outside the parent (a
     * sidecar or a remote manifest). Without it the engine sees a parent with
     * no credential and the new manifest has no history.
     */
    parentManifest?: Uint8Array;
  },
): Promise<Buffer> {
  const { mimeType } = mime(derived);
  const parentMime = mime(parent).mimeType;
  const builder = await Builder.withJsonAsync({
    claim_generator_info: [CLAIM_GENERATOR],
    title: opts.title ?? "derived fixture",
    assertions: [
      {
        label: "c2pa.actions",
        data: {
          actions: [
            {
              action: "c2pa.opened",
              parameters: { ingredientIds: ["parent"] },
              ...(opts.sourceTypeUri ? { digitalSourceType: opts.sourceTypeUri } : {}),
            },
            ...opts.actions.map((action) => ({ action })),
          ],
        },
      },
      ...(opts.extraAssertions ?? []),
    ],
  } as never, offlineContext());
  const ingredient = { title: opts.parentTitle ?? "parent", relationship: "parentOf", label: "parent" };
  if (opts.parentManifest) {
    // The engine reads an ingredient's credential only from inside its bytes, so a
    // detached one is checked against the parent here and attached as manifest data,
    // with the result of that check, as the engine does for an embedded one.
    const store = Buffer.from(opts.parentManifest);
    const reader = await Reader.fromManifestDataAndAsset(store, { buffer: Buffer.from(parent), mimeType: parentMime }, offlineContext());
    const read = reader.json() as unknown as { active_manifest?: string; validation_results?: unknown };
    await builder.addResource("parent.c2pa", { buffer: store, mimeType: "application/c2pa" });
    await builder.addIngredient(
      JSON.stringify({
        ...ingredient,
        format: parentMime,
        ...(read.active_manifest ? { active_manifest: read.active_manifest } : {}),
        ...(read.validation_results ? { validation_results: read.validation_results } : {}),
        manifest_data: { format: "application/c2pa", identifier: "parent.c2pa" },
      }),
    );
  } else {
    await builder.addIngredient(JSON.stringify(ingredient), { buffer: Buffer.from(parent), mimeType: parentMime });
  }
  const out: { buffer: Buffer | null } = { buffer: null };
  builder.sign(localSigner(opts.signer), { buffer: Buffer.from(derived), mimeType }, out as never);
  if (!out.buffer) throw new Error("signing produced no output");
  return out.buffer;
}
