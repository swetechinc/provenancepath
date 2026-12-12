import { createRequire } from "node:module";
import { Builder, Context, LocalSigner } from "@contentauth/c2pa-node";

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
  const builder = await Builder.withJsonAsync({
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
  const out: { buffer: Buffer | null } = { buffer: null };
  builder.sign(localSigner(opts.signer), { buffer: Buffer.from(bytes), mimeType }, out as never);
  if (!out.buffer) throw new Error("signing produced no output");
  return out.buffer;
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
  await builder.addIngredient(
    JSON.stringify({ title: opts.parentTitle ?? "parent", relationship: "parentOf", label: "parent" }),
    { buffer: Buffer.from(parent), mimeType: parentMime },
  );
  const out: { buffer: Buffer | null } = { buffer: null };
  builder.sign(localSigner(opts.signer), { buffer: Buffer.from(derived), mimeType }, out as never);
  if (!out.buffer) throw new Error("signing produced no output");
  return out.buffer;
}
