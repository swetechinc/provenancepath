# ProvenancePath

**Find where Content Credentials break in your media pipeline, and why.**

ProvenancePath is an open-source testing framework for digital content provenance ([C2PA](https://c2pa.org) Content Credentials). It runs signed media through the steps your platform uses (upload, resize, transcode, CDN, download), verifies the result after every step with the official C2PA engine, and tells you which step lost or broke the credential, what exactly it did to the file, and how to fix it.

> Status: early development (`0.1.0-alpha`). Round 1 of v0.1 is in place: result model, verifier, fixture factory, carrier forensics and step diagnosis. The pipeline runner, CLI and GitHub Action come next. See [docs/roadmap.md](docs/roadmap.md).

## Why

A Content Credential is cryptographically bound to the exact bytes of a file. Almost every image tool breaks that binding, but they break it in different ways, and the difference matters:

| Operation (measured with the official engine) | What happens |
|---|---|
| Plain byte copy | Credential verified |
| sharp 0.35 resize or re-encode (with or without `keepMetadata()`) | Credential removed |
| Pillow 13, ffmpeg re-encode | Credential removed |
| ImageMagick 6.9 JPEG re-encode or resize | **Old manifest kept, now fails validation: the image reads as tampered** |
| A segment inserted ahead of the manifest, pixels untouched | **Manifest kept, data hash no longer lines up: reads as tampered** |
| Re-signed with the original as a parent ingredient | New valid credential that links to the original |

A verifier that only says "valid", "invalid" or "missing" cannot tell these apart. ProvenancePath can, because it combines the cryptographic result with its own analysis of the file container.

## What is different about it

- **Carrier forensics.** Its own parsers for where credentials live (JPEG APP11/JUMBF, including stores split across many segments; PNG `caBX`; WebP `C2PA`; XMP `dcterms:provenance`). It hashes the coded image data separately from metadata, so it can tell "only metadata was rewritten" from "the image was re-encoded".
- **Step diagnosis.** For each step it names the cause (`stripped-container-only`, `stripped-and-reencoded`, `carried-container-rewritten`, `carried-reencoded`, `re-signed`, `replaced`, ...) with a concrete remediation.
- **Multi-axis results.** Presence, integrity, trust and lineage are recorded separately. Verdicts (`verified`, `untrusted`, `missing`, `stripped`, `broken`, `re-signed`, `unsupported`) are derived by explicit rules. A missing credential is never treated as evidence that content is human-made.
- **Fixture factory.** Generates a license-clean matrix of signed test media with a throwaway test CA: AI-generated, AI-edited and captured content, untrusted signers, tampered and stripped files, re-signed derivatives, and stores larger than one JPEG segment. Every file comes with its expected result.
- **Local-first.** Runs on your machine or in CI. No media leaves it. Remote manifest fetching is off by default.

## Packages

| Package | Purpose |
|---|---|
| [`@provenancepath/core`](packages/core) | Result model, verdict rules, step diagnosis |
| [`@provenancepath/forensics`](packages/forensics) | Container parsers, store extraction, strip and tamper helpers |
| [`@provenancepath/verifier-c2pa`](packages/verifier-c2pa) | Verifier on the official c2pa-rs engine via `@contentauth/c2pa-node` |
| [`@provenancepath/fixtures`](packages/fixtures) | Test CA, signing helpers, fixture matrix generator |

## Quick look

```ts
import { readFile } from "node:fs/promises";
import sharp from "sharp";
import { diagnose } from "@provenancepath/core";
import { inspect } from "@provenancepath/forensics";
import { C2paVerifier } from "@provenancepath/verifier-c2pa";
import { generateFixtures } from "@provenancepath/fixtures";

await generateFixtures({ outDir: "./fixtures" });
const verifier = new C2paVerifier({ trustAnchors: await readFile("./fixtures/trust/anchors.pem", "utf8") });

const observe = async (step: string, bytes: Uint8Array) => ({
  step,
  carrier: inspect(bytes),
  verification: await verifier.verify(bytes),
});

const original = await readFile("./fixtures/jpeg/captured.jpg");
const resized = await sharp(original).resize(400).jpeg().toBuffer();

const d = diagnose(await observe("upload", original), await observe("resize", resized));
console.log(d.cause);        // "stripped-and-reencoded"
console.log(d.remediation);  // sign the output with the input as a parent ingredient, or keep the original
```

## Development

Requires Node 22.12 or later and pnpm.

```sh
pnpm install
pnpm build
pnpm test
```

The tests sign real files and verify them with the real C2PA engine. Nothing is mocked. One test also runs ImageMagick when `convert` is installed.

## Scope and limits

- Formats: JPEG, PNG and WebP today. Video, AVIF and HEIC are planned.
- ProvenancePath tests and explains. It does not sign production content or manage production keys.
- It produces engineering evidence. It does not certify compliance with any law, including California's AI Transparency Act; have counsel review how you use its output.

## License

Apache License 2.0. See [LICENSE](LICENSE).
