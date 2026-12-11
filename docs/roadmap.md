# Roadmap to v0.1

v0.1 is built in rounds. Each round ends with tests on real signed media, a self-review, and an entry in [lessons.md](lessons.md).

## Round 1: foundations (done)

- Result model with separate axes (presence, integrity, trust, lineage) and derived verdicts.
- `C2paVerifier` on the official c2pa-rs engine via `@contentauth/c2pa-node`; trust is `unknown` when no trust policy is configured; remote manifest fetch and OCSP are off by default.
- Carrier forensics for JPEG (multi-segment APP11/JUMBF), PNG (`caBX`) and WebP (`C2PA`), XMP provenance pointers, and a hash of coded image data that ignores metadata.
- Step diagnosis with named causes and remediation text.
- Fixture factory: in-process test CA, nine cases across three formats, index with expected results.

## Round 2: run pipelines (done)

- `provenancepath.yml` config (validated), pipeline runner with first-break localization.
- Adapters: `copy`, `sharp`, `imagemagick`, `command` (no shell), `http` (opt-in network), `simulate`.
- Expectations on verdict, cause, excluded causes and digital source type, at the last step, every step or a named step.
- Reporters: terminal, JSON, JUnit XML, Markdown, self-contained HTML.
- CLI: `test`, `inspect`, `diff`, `fixtures`, `init`.

## Round 3: lineage, disclosure, regression (done)

- Lineage check: a re-signed output's embedded parent manifest must be byte-identical to the manifest on the earlier asset we hold.
- Disclosure classifier: AI-generated, AI-modified, synthetic, captured, other or unknown, from the active manifest or its ingredient chain.
- `resign` step, so a pipeline can test the recommended fix end to end.
- Baselines: CI fails only on new regressions.
- GitHub Action (composite), with a self-test job in CI.

## Round 4: Compatibility Index and release candidate

- Benchmark matrix (sharp, ImageMagick 6 and 7, Pillow, libvips CLI, ffmpeg, cwebp, jpegtran, exiftool) run in CI with pinned versions, published as data.
- Documentation site and examples.

## Later

Video and audio (ISO BMFF, MP4), AVIF and HEIC, remote manifests and soft bindings (watermarks), a runtime gateway, a React badge and viewer, hosted monitoring.
