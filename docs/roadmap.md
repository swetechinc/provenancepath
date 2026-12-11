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

## Round 4: compatibility matrix (done) and release candidate

- `provenancepath compat`: probes sharp, ImageMagick, libvips, Pillow, FFmpeg, jpegtran, cwebp, ExifTool and OptiPNG and measures each one with the reference engine. Measured in CI on every pull request; results in [compatibility.md](compatibility.md). (done)
- Next: show lineage and disclosure in the terminal and HTML reports, a decoded-pixel comparison for lossless tools, more tools (Squoosh, AVIF/HEIC encoders, cloud image CDNs through `http`), and a first npm release candidate once you approve publishing.

## Later

Video and audio (ISO BMFF, MP4), AVIF and HEIC, remote manifests and soft bindings (watermarks), a runtime gateway, a React badge and viewer, hosted monitoring.
