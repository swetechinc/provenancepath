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

## Round 5: real files and real services (done)

- A pinned corpus of real signed files checked in CI: Bing Image Creator, ChatGPT, Nikon, C2PA conformance samples, MP4 and HEIC.
- Several trust lists at once (C2PA trust list plus the interim Verify list); certificate and ingredient problems reported apart from tampering; free-text AI labels.
- AVIF fixtures, and AVIF, HEIC and MP4 forensics; GIF, TIFF and SVG recognised.
- `http` steps for services that fetch by URL, measured on Next.js Image, Thumbor and an upload server ([compatibility.md](compatibility.md#services-2026-12-11)).
- Next: a decoded-pixel comparison for lossless tools, real Gemini and Firefly samples, and a release candidate when you say so.

## Round 6: services in CI

- A workflow starts Next.js 16.5.1, Thumbor 7.8.0 and the sharp upload server on every pull request, runs each example and compares it with a committed baseline (288 cases). It fails when a service breaks credentials differently, stops breaking them, or a recorded case no longer runs, so the docs can't go stale.

## Round 7: pixels and real AI images

- A decoded-pixel fingerprint for every image, and two new causes: `stripped-lossless` and `carried-lossless`. It showed that OptiPNG and `jpegtran -optimize` keep every pixel yet make a credential read as tampered, and that Thumbor re-compresses PNGs it was asked not to change.
- Real Adobe Firefly and Google (Gemini app, C2PA 2.2 conformance) images in the corpus, run through a lossless optimizer in CI.
- Disclosure: an edit declared on top of an AI-generated parent no longer hides the AI origin.

## Round 8: credentials that outlive their certificates

- The C2PA time-stamp authority trust list (`--tsa`, `trust.timestampAnchors`). With it, Google's expired C2PA 2.2 samples verify again, and the Gemini image will still verify after February 2027.
- Every result reports the timestamp (`trusted`, `untrusted`, `invalid`, `unchecked`), `inspect` warns when a verified credential has an expiry date hidden in it, and a `timestamp` expectation checks that a pipeline's own re-signed credentials will last.
- Next: a release candidate when you say so.

## Round 9: AVIF, HEIC and credential history

- AVIF and HEIC in the tool matrix: avifenc, heif-enc, sharp and ImageMagick drop the credential when they write AVIF or HEIC; ExifTool breaks an AVIF credential the way it breaks a JPEG one.
- HEIF and AVIF image data is hashed per image item, so a tool that only adds metadata reads as a container rewrite, not a re-encode.
- A credential history in `inspect`, its JSON and the HTML report: every manifest from the newest back to the original.
- Not done: hosted image CDNs, which need an account or a network this project's machine could not reach. Next: those, when there is an account to test with, and a release candidate when you say so.

## Round 10: MP4 video

- MP4 fixtures: a signed 2-second H.264 and AAC clip in every fixture case.
- Each track's frames and audio packets are hashed through its sample tables, with how they are shown (codec settings, rotation, timing, edit list) hashed beside them. A remux, fast start or fragmented MP4 reads as unchanged media; a trim, a speed change, a rotation or a dropped track without re-encoding is named (`stripped-and-edited`, `carried-edited`).
- Stripping rewrites the chunk offsets (`stco`, `co64`), encryption data offsets (`saio`), fragment base offsets and the fragment index, so a stripped MP4 still plays.
- FFmpeg, qt-faststart, MP4Box and ExifTool on MP4 in the tool matrix: FFmpeg drops the credential even on a plain remux; qt-faststart, MP4Box interleaving and ExifTool keep it but break it.
- Next: MOV, audio-only files and an HLS or DASH packager, and a release candidate when you say so. (MOV and packaging: Round 11.)

## Release candidate 0.1.0-rc.1

- Every package is versioned `0.1.0-rc.1`, with a README, the license, npm metadata and provenance publishing. A new unscoped `provenancepath` package installs the command, so `npx provenancepath` works.
- The CLI and the fixtures' claim generator read their version from their own package, so it can't drift from what was published.
- `scripts/pack-smoke.sh`, run in CI, packs every package as it would be published, installs the `provenancepath` package alone into an empty project with npm, with its dependencies resolved to the other tarballs, and runs the installed command through the re-sign example. A test checks that only that package declares the command.
- A release workflow publishes on a version tag only. An unprivileged job checks the tag against every package version, runs the tests and packs the tarballs; a second job in the protected `npm` environment publishes those tarballs with `--ignore-scripts`, dependencies first, skipping any already published. Third-party install scripts never run next to the npm token. See [releasing](releasing.md) and the [changelog](../CHANGELOG.md).
- Not done: publishing. It needs an npm organization and token, and a tag, which are a maintainer's decision.

## Round 11: MOV and streaming

- QuickTime MOV: read, stripped and tampered like MP4, with signed MOV fixtures. QuickTime's sound entry versions, `wave` box, default channel layouts and video entry vendor fields are read past, so MOV to MP4 with `-c copy` reads as unchanged media.
- A signed fragmented MP4 fixture (`fixtures --cases fragmented`).
- A `package` step that runs FFmpeg HLS, MP4Box DASH or your own packager, reads the HLS playlist or DASH manifest back (master playlists, byte ranges, SegmentTemplate with `$Number$` or `$Time$` and a SegmentTimeline, SegmentList, SegmentBase, BaseURL), verifies init segment plus segments, and counts C2PA boxes in each. Paths must stay inside the packager's output; MPEG-TS and encrypted streams are refused with a reason.
- MOV and both packagers in the tool matrix: both packagers drop the credential; MP4Box interleaving a MOV drops its AAC configuration.
- Not done: checking stream reading against a stream signed with per-segment Merkle proofs. The C2PA engine used here cannot sign one, and the reference command-line tool that can (`c2patool`) was not installed for this round. Next: that, audio-only files, and publishing when you say so.

## Round 12: signed streams

- Streams signed segment by segment are verified segment by segment: the BMFF exclusion hash and Merkle proof algorithms of the C2PA library (`c2pa-rs` 0.92), ported to TypeScript with a bounded CBOR reader, check the init segment's hash and each segment's proof, which the engine binding (`c2pa-node`) cannot do. On top, every signed segment must be there once and in order.
- HLS and DASH streams signed by `c2patool` 0.29.1 are committed as test fixtures, made by `scripts/make-signed-streams.sh`, so the tests need neither `c2patool` nor a key.
- Playlists as inputs and as `inspect` and `diff` arguments. New diagnoses for joining a signed stream into one file, remuxing it and re-packaging it.
- [examples/signed-stream](../examples/signed-stream): a packager that signs with `c2patool -p`, read as `re-signed` with verified lineage.
- Not done: audio-only files, live playlists, and a signer of its own (ProvenancePath tests signers; it does not replace them). Next: publishing when you say so.

## Round 13: audio files

- MP3, WAV, FLAC and M4A, the four audio formats the C2PA engine used here signs. Each file is read as one audio track: MPEG frames (with the Xing or Info frame's encoder delay and padding as timing), FLAC frames found by their CRC-8 and CRC-16, WAV PCM in 10 ms blocks, M4A through the MP4 reader. ID3v2 tags are parsed (versions 2.2 to 2.4, unsynchronisation, footers) to find the `GEOB` frame that holds the credential.
- Signed audio fixtures, with tampered, stripped and derived cases; the base MP3, FLAC and M4A are committed and WAV is generated.
- Audio tools in the tool matrix, measured before the diagnosis was written: tag edits, gain changes, re-encodes, cuts and remuxes across FFmpeg, SoX, LAME, id3v2, eyeD3, Mutagen, MP3Gain, the FLAC tools, MP4Box and ExifTool.
- Diagnoses name audio as audio: a tag edit after signing, a re-encode, a cut, and the fix for each.
- Not done: Ogg, Opus and AIFF (not signed by the engine), and a WAV cut that does not start on a 10 ms boundary, which reads as re-encoded. Next: publishing when you say so.

## Round 14: remote manifests

- Remote manifests and sidecars verified against their manifest, read from a local folder or fetched over HTTPS with address checks on every hop (public addresses only, hosts you list, HTTPS on port 443, redirects checked, size and time capped). A folder lookup cannot leave the folder.
- The link found where it lives: XMP `dcterms:provenance` in the file, or an HTTP `Link` header on an `http` step's response.
- Signed `remote` and `sidecar` fixtures for every format, and a remote table in the tool matrix, measured before the diagnosis was written.
- Diagnoses that follow the link: lost, kept on a changed file, never looked up, or a sidecar left behind.
- Not done: `simulate: strip` does not remove the XMP link; soft bindings, which are how C2PA finds a manifest when the link is gone (done in Round 15). Next: publishing when you say so.

## Round 15: soft bindings

- ISCC fingerprints (ISO 24138, `io.iscc.v0`) in TypeScript, ported from `iscc-core` and checked bit for bit against it and `iscc-sdk`, Pillow's image normalisation included, on committed test vectors.
- The `c2pa.soft-binding` assertion made at signing and read back by `inspect`; signed `soft-binding` fixtures.
- Finding a manifest again: a local index, a client for the C2PA Soft Binding Resolution API that sends only the fingerprint, and a local test server for that API. Each manifest found is checked against the file, and reported as a lead, not proof.
- A `findable` expectation and a fingerprint table in the tool matrix, measured before the docs were written: every image operation measured keeps the picture findable.
- Not done: watermarks such as TrustMark are matched by recorded value but not embedded or decoded (no TrustMark model runs here, and a published benchmark found its blind detector flagging 6 to 15 percent of unmarked images); OAuth 2.0 for resolution services. Next: publishing when you say so.

## Release candidate 0.1.0-rc.2

- Every package is versioned `0.1.0-rc.2`. rc.1 was never published, so rc.2 is the first version on npm; the changelog says so and lists what came after rc.1.
- Checked as a user would get it: every package packed, installed from the tarballs with npm into an empty project, and the README's examples run there (the quick-look library code, the starter config, the soft binding commands and library example). No package holds a key, a test or a fixture it does not need; `@provenancepath/softbinding` carries the notices for the code it ports.
- `npm audit` on the published dependencies: two advisories, both in the C2PA engine binding's install script (`unzipper`, `glob`), on code paths that script does not use. Recorded as a known issue in the changelog.
- Published December 13, 2026: all 9 packages on npm under the `next` tag, each with provenance that links it to the release run, the `v0.1.0-rc.2` tag and a GitHub pre-release. The first two release runs failed before publishing anything (see [lessons](lessons.md)); both steps are now run by tests on every pull request.

## 0.1.0

- The first stable release, at the same version in all nine packages, on npm's `latest` tag; the README and changelog no longer say `@next`.
- Since rc.2: `--c2pa-trust` checks real files against the official C2PA trust lists with nothing to download first; `init --template` starts from the kind of pipeline you have; `inspect` and `diff` take a URL and show what each browser gets; clearer errors for a missing config or trust file.
- The release is ready for npm trusted publishing (no stored token), every GitHub Action is pinned by commit, and the repository's dependency alerts are fixed.

## 0.2.0

Finding a credential again, and showing it. All ten packages at `0.2.0`; `@provenancepath/badge` is new.

### Service report

- Seven more image servers and CMSs measured with signed fixtures and checked in CI against pinned container images: imgproxy, imagor, Imaginary, imageproxy, WordPress, Ghost and Directus. [docs/services.md](services.md) sums up all ten with the setting that keeps the credential for each.

### Audio and video fingerprints

- ISCC Audio-Code and Video-Code, read with `fpcalc` and FFmpeg and checked bit for bit against `iscc-sdk` 0.9.7, so `lookup` finds a transcoded audio or video file again.

### Watermarks

- A watermark plug-in: an outside command that decodes a watermark (and embeds one, for test files), run without a shell, with a timeout, and checked against a small JSON contract. Set in `provenancepath.yml` (`watermark:`) or with `--watermark-decoder` and `--watermark-encoder`.
- `lookup` decodes the watermark and looks the manifest up by it, in the index and at resolution services, beside the fingerprint; it says which way found each manifest, and counts one only when the manifest records the same watermark.
- A `watermark` expectation (`kept`, `lost`, `changed` or `not-checked`), and a `watermark` fixture case marked by the encoder before signing.
- Adobe TrustMark wrappers and a measurement in [examples/trustmark](../examples/trustmark): what common image steps do to the watermark, and how often TrustMark reads one in unmarked images. Its models download from Adobe, so it runs only in CI, on pull requests that touch watermark code. First two runs: kept through 33 of 42 steps, read in 2 of 97 unmarked images.
- Not done: a baseline for TrustMark; other watermarks; watermarks in video and audio.

### Badge

- `@provenancepath/badge`: a React badge, details panel and media wrapper that show a file's Content Credential to visitors, from `inspect --json`. A summary module with no React (`toSummary`, `describe`) lets a server send a page only a few hundred bytes of JSON.
- Six states, each worded and tested: signer on the trust list, signer unknown or not checked, changed after signing (which a harmless metadata rewrite causes too), expired certificate without a trusted timestamp, no credential ("This doesn't say how it was made."), and not checked. No state says "authentic", "real" or "safe".
- The AI label from the IPTC digital source type, with where it came from: the latest manifest, an ingredient (Google's transcodes declare only `algorithmicallyEnhanced` on an AI-generated parent), or free text only. A changed file's panel still says what its credential declared, marked as no longer reliable.
- Tested on the fixtures' real `inspect` output, on the corpus's expired Google and Nikon files, rendered on the server and driven in a DOM. [examples/badge](../examples/badge) builds a page with every state.
- Not done: an expired-certificate fixture (the C2PA engine refuses to sign with an expired certificate, so the test uses the corpus and a fixture's output with the engine's expired codes), translations, and a visual check in real browsers.

## 0.2.1

- Fixes only, at the same version in all ten packages: the badge stays readable on narrow pictures, and regular expressions that a long, crafted input could make slow are plain scans.
- The README shows the badge in every state, from pictures CI takes of the demo page in Chrome.

## Later

A runtime gateway, hosted monitoring.
