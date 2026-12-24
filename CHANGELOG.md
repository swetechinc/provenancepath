# Changelog

## 0.2.1

A maintenance release: the badge now reads properly on narrow pictures, and long, crafted playlists, manifests and trust files no longer slow a check down. There are no new commands or settings.

**Install:** `npx provenancepath` (or `npm install -g provenancepath`), Node 22.12 or later; the badge is `npm install @provenancepath/badge`. The GitHub Action is `swetechinc/provenancepath@v0.2.1`.

### New since 0.2.0

- **Badge on narrow pictures** ([`@provenancepath/badge`](packages/badge)): the icon and each phrase stay whole, and the state ("changed after signing") moves to its own line instead of each phrase breaking into columns. If your own CSS reaches inside the badge, check it: the icon and "Content Credentials" now sit in a `.ppb-badge-label` element, which also draws the dot that `.ppb-badge-state` used to draw.
- **Crafted input**: regular expressions that a long, crafted input could make slow are now plain scans. They read HLS attribute lists, DASH manifests, PEM blocks in trust settings, a remote manifest URL's path, ISCC codes and a resolver's base path. Ordinary files read the same as before.
- **Broken DASH manifests**: a comment, processing instruction or CDATA section that is never closed now ends the manifest there. Before, the elements after it were still read.
- **Badge pictures**: the README shows the badge [in every state](docs/images/badge-states.png), and CI takes fresh pictures of the demo page on every pull request.
- **For contributors**: `scripts/fetch-corpus.mjs` gives up on a request after 60 seconds, carries on past a trust list or file it can't download, and ends by naming what is missing and what to do next. The test server that stands in for an image optimizer fetches only from 127.0.0.1.

### Known issues

- Installing still pulls in `@contentauth/c2pa-node` 0.12.3 and its install script. `npm audit` now reports one advisory for it, `unzipper` 0.10 (GHSA-2756-j7rr-9464), on a code path the install script does not use (see rc.2 below); the `glob` advisory listed there no longer applies to the version it installs.
- TrustMark is measured only in CI, because its models download from Adobe's server, and has no baseline yet. Audio and video codes were compared bit for bit with FFmpeg 6.1.1 and `fpcalc` 1.5.1 only.
- The badge's demo page is now drawn in Chrome in CI, but the React component itself is still tested only on the server and in a simulated DOM.

## 0.2.0

Finding a credential again, and showing it: audio and video can now be found again by fingerprint, watermarks by a plug-in such as Adobe TrustMark, and a new React badge shows a file's Content Credential on a site. Ten image servers and CMSs are measured and checked in CI.

**Install:** `npx provenancepath` (or `npm install -g provenancepath`), Node 22.12 or later; the badge is `npm install @provenancepath/badge`. The GitHub Action is `swetechinc/provenancepath@v0.2.0`.

### New since 0.1.0

- **A badge for your site** ([`@provenancepath/badge`](packages/badge)): a React badge and details panel that show the Content Credential a file carries, from `inspect --json` via a small summary a server can precompute (`@provenancepath/badge/summary`, no React). Separate wording for a trusted signer, an unknown signer, changed after signing (which can be a harmless rewrite), an expired certificate and no credential ("This doesn't say how it was made."); the AI label from the IPTC digital source type, including one only an ingredient carries. React 18 or 19, server-rendered, accessible, themeable with CSS custom properties; [examples/badge](examples/badge) shows every state.
- **Which image services keep Content Credentials** ([docs/services.md](docs/services.md)): imgproxy, imagor, Imaginary, imageproxy, WordPress, Ghost and Directus measured with signed fixtures, beside Next.js Image, Thumbor and the upload server. Every one drops the credential and the AI label from the images it resizes or converts, even with metadata stripping off; the report gives the original or pass-through setting that keeps it for each. Each has an example with a config, a baseline and its findings, and CI runs all seven against pinned container images on every pull request.
- **Audio and video fingerprints**: `fingerprint`, `index`, `lookup`, the `resolver` and `findable` now give MP4, MOV, MP3, WAV, FLAC and M4A an ISCC Audio-Code or Video-Code, read with `fpcalc` and FFmpeg as `iscc-sdk` 0.9.7 does and checked bit for bit against it on committed test files, so a transcoded copy can be found again (a 128 kbit/s MP3 of a WAV scores 99, a smaller, lower-bitrate MP4 98). Without the tools a file gets only its Data-Code and Instance-Code, and the result says so.
- **Watermarks**: a plug-in for an outside watermark decoder and encoder (`watermark:` in the config, `--watermark-decoder`, `--watermark-encoder`). `lookup` finds a manifest by its decoded watermark as well as by fingerprint, a `watermark` expectation reads `kept`, `lost`, `changed` or `not-checked` after each step, and `fixtures --cases watermark` marks images before signing. [examples/trustmark](examples/trustmark) wraps Adobe TrustMark; measured in CI, it kept the watermark through 33 of 42 image steps (lost on every 90° turn and on some small resizes, and once decoded to a different value) and read one in 2 of 97 unmarked images ([results](docs/compatibility.md#found-again-by-watermark-adobe-trustmark-2026-12-19)).
- **`{input_url_raw}`** in an `http` step's URL puts the served input's address in as is, for services such as imageproxy that read it unencoded; `{input_url}` stays URL-encoded.

### Known issues

- Installing still pulls in `@contentauth/c2pa-node` 0.12.3 and its install script, with the same two `npm audit` advisories as 0.1.0 (see below).
- TrustMark is measured only in CI, because its models download from Adobe's server, and has no baseline yet. Audio and video codes were compared bit for bit with FFmpeg 6.1.1 and `fpcalc` 1.5.1 only.
- The badge is tested on the server and in a simulated DOM, not yet in real browsers.

## 0.1.0 (first stable release)

The first stable release: everything in 0.1.0-rc.2 below, plus checking real files against the official C2PA trust lists, starter configs for the common kinds of pipeline, and checking what a live URL serves. It is npm's `latest`, so the `@next` tag is no longer needed.

**Install:** `npx provenancepath` (or `npm install -g provenancepath`), Node 22.12 or later. The GitHub Action is `swetechinc/provenancepath@v0.1.0`.

### New since rc.2

- **`init --template`**: starter configs for the common kinds of pipeline, besides the sharp default: `upload` (POST each file to your endpoint), `image-url` (a service that fetches by URL, such as Next.js Image, imgproxy or Thumbor), `command` (your own script or tool) and `video` (an FFmpeg transcode and HLS packaging). `init --list` shows them. Each marks the lines to change, and the tests run every template.
- **`--c2pa-trust`**: check signers against the C2PA trust list, the Content Authenticity Initiative's interim lists and the C2PA time-stamp authority list, with no files to find first. They are downloaded once into the user's cache folder and refreshed weekly; an older copy is used, with a note, when a refresh fails. Works with `inspect`, `diff`, `index` and `lookup`. `provenancepath trust-lists <dir>` copies the lists for a config and prints its `trust:` lines.
- **`inspect` and `diff` take a URL**: `inspect` asks for it the way Chrome, Firefox and Safari do and shows which of them get the credential; it exits 1 when they disagree, and `--require-credential` also fails when none gets it. HTTPS to public addresses only, unless `--allow-private`.
- Clearer errors: a `--trust`, `--allowed` or `--tsa` path that is a folder or missing, and a missing config, now give one line that says what to do instead of a stack trace or a raw system error. After `npx provenancepath init`, the next step it prints says `npx` too.
- Every GitHub Action is pinned by commit, the release publishes on Node 24 and is ready for npm trusted publishing, and the 45 open dependency alerts are fixed (Pillow 13 for the Thumbor example, unzipper 0.12.5 in the workspace).

### Known issues

- Installing still pulls in `@contentauth/c2pa-node` 0.12.3 and its install script, which depends on `unzipper` 0.10; `npm audit` reports the same two advisories as in rc.2, on code paths the script does not use (see rc.2 below). They go away when c2pa-node updates its dependencies. This repository's own lockfile uses `unzipper` 0.12.5.
- Ogg, Opus and AIFF audio, live and encrypted streams and MPEG-TS segments are not covered; watermarks such as TrustMark are matched by recorded value but not decoded. See [Scope and limits](README.md#scope-and-limits).

## 0.1.0-rc.2 (release candidate, published December 13, 2026)

The second release candidate. 0.1.0-rc.1 was never published, so this is the first version on npm; it is everything in rc.1 below plus video, audio, streaming, remote manifests and soft bindings.

**Install:** `npx provenancepath@next` (or `npm install -g provenancepath@next`), Node 22.12 or later. The GitHub Action is `swetechinc/provenancepath@v0.1.0-rc.2`.

### New since rc.1

- **Video**: MP4 and QuickTime MOV, with signed fixtures; streaming (HLS and DASH packaging) and streams signed segment by segment.
- **Audio**: MP3, WAV, FLAC and M4A, with signed fixtures and audio tools in the tool matrix.
- **Remote manifests and sidecars**: verified from a local folder or fetched over HTTPS with address checks on every hop.
- **Soft bindings**: ISCC fingerprints, a manifest index, `lookup` and a test Soft Binding Resolution API server, so a stripped copy's manifest can be found again; a new package, `@provenancepath/softbinding`.
- **Tool matrix**: video, audio, remote-manifest and fingerprint tables, measured on Ubuntu 24.04 and 26.04.

### Known issues

- Installing pulls in `@contentauth/c2pa-node` 0.12.3, the official C2PA engine binding, and its install script. `npm audit` reports two advisories in that script's dependencies: `unzipper` 0.10 (GHSA-2756-j7rr-9464, a path check bypass when extracting archives) and `glob` 7, through `fstream` and `rimraf` (GHSA-c6wh-w8c3-cv3g). The script uses `unzipper` only to stream one file out of the engine's prebuilt archive, downloaded from the `contentauth/c2pa-js` GitHub releases, into a path the script chooses; it never extracts an archive by its own paths, which is where the advisory applies, and `glob` is reached only through `unzipper`'s extract code, which the script does not use. npm also prints deprecation warnings for `fstream`, `rimraf`, `glob`, `inflight` and `node-domexception`, all from that binding's dependencies. They go away when c2pa-node updates its dependencies; ProvenancePath's own code has no audit findings.
- Ogg, Opus and AIFF audio, live and encrypted streams and MPEG-TS segments are not covered; watermarks such as TrustMark are matched by recorded value but not decoded. See [Scope and limits](README.md#scope-and-limits).

### Details

- **README**: opens with who ProvenancePath is for and what they get, a five-minute start that needs no keys or real content, and four use cases that each link to a working example.
- **Soft bindings**: a new package, `@provenancepath/softbinding`, computes ISCC fingerprints (ISO 24138, the C2PA `io.iscc.v0` algorithm: Image-Code, Data-Code and Instance-Code) in TypeScript, matching the reference `iscc-core` and `iscc-sdk` bit for bit on the committed test vectors. It makes and reads the `c2pa.soft-binding` assertion, keeps an index of manifests by soft binding, and serves the C2PA Soft Binding Resolution API for testing.
- **Finding a manifest again**: `provenancepath lookup` finds the manifest of a stripped or re-encoded file in a local index or at a resolution service, sending only the fingerprint, then checks each manifest's signature, signer and hash against the file. `index`, `fingerprint` and `resolver` (a local test server, with an optional bearer token) go with it. `inspect` shows a manifest's soft bindings and how the file scores against its fingerprint.
- **Pipelines**: a `findable` expectation checks that each step's output can still be found by its input's fingerprint; its message and the JSON report give the score per step.
- **Fixtures**: signed `soft-binding` image cases (`fixtures --cases soft-binding`; not made by default).
- **Tool matrix**: a table of fingerprint scores after each image operation. Every operation measured keeps the picture findable (88 to 100, threshold 80); HEIC output that the machine cannot decode is marked "not decoded here".
- **Remote manifests**: a file that links to its manifest (XMP `dcterms:provenance`, or an HTTP `Link: rel="c2pa-manifest"` header on an `http` step's response) is verified against that manifest, read from a local folder (`remoteManifests.directories`, `--remote-dir`) or fetched over HTTPS (`remoteManifests.fetch`, `--fetch-remote`). Fetching is off by default and needs `allowNetwork: true` in a config; it is HTTPS only, to public addresses (each DNS answer and each redirect checked), to the hosts you list, with size and time limits. A folder lookup stays inside the folder, symlinks included. Unverified remote credentials read as `remote-unverified`, never as valid.
- **Sidecars**: a `.c2pa` file next to an asset (`photo.c2pa` or `photo.jpg.c2pa`) is used for inputs, `inspect` and `diff`, and kept for a step whose output is the original's bytes. A changed asset whose manifest was only a sidecar reads as `detached-unlinked`.
- **Diagnosis**: for a remote manifest, a step that drops the XMP link says the output lost the link, and a step that keeps the link but changes the file says the link now leads to a manifest of another file, with fixes for each. A remote manifest that matches the converted output of an embedded one reads as `converted-to-remote`.
- **Fixtures**: signed `remote` and `sidecar` cases for every format (`fixtures --cases remote,sidecar`; not made by default), with the remote manifests in `manifests/` and the address mapped in `index.json`.
- **Re-signing**: a `resign` step whose parent keeps its manifest outside the file (sidecar or remote) attaches that manifest to the new one, so the history is kept and the lineage check passes. Lineage is checked against a detached store too.
- **Tool matrix**: a second table for files with a remote manifest. On a JPEG, every tool that keeps the link breaks it (ExifTool, `jpegtran -copy all`, ImageMagick 6, libvips, sharp `keepMetadata()`).
- **Audio**: MP3, WAV, FLAC and M4A are read, stripped, tampered and diagnosed. The audio is hashed apart from its tags (each MPEG frame, the Xing or Info frame and ID3v1, APE and Lyrics3 trailers left out; each FLAC frame, found by its checksums; WAV PCM in 10 ms blocks; each M4A sample), so a tag edit, a cut without re-encoding and a re-encode read differently. ID3v2.2 to 2.4 tags are read with unsynchronisation, so a credential in a tag MP3Gain rewrote is still found. Signed audio fixtures (`fixtures --formats mp3,wav,flac,m4a`), including a trimmed and re-signed derived case for MP3 and WAV.
- **Tool matrix**: SoX, LAME, id3v2, eyeD3, Mutagen, MP3Gain, `metaflac` and `flac`, with FFmpeg, MP4Box and ExifTool, each on the audio formats it handles. Every tag editor that keeps the credential breaks it, and LAME and MP3Gain carry the old manifest onto changed audio.
- **Signed streams**: a stream signed segment by segment (a `c2pa.hash.bmff` Merkle tree in the init segment, a proof box in each segment, as `c2patool` writes them) is verified segment by segment: the init segment's hash, each segment's proof, and that every signed segment is there once and in order, which `c2patool` and the C2PA library do not check. Playlists (`.m3u8`, `.mpd`) can be inputs and `inspect` and `diff` arguments. The diagnosis tells joining a signed stream into one file, remuxing it and re-packaging it apart, and names the missing, repeated or moved segments. HLS and DASH test streams signed by `c2patool` are committed (`scripts/make-signed-streams.sh` remakes them), and [examples/signed-stream](examples/signed-stream) shows a packager that keeps the credential.
- **QuickTime MOV**: read, stripped, tampered and diagnosed like MP4, with signed MOV fixtures (`fixtures --formats mov`). MOV to MP4 with `-c copy` reads as unchanged media.
- **Streaming**: a `package` step runs FFmpeg HLS, MP4Box DASH or your own packager and verifies the stream it writes (init segment plus segments), with the number of segments that carry a C2PA box. It reads only inside the packager's output directory and refuses live, encrypted and MPEG-TS streams. A signed fragmented MP4 fixture (`--cases fragmented`).
- **Tool matrix**: MOV, MOV to MP4, HLS and DASH packaging. Both packagers drop the credential.
- **Fixes**: video and audio are compared by when they start relative to each other, so HLS of video with B-frames reads as packaged, not edited, while a 40 ms delay still reads as an edit; when separate audio was not read, the summary says so; a DASH SegmentTemplate split across levels is merged; QuickTime version 2 PCM entries are compared by their format flags too; an unspecified colour box no longer counts as a change in how video is shown; a remux, HLS or DASH of low frame rate video with B-frames no longer reads as delayed; a playlist naming a missing segment no longer crashes `inspect` and `diff`; output piped into a command that stops reading early (`| head`) no longer crashes the CLI.

## 0.1.0-rc.1 (release candidate, never published)

The first release: a testing framework that runs signed media through the steps your platform uses, verifies the credential after every step with the official C2PA engine, and says which step lost or broke it, why, and how to fix it.

**Install:** `npx provenancepath@next` (or `npm install -g provenancepath@next`), Node 22.12 or later. The GitHub Action is `swetechinc/provenancepath@v0.1.0-rc.1`.

### What's in it

- **Pipeline tests** (`provenancepath test`): a `provenancepath.yml` lists inputs, pipelines of steps (`copy`, `sharp`, `imagemagick`, `http`, `command`, `simulate`, `resign`) and expectations (verdict, cause, lineage, AI disclosure kept, timestamp). Exit codes, regression baselines and terminal, JSON, JUnit, Markdown and HTML reports make it a CI gate.
- **Step diagnosis**: each failing step gets a cause (`stripped-container-only`, `stripped-lossless`, `stripped-and-edited`, `stripped-and-reencoded`, `carried-container-rewritten`, `carried-lossless`, `carried-edited`, `carried-reencoded`, `re-signed`, ...) and a fix, from the verifier's result combined with ProvenancePath's own reading of the file.
- **Formats**: JPEG, PNG, WebP, AVIF, HEIC and MP4. The coded media is hashed apart from metadata (per image item for HEIF, per track and per sample for MP4) and decoded pixels are compared, so a metadata rewrite, a lossless re-compression, an edit without re-encoding and a re-encode read differently.
- **Fixtures** (`provenancepath fixtures`): license-clean signed test media with a throwaway test CA, every case with its expected verdict.
- **Inspection** (`inspect`, `diff`): where a credential lives, whether it verifies, its full history back to the original, and what changed between two files.
- **Compatibility matrix** (`compat`): measures what the image and video tools installed on a machine do to a credential. The [published matrix](docs/compatibility.md) covers ImageMagick 6 and 7, libvips, sharp, Pillow, FFmpeg, cwebp, ExifTool, jpegtran, OptiPNG, avifenc, heif-enc, qt-faststart and MP4Box, and the service examples cover Next.js Image, Thumbor and an upload server.
- **Trust**: C2PA trust lists and time-stamp authority anchors, so credentials stay valid after their signing certificate expires; real Adobe Firefly and Google images in the test corpus.

### Known limits

- Hosted image CDNs are not in the matrix yet; they need an account to test with.
- MOV, audio-only files and streaming packagers (HLS, DASH) are not covered yet.
- Remote manifests and soft bindings (watermarks) are not checked. (Remote manifests: added after this release candidate, see Unreleased.)

The [roadmap](docs/roadmap.md) has the detail of each round and [lessons](docs/lessons.md) what each review found.
