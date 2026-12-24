# ProvenancePath

**Find where Content Credentials break in your media pipeline, and why.**

ProvenancePath is an open-source testing framework for digital content provenance ([C2PA](https://c2pa.org) Content Credentials). It runs signed media through the steps your platform uses (upload, resize, transcode, CDN, download), verifies the result after every step with the official C2PA engine, and tells you which step lost or broke the credential, what exactly it did to the file, and how to fix it.

> Status: `0.2.0`. It covers JPEG, PNG, WebP, AVIF, HEIC, MP4 and MOV, MP3, WAV, FLAC and M4A audio, video packaged for HLS and DASH streaming and streams signed segment by segment, remote manifests and sidecars, finding a stripped file's manifest again by fingerprint, finding a stripped file's manifest again by watermark (with a plug-in such as Adobe TrustMark), a React badge that shows a credential on your site, ten measured image servers and CMSs, and a measured tool matrix. See the [changelog](CHANGELOG.md) and the [roadmap](docs/roadmap.md).

## Who it's for

Engineering and trust teams at platforms that take in, transform or serve images, video or audio that may carry Content Credentials: photo and social apps, news and stock sites, AI image and video tools, CMS, DAM and CDN providers. Their pipelines resize, re-encode, upload and cache files, and almost every one of those steps silently drops or breaks the credential. A plain verifier on the final file can only say "valid", "invalid" or "missing". ProvenancePath tells them **which step** did it, **what** it did to the file and **how to fix it**, and keeps checking on every change.

What they get:

- **The step and the cause**, not just a verdict: "Thumbor dropped the credential and the AI label, even with no resize", "ExifTool kept the manifest but the file now reads as tampered".
- **No false tamper alarms**: a metadata rewrite or a lossless optimizer is told apart from a real edit, so an honest photo is not flagged.
- **AI labels that survive**: a check that the "AI-generated" or "AI-edited" disclosure is still there after every step.
- **A CI guard**: a baseline, so a library upgrade or a CDN setting that newly breaks credentials fails the pull request.
- **Evidence before adopting a tool or service**: a measured [compatibility matrix](docs/compatibility.md), a [report on ten image services and CMSs](docs/services.md), and `compat` to measure the tools on your own machine.
- **Local-first**: it runs on your machine or in CI; no media is uploaded anywhere.

## Install

```sh
npx provenancepath --help        # run it without installing
npm install -g provenancepath    # or install the command
```

Node 22.12 or later. The library packages (`@provenancepath/core`, `@provenancepath/forensics` and the others below) install the same way.

The C2PA engine downloads a native library when it installs. npm runs that step by itself; pnpm 10 and later block install scripts by default, so with pnpm run `pnpm approve-builds` and allow `@contentauth/c2pa-node` (and `sharp`).

## Get started in 5 minutes

No signing keys or real content needed: ProvenancePath makes its own test files, signed by a throwaway test CA, with the result each one should give.

```sh
mkdir pp-try && cd pp-try
npx provenancepath init              # a starter provenancepath.yml: a sharp thumbnail step
npx provenancepath fixtures fixtures # 36 signed test images: captured, AI-generated, AI-edited, tampered, ...
npx provenancepath test --report html=report.html
```

```text
thumbnail  original → resize (sharp)
  ✓ jpeg-unsigned                missing → missing
  ✗ jpeg-captured                verified → stripped  stripped-and-reencoded at resize
      failed: credential-survives
  ✗ jpeg-ai-generated            verified → stripped  stripped-and-reencoded at resize  ai-generated label lost
      failed: credential-survives
  ...
  stripped-and-reencoded (17 cases): "resize" re-encoded the image and dropped the credential.
    fix: A transformed image needs a new manifest. Sign the output with the input attached as a parent ingredient
    (c2pa.opened plus an action such as c2pa.resized or c2pa.transcoded), or keep and serve the original alongside the derivative.

9 passed, 18 failed, 0 errored (27 cases, 0.2s)
```

That is the default thumbnail step of most Node sites, and it loses every credential and every AI label, even with `keepMetadata()`. Open `report.html` for the details. Then replace the `resize` step with your own: your image library, a command-line tool (`use: command`) or your own service (`use: http`), as shown in [Test a pipeline](#test-a-pipeline). Or start from the template closest to your pipeline, which marks the lines to change with `CHANGE`:

```sh
npx provenancepath init --list
npx provenancepath init --template upload       # POST each file to your upload endpoint
npx provenancepath init --template image-url    # a service that fetches by URL: Next.js Image, imgproxy, Thumbor, a CDN
npx provenancepath init --template command      # your own script or command-line tool
npx provenancepath init --template video        # an FFmpeg transcode and HLS packaging
```

Each template is a complete config that runs: the tests run every one of them, against stand-in services where it calls one. [examples/resign](examples/resign/provenancepath.yml) is the same pipeline with the fix applied, and every check passes.

To check a real image's credential, against the official C2PA trust lists:

```sh
npx provenancepath inspect photo.jpg --c2pa-trust
```

## Use cases

1. **An AI image app keeps its "AI-generated" label through thumbnails and CDN.** Run your generated images through the steps that serve them and require `disclosureKept: true` and a `re-signed` or `verified` verdict at the end. Re-sign derivatives with the original as a parent ingredient, as [examples/resign](examples/resign/provenancepath.yml) does, and check the lineage is `verified`. See [Lineage and AI disclosure](#lineage-and-ai-disclosure).
2. **A CMS or social app guards its upload pipeline in CI.** Point an `http` step at your upload endpoint, as [examples/upload-server](examples/upload-server) does, record today's results with `--update-baseline`, and add the [GitHub Action](#github-action). From then on a pull request fails only when a change breaks credentials in a new way. See [Adopt it on a pipeline that already loses credentials](#adopt-it-on-a-pipeline-that-already-loses-credentials).
3. **Check an image service or CDN before you adopt it.** Test it with an `http` step, the way [examples/nextjs-image](examples/nextjs-image) and [examples/thumbor](examples/thumbor) test Next.js Image and Thumbor (both drop the credential and the AI label). Read the [service report](docs/services.md) for ten common image servers and CMSs and the [compatibility matrix](docs/compatibility.md) for the common tools, run `provenancepath compat` on your own machine, and keep watching a service you don't control with `--strict-baseline`.
4. **A newsroom finds out why a photo's credential now reads as tampered.** `diff` the file you received with the one you published:

   ```text
   $ provenancepath diff photo.jpg edited.jpg --trust anchors.pem
   photo.jpg (verified) → edited.jpg (broken)
   cause      carried-container-rewritten [error]
   what       "edited.jpg" kept the manifest and the image data, but rewrote the container (+APP1 before the manifest),
              so the data hash no longer lines up. The credential now reads as tampered.
   fix        Stop the step from inserting, removing or reordering segments ahead of the manifest, or re-sign the
              output with the input as a parent ingredient.
   evidence   image data unchanged, decoded pixels identical, manifest bytes unchanged
   ```

   Here ExifTool set one tag (the author). The picture is untouched, but the credential breaks. `inspect` shows a file's credential history, and `lookup` finds the credential of a copy that lost it, by fingerprint (see [Soft bindings](#soft-bindings-finding-a-manifest-again)).

5. **Check what your site serves right now.** Give `inspect` a URL and it asks for the file with the `Accept` header that Chrome, Firefox and Safari send for an image, and once with a plain `*/*`. Image CDNs and services such as Next.js Image pick the format from that header, so the credential can survive for one browser and be gone for another. Here a test server sends AVIF to browsers that accept it:

   ```text
   $ provenancepath inspect https://cdn.example.com/photo.jpg --trust anchors.pem
   ...
   What each profile gets from https://cdn.example.com/photo.jpg (by Accept header)
     any      image/jpeg    65.1 KB  verified
     chrome   image/avif     4.3 KB  missing
     firefox  image/avif     4.3 KB  missing (same file as chrome)
     safari   image/avif     4.3 KB  missing (same file as chrome)
     The credential depends on the request: any gets it, chrome, firefox and safari do not.
   ```

   It exits 1 when the profiles disagree like this or one can't be checked; add `--require-credential` to also fail when every profile gets a copy without a credential, for a check in CI or a monitor. `diff photo.jpg https://cdn.example.com/photo.jpg` compares your original with what Chrome's request gets (`--as` picks another). Only the `Accept` header changes, so a CDN that also looks at the browser's user agent can still serve real browsers something else. Only HTTPS to public addresses is read, up to 64 MiB; add `--allow-private` for a server on your own machine or network.

## Why

A Content Credential is cryptographically bound to the exact bytes of a file. Almost every image tool breaks that binding, but they break it in different ways, and the difference matters:

| Operation (measured with the official engine) | What happens |
|---|---|
| Plain byte copy | Credential verified |
| sharp 0.35 resize or re-encode (with or without `keepMetadata()`) | Credential removed |
| Pillow, FFmpeg, libvips, cwebp, ImageMagick 7.1 re-encode | Credential removed |
| ExifTool setting one tag; `jpegtran -copy all -optimize`; OptiPNG | **Manifest kept, now fails validation: the file reads as tampered though the picture is untouched** |
| ImageMagick 6.9 JPEG re-encode or resize | **Old manifest kept, now fails validation: the image reads as tampered** |
| ImageMagick 6.9 on a JPEG whose manifest is larger than 64 KiB | **Manifest segments re-split without their JPEG XT headers: the store can no longer be read at all** |
| A segment inserted ahead of the manifest, pixels untouched | **Manifest kept, data hash no longer lines up: reads as tampered** |
| Next.js 16 `next/image` optimizer, any format and Accept header | Credential removed, AI label lost ([example](examples/nextjs-image)) |
| Thumbor 7, even with no resize | Credential removed, AI label lost ([example](examples/thumbor)) |
| imgproxy, imagor, Imaginary, imageproxy, WordPress, Ghost, Directus: any resize or conversion | Credential removed, AI label lost, even with metadata stripping off; only originals and pass-through settings keep it ([report](docs/services.md)) |
| Re-signed with the original as a parent ingredient | New valid credential that links to the original |

The full [compatibility matrix](docs/compatibility.md) is measured in CI, and `provenancepath compat` measures it for the tools on your own machine.

A verifier that only says "valid", "invalid" or "missing" cannot tell these apart. ProvenancePath can, because it combines the cryptographic result with its own analysis of the file container.

## What is different about it

- **Carrier forensics.** Its own parsers for where credentials live (JPEG APP11/JUMBF, including stores split across many segments; PNG `caBX`; WebP `C2PA`; the C2PA `uuid` box in AVIF, HEIC, MP4 and MOV; XMP `dcterms:provenance`). It hashes the coded image data separately from metadata, so it can tell "only metadata was rewritten" from "the image was re-encoded". For MP4 it reads each track's sample tables and hashes every frame and audio packet, and separately how they are shown (codec settings, rotation, timing, edit list), so a remux, fast start, fragmenting or a MOV to MP4 conversion reads as unchanged media and a speed change or rotation does not.
- **Step diagnosis.** For each step it names the cause (`stripped-container-only`, `stripped-lossless`, `stripped-and-edited`, `stripped-and-reencoded`, `carried-container-rewritten`, `carried-lossless`, `carried-edited`, `carried-reencoded`, `re-signed`, `replaced`, ...) with a concrete remediation. It compares the coded image data and the decoded pixels, so it can tell a metadata rewrite from a lossless re-compression from a real re-encode. A `causeNot` list that names `carried-reencoded` or `stripped-and-reencoded` also rules out its lossless kind, and the same goes for the `-edited` kinds (a video trimmed, retimed, rotated or given a dropped or added track without re-encoding), so configs written before those causes existed keep catching them.
- **Multi-axis results.** Presence, integrity, trust and lineage are recorded separately. Verdicts (`verified`, `untrusted`, `missing`, `stripped`, `broken`, `re-signed`, `unsupported`) are derived by explicit rules. A missing credential is never treated as evidence that content is human-made.
- **Fixture factory.** Generates a license-clean matrix of signed test media with a throwaway test CA: AI-generated, AI-edited and captured content, untrusted signers, tampered and stripped files, re-signed derivatives, and stores larger than one JPEG segment. Every file comes with its expected result.
- **Local-first.** Runs on your machine or in CI. No media leaves it. Remote manifests are read from a local folder; fetching them over the network is off by default, and when turned on it goes only over HTTPS, to public addresses and the hosts you list. A soft binding lookup sends a fingerprint (or a decoded watermark's value), never the file.

## Test a pipeline

```yaml
# provenancepath.yml
version: 1
inputs:
  - fixtures: ./fixtures          # made by `provenancepath fixtures fixtures`
pipelines:
  - name: thumbnail
    steps:
      - name: upload
        use: http                 # or copy, sharp, imagemagick, command, simulate
        with: { url: "http://localhost:8080/upload", field: file }
      - name: resize
        use: imagemagick
        with: { args: ["-resize", "50%"] }
    expect:
      - id: credential-survives   # a valid credential, or a new one that links back
        verdict: [verified, untrusted, re-signed]
      - id: never-looks-tampered
        at: each
        causeNot: [carried-reencoded, carried-lossless, carried-container-rewritten, carried-modified]
allowNetwork: true                # http steps send images over the network; off by default
```

```text
$ provenancepath test --report html=report.html --report junit=junit.xml
thumbnail  original → upload (http) → resize (imagemagick)
  ✓ jpeg-unsigned                missing → missing → missing
  ✗ jpeg-captured                verified → verified → broken  carried-reencoded at resize
      failed: credential-survives, never-looks-tampered
  ✗ jpeg-large-manifest          verified → verified → broken  carried-modified at resize
  ...
  carried-reencoded (4 cases): "resize" changed the coded image data (a re-encode or an edit) but kept
  the old manifest unchanged. The credential now reads as tampered, which is worse than having none.
    fix: Remove the stale manifest from transformed outputs and sign a new one with the input as a parent ingredient, ...
```

Every input is verified after every step. The run names the first step that lost or broke each credential, the cause, the evidence (image data changed or not, manifest bytes changed or not, segments added or removed) and a fix. Expectations apply by default only to inputs that arrived with a valid credential, so unsigned files are reported, not failed.

A video pipeline that packages for streaming looks like this; both packagers drop the credential today, and the report says so with the fix:

```yaml
inputs:
  - fixtures: ./fixtures
    formats: [mp4, mov]
pipelines:
  - name: streaming
    steps:
      - name: hls
        use: package
        with: { packager: ffmpeg-hls, segmentSeconds: 2 }
    expect:
      - verdict: [verified, re-signed]
```

A stream that is signed segment by segment (C2PA's stream model: a Merkle tree in the init segment and a proof in each media segment, as `c2patool` writes it) is checked segment by segment: the init segment against its hash, every media segment against its proof, and every signed segment once and in order. The last check is ProvenancePath's own: `c2patool` and the C2PA library accept a stream with a segment missing, repeated or moved. A playlist (`.m3u8`) or DASH manifest (`.mpd`) can be an input, or the argument to `inspect` and `diff`. [examples/signed-stream](examples/signed-stream) packages each fixture with FFmpeg and signs the stream with `c2patool`, with the upload as its parent ingredient; every check passes.

Steps:

| `use` | What it runs |
|---|---|
| `copy` | Byte copy (a control) |
| `sharp` | Resize, rotate, re-encode with sharp/libvips, optionally `keepMetadata` |
| `imagemagick` | `magick` or `convert` with your arguments |
| `command` | Any local tool; `{input}` and `{output}` become temp file paths. Runs without a shell. |
| `http` | POSTs the file (raw or multipart) to your service and verifies what comes back. For services that fetch images by URL (Next.js Image, Thumbor, imgproxy), `method: GET` with `serveInput: true` serves the input from a one-off local address and puts it where the url says `{input_url}` (URL-encoded) or `{input_url_raw}` (as is, for services that read the address from the rest of the path, such as imageproxy). Needs `allowNetwork: true`; redirects are refused and query strings are kept out of reports. |
| `simulate` | `strip` or `tamper-essence`, to see how a failure is reported |
| `package` | Packages a video for streaming with FFmpeg HLS (`packager: ffmpeg-hls`), MP4Box DASH (`mp4box-dash`) or your own packager (`command`, with `run` and `playlist`), then reads the playlist back: the init segment and media segments, in order, are verified as the file a player decodes. It reports how many segments carry a C2PA box. |
| `resign` | Signs the current output with an earlier asset (`parent: original` or a step name) as its parent ingredient, the fix most diagnoses recommend. Keeps the parent's IPTC digital source type unless `keepSourceType: false`. Uses `with.signer: { chain, key }`, or the fixtures' **test** signer when the inputs are fixtures. |

### Lineage and AI disclosure

After every step ProvenancePath also records:

- **Lineage.** When an output carries a new manifest that names an earlier asset's manifest as an ingredient, it checks that the embedded copy is byte-identical to the manifest on that earlier asset (`verified`), differs from it (`broken`) or cannot be compared (`unverified`). A label match alone proves nothing.
- **Disclosure.** What a platform could truthfully label the asset from its credential: `ai-generated`, `ai-modified`, `synthetic`, `captured`, `other` or `unknown`, from the IPTC digital source type in the active manifest or, failing that, its ingredient chain (`basis: ingredient-chain` means tools that read only the active manifest will miss it). A missing or invalid credential is always `unknown`, never "human-made".

```yaml
    expect:
      - id: lineage-verified
        lineage: [verified]
      - id: ai-label-survives      # the output discloses the same class as the input
        disclosureKept: true
      - id: source-type-in-active-manifest
        for: [verified]
        digitalSourceTypeKept: true
```

[examples/resign](examples/resign/provenancepath.yml) resizes every fixture, re-signs it and passes all of these checks.

### Real files and real services

The tests run on generated fixtures, but they are also checked against real files and real services:

- **A pinned corpus of real signed files** ([corpus/corpus.json](corpus/corpus.json)): images from Adobe Firefly, the Gemini app, Google's C2PA 2.2 samples, Bing Image Creator and ChatGPT, a Nikon camera image, C2PA conformance samples with broken signatures, data and links, an MP4 and a HEIC. CI downloads them, checks their hashes and checks the result for each. This is how ProvenancePath learned that an expired signing certificate is a trust problem and not tampering, that a failed ingredient signature must be reported even when the active manifest is fine, that Bing labels its images as AI-generated only in free text, so tools that read the IPTC type miss it, and that Google's transcodes declare only `algorithmicallyEnhanced` on top of an AI-generated parent, so a reader of the active manifest alone calls an AI image an enhancement.
- **Real services** ([examples](examples)): a Next.js app, Thumbor, a small upload server, the imgproxy, imagor, Imaginary and imageproxy image servers, and WordPress, Ghost and Directus, each with a config and what we measured. Every one of them drops the credential and the AI label from the images it resizes or converts; only originals and pass-through settings keep it. [Which image services keep Content Credentials](docs/services.md) sums it up with the setting for each. CI starts all ten on every pull request and compares the results with a committed baseline, so a change in what they do is caught.

To verify real files you need real trust anchors. `--c2pa-trust` checks signers against the [C2PA trust list](https://github.com/c2pa-org/conformance-public/tree/main/trust-list), the interim lists that the Content Authenticity Initiative's Verify site uses for older files, and the C2PA time-stamp authority list. ProvenancePath downloads them from GitHub the first time (about 360 KB), keeps them in your cache folder (`PROVENANCEPATH_TRUST_DIR` moves it) and refreshes them after a week. When a refresh fails it uses the copy it has and says so.

```sh
provenancepath inspect photo.jpg --c2pa-trust
provenancepath trust-lists trust     # copies the lists into ./trust and prints the trust: lines for provenancepath.yml
```

`--c2pa-trust` works with `inspect`, `diff`, `index` and `lookup`. You can also pass your own lists with `--trust`, `--allowed` and `--tsa`, each more than once, alone or beside `--c2pa-trust`, and `trust.anchors`, `trust.allowedList` and `trust.timestampAnchors` in a config.

The **time-stamp authority** list matters. A credential stays valid after its signing certificate expires only if its timestamp comes from a trusted authority. Google signs with short-lived certificates and its own time-stamp authority, which is on that list and not on the signer lists: without it, Google's C2PA 2.2 samples already read as untrusted (their certificates have expired), and a Gemini image made in October 2026 will from February 2027. `--c2pa-trust` includes it; when you pass lists yourself, add it with `--tsa`.

```sh
node scripts/fetch-corpus.mjs     # downloads the corpus into .corpus/
provenancepath inspect .corpus/gemini-app.jpg --c2pa-trust
```

`inspect` reports the timestamp, and warns when a verified credential will stop verifying once its certificate expires. For claim version 1 credentials (the Firefly, Bing and ChatGPT images in the corpus among them) the engine does not check who issued the timestamp, so those read as `unchecked`. A pipeline that re-signs can check that its own credentials will last:

```yaml
    expect:
      - id: resigned-credential-lasts
        at: resign
        timestamp: [trusted]     # trusted, untrusted, invalid, unchecked, or none (no timestamp)
```

### Remote manifests and sidecars

A credential does not have to be inside the file. A **remote manifest** is stored at an address, and the file holds only a link to it (XMP `dcterms:provenance`, or an HTTP `Link: <...>; rel="c2pa-manifest"` header on the response that served it). A **sidecar** is a manifest kept in a `.c2pa` file next to the asset, with no link at all. Both keep large manifests out of the file, and both fail in ways an embedded credential does not:

- The manifest's hash covers the whole file, metadata included. ExifTool, `jpegtran -copy all`, ImageMagick 6, libvips, sharp's `keepMetadata()`, qt-faststart, MP4Box interleaving and most audio tag editors keep the link but change the file, so the link now leads to a manifest that describes another file. On a JPEG, every tool in the [matrix](docs/compatibility.md#remote-manifests-2026-12-12) that keeps the link breaks it.
- Tools that drop XMP drop the link, and the file is left with no way back to its manifest. A sidecar is left behind the moment a step writes a new file.

ProvenancePath fetches nothing by default. A file that links to a manifest reads as `remote`, unverified, and a step that ends with one reports `remote-unverified`. To check it, give it the manifests:

```yaml
remoteManifests:
  directories:                                     # read the manifest from a local folder
    "https://cdn.example.com/manifests/": ./manifests
  fetch:                                           # or fetch it over HTTPS; needs allowNetwork: true
    allowHosts: ["cdn.example.com", "*.example.org"]
    timeoutMs: 10000
```

```sh
provenancepath inspect photo.jpg --remote-dir https://cdn.example.com/manifests/=./manifests
provenancepath inspect photo.jpg --fetch-remote      # any public HTTPS host
```

A folder is tried before the network. The address must start with the folder's URL prefix, and the rest of it is a path inside the folder: `..`, absolute paths and symlinks that lead out of the folder are refused. Fetching is HTTPS only, on port 443, with no user name or password in the address, and only to the hosts you list (any public host when you list none). Every redirect is checked again, only the public addresses a host name resolves to are used (loopback, private, link-local, carrier-grade NAT, documentation and IPv6 unique-local answers are dropped, and a name with no public address is refused), and the size (16 MB) and time (10 s) are capped, because the address comes from a file anyone could have made. A manifest served as anything but `application/c2pa` is still checked, and the report says how it was served.

A sidecar (`photo.jpg.c2pa`, or `photo.c2pa` when `photo.jpg` is the only `photo.*` file next to it) is picked up for inputs, `inspect` and `diff` with no setting, and a step whose output is byte-for-byte the original keeps it. An `http` step's response with a `Link` header is checked against the manifest it names; a later step that makes a new file reads as `detached-unlinked`, since nothing in the file leads back to it.

The diagnosis follows the link. A step that drops it reads as `stripped-*`, with "the output lost the link to it". A step that keeps it but changes the file reads as `carried-*`, with "the link now leads to a manifest that describes the input, not this file". A sidecar asset that a step changed reads as `detached-unlinked`. A `resign` step whose parent has a sidecar or remote manifest attaches that manifest to the new credential, so the history survives. The fixtures include signed `remote` and `sidecar` cases for every format; they are made only when asked for (`fixtures --cases remote,sidecar`), so existing baselines do not change.

### Soft bindings: finding a manifest again

Most pipelines strip the credential, and a stripped file carries nothing that leads back to its manifest. A **soft binding** is a fingerprint or watermark recorded in the manifest (the `c2pa.soft-binding` assertion), so a service that keeps the manifests can find one again from the content alone. ProvenancePath tests that path:

```sh
provenancepath fixtures fx --cases soft-binding           # images signed with an ISCC fingerprint (io.iscc.v0)
provenancepath index ./manifests fx/jpeg/soft-binding.jpg  # keep their manifests, indexed by fingerprint
provenancepath lookup thumbnail.jpg --index ./manifests    # find the manifest of a stripped, resized copy
provenancepath lookup thumbnail.jpg --resolver https://resolver.example.com   # token from PROVENANCEPATH_RESOLVER_TOKEN
provenancepath resolver ./manifests --port 8787            # a local Soft Binding Resolution API to test against
provenancepath fingerprint photo.jpg                       # the ISCC codes of any file
```

`lookup` sends only the fingerprint, never the file, and takes nothing a service says on trust. For each manifest it finds, it checks that it is the manifest asked for, that it is intact and its signature validates, who signed it, and how this file scores against the manifest's own fingerprint; it also says whether the manifest's hash still matches this exact file (it will not, after a re-encode). It exits 0 only when every file led to a sound manifest whose match was checked here; a manifest with no fingerprint of its own, which only the service says matches, is listed but not counted. A match means the content looks the same, not that this file came from the signed one, so it reads as a lead to check, not as proof.

In a pipeline, `findable: true` expects every step's output to still be found by its input's fingerprint. The check's message gives each step's similarity score, and the JSON report keeps it per step:

```yaml
    expect:
      - id: lookup-still-works
        at: each
        findable: true
```

The fingerprint is ISCC (ISO 24138, the `io.iscc.v0` algorithm C2PA lists), implemented in TypeScript and checked bit for bit against the reference `iscc-core` and `iscc-sdk`. `compat` measures every installed tool against it: every image operation in the [matrix](docs/compatibility.md#found-again-by-fingerprint-2026-12-13) keeps the picture findable, scoring 88 to 100 against a threshold of 80.

Audio and video get an ISCC Audio-Code (from a Chromaprint fingerprint) or Video-Code (from MPEG-7 frame signatures), read with `fpcalc` and FFmpeg as `iscc-sdk` reads them; install both (`apt install ffmpeg libchromaprint-tools`, `brew install ffmpeg chromaprint`) or point `PROVENANCEPATH_FPCALC` and `PROVENANCEPATH_FFMPEG` at them. On the test files, a WAV re-encoded to 128 kbit/s MP3 scores 99, FLAC to 48 kbit/s AAC at 8 kHz 96, an MP4 re-encoded at 96 x 72 and 40 kbit/s 98, and an unrelated sound or video 48 and 53.

**Watermarks.** ProvenancePath carries no watermark model. It runs one you give it as a plug-in: a command, run without a shell, that reads (or, for test files, embeds) a watermark and prints one JSON line. [examples/trustmark](examples/trustmark) wraps Adobe's TrustMark.

```yaml
watermark:                     # in provenancepath.yml; commands run in the config's folder
  decode: [python3, decode.py, "{input}"]              # prints {"alg": "com.adobe.trustmark.Q", "found": true, "value": "2*0110…"}
  encode: [python3, encode.py, "{input}", "{output}"]  # prints {"alg": "…", "value": "…"}; {value} passes one in
  timeoutMs: 120000
pipelines:
  - name: thumbnail
    steps: [{ name: resize, use: sharp, with: { resize: { width: 160 } } }]
    expect:
      - id: watermark-survives
        watermark: kept        # kept, lost, changed or not-checked
```

```sh
provenancepath fixtures fx --cases watermark --watermark-encoder "python3 encode.py"   # marked before signing
provenancepath lookup thumbnail.jpg --index ./manifests --watermark-decoder "python3 decode.py"
```

The decoder's last line of output is `{"alg", "found", "value", "confidence"?}`, with the value written as the manifest records it (text, or base64 for bytes); the encoder's is `{"alg", "value"}`. A missing command, a timeout or other output is an error, not a missing watermark. `watermark` checks decode each step's output and compare it with the watermark the input's manifest records: `changed` means it decoded to another value, which with TrustMark can be a false positive. Inputs that record no watermark are skipped, and without a decoder the check is skipped (or passes, if it lists `not-checked`). `lookup` with a decoder also looks the manifest up by the watermark, in the index and with each service's `byBinding`, says which way found each manifest, and counts one found by watermark only when the manifest itself records the same watermark. `index` already files a manifest under every soft binding it records, watermarks included.

### Adopt it on a pipeline that already loses credentials

```sh
provenancepath test --baseline provenancepath.baseline.json --update-baseline   # record today's results, commit the file
provenancepath test --baseline provenancepath.baseline.json                     # later: exit 1 only on regressions
provenancepath test --baseline provenancepath.baseline.json --strict-baseline   # or: exit 1 on any difference
```

A regression is a case that now fails and did not, or now fails at a different step, for a different cause, or with a different final verdict. `--strict-baseline` also fails when a case is fixed, passes with a different final verdict, is new, or no longer runs; use it to watch a service you don't control. `--update-baseline` refuses to record a run in which any case errored, so a service that was down never becomes the expected result. Known failures still appear in every report (as `skipped` in JUnit) and fixed ones are listed, so you can tighten the baseline as you go.

### GitHub Action

```yaml
- uses: actions/checkout@v4
- uses: swetechinc/provenancepath@v0.2.0        # pin to a commit SHA in production
  with:
    config: provenancepath.yml
    fixtures: fixtures                       # optional: generate the test fixtures first
    baseline: provenancepath.baseline.json   # optional
```

At a release, the action uses the compiled packages from npm, at exactly that version; at any other commit it builds from source. Both install the dependencies pinned in `pnpm-lock.yaml`. It then runs `provenancepath test`, writes JSON, JUnit, Markdown and HTML reports, adds the Markdown summary to the job page and uploads the reports as an artifact. Inputs reach the shell only through environment variables.

Other commands:

```sh
provenancepath inspect photo.jpg --trust anchors.pem   # verdict, signer, actions, credential history, carrier
provenancepath diff before.jpg after.jpg               # what changed between two files, and why the credential broke
provenancepath inspect https://cdn.example.com/a.jpg   # what Chrome, Firefox and Safari each get from a URL (--as picks one)
provenancepath fixtures ./fixtures                     # 36 test-signed images with expected results (--formats adds mp4,mov video and mp3,wav,flac,m4a audio)
provenancepath init --template upload                 # a starter provenancepath.yml (--list shows the templates)
provenancepath compat --markdown compat.md             # what each installed image, video and audio tool does to a credential
provenancepath fingerprint photo.jpg                   # ISCC codes; index, lookup and resolver are under "Soft bindings" above
```

When a credential builds on earlier ones, `inspect` and the HTML report show its history: each manifest from the newest back to the original, who signed it, with what tool, and what it says was done. Google's C2PA 2.2 sample, for example, is a transcode of an AI image that was itself made from an earlier AI image, four manifests deep.

Reports: `terminal`, `json`, `junit`, `markdown` (for CI job summaries) and `html` (one self-contained file with no scripts). Exit code 0 when everything passes, 1 when a check fails or a step errors, 2 for bad usage or config. When the config names no trust anchors and the inputs are fixtures, the fixtures' **test** anchors are used and every report says so.

## Show Content Credentials on your site

[`@provenancepath/badge`](packages/badge) is a React badge and details panel for the credential a file carries: who signed it, whether it says it was made with AI (including a label only an ingredient carries), its history, and whether the credential checks out. Check the file on the server with `inspect --json`, keep the small summary, and render it:

```tsx
import { toSummary } from "@provenancepath/badge/summary"; // no React: runs on the server
import { CredentialMedia } from "@provenancepath/badge";
import "@provenancepath/badge/styles.css";

// [result] = JSON.parse(output of: provenancepath inspect photo.jpg --c2pa-trust --json)
<CredentialMedia src="/photo.jpg" alt="Harbour at dawn" summary={toSummary(result)} />
```

It has a separate state for a trusted signer, an unknown signer, a file changed after signing (which a harmless rewrite can cause too), an expired certificate, and no credential, which reads "No Content Credentials found. This doesn't say how it was made." and never "not AI". React 18 or 19 as a peer dependency, server-rendered, keyboard and screen-reader friendly. [examples/badge](examples/badge) builds a page with every state.

<p>
  <img src="docs/images/badge-ai-generated.png" alt="The badge's panel open on an AI-generated test image: signed, the signer is on the trust list, made with AI, declared by the signer" width="320">
  <img src="docs/images/badge-changed.png" alt="The badge's panel open on a test image changed after signing: the details describe the file as it was signed and can't be relied on for this copy" width="320">
</p>

[Every state on one page](docs/images/badge-states.png): verified, unknown signer, changed after signing, no credential, not checked. The pictures show test fixtures signed with throwaway test certificates.

## Packages

| Package | Purpose |
|---|---|
| [`@provenancepath/core`](packages/core) | Result model, verdict rules, step diagnosis |
| [`@provenancepath/forensics`](packages/forensics) | Container parsers, store extraction, strip and tamper helpers |
| [`@provenancepath/softbinding`](packages/softbinding) | ISCC fingerprints, soft binding assertions, a manifest index and a test resolution server |
| [`@provenancepath/verifier-c2pa`](packages/verifier-c2pa) | Verifier on the official c2pa-rs engine via `@contentauth/c2pa-node` |
| [`@provenancepath/fixtures`](packages/fixtures) | Test CA, signing helpers, fixture matrix generator |
| [`@provenancepath/runner`](packages/runner) | Config schema, step adapters, pipeline runner, expectations |
| [`@provenancepath/reporters`](packages/reporters) | Terminal, JSON, JUnit XML, Markdown and HTML reports |
| [`@provenancepath/cli`](packages/cli) | The `provenancepath` command |
| [`@provenancepath/badge`](packages/badge) | A React badge and details panel that show a file's Content Credential |
| [`provenancepath`](packages/provenancepath) | Installs the `provenancepath` command (`npx provenancepath`); the only package with a command |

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

The tests sign real files and verify them with the real C2PA engine, run real sharp and ImageMagick, and talk to a real local HTTP server. Nothing is mocked. The ImageMagick tests are skipped when it is not installed.

To try the CLI from a checkout: `pnpm build && node packages/cli/dist/bin.js --help`. `bash scripts/pack-smoke.sh` packs every package as it would be published, installs the `provenancepath` package alone into an empty project with npm (its `@provenancepath/*` dependencies resolved to the other tarballs, as the registry would) and runs the installed command; CI runs it on every pull request. Releasing is described in [docs/releasing.md](docs/releasing.md).

## Scope and limits

- Formats: JPEG, PNG, WebP, AVIF, MP4 and QuickTime MOV are tested end to end, with fixtures (`fixtures --formats mp4,mov` for a signed 2-second clip, and a signed fragmented MP4); the tool matrix includes AVIF and HEIC encoders, FFmpeg, qt-faststart, MP4Box and HLS and DASH packaging. HEIC is verified and inspected, and its C2PA box can be stripped or tampered when the file keeps its offsets in `iloc`. GIF, TIFF and SVG are verified by the engine but not taken apart.
- Streams: the `package` step reads fragmented MP4 (CMAF) output from HLS or DASH, one rendition at a time, from the packager's local output directory. When video and audio are separate renditions, it reads the video and compares only the video. MPEG-TS segments, encrypted streams, live playlists and files outside the output directory (symlinks included) are refused with a reason. ProvenancePath does not sign streams. Streams signed segment by segment are checked against their Merkle tree (`c2pa.hash.bmff` v2 and v3 with `merkle` maps, tested with `c2patool` 0.29.1 for HLS and DASH); fixed and variable block sizes inside one segment are refused with a reason.
- Audio: MP3, WAV, FLAC and M4A are tested end to end, with fixtures (`fixtures --formats mp3,wav,flac,m4a`) and audio tools in the tool matrix (FFmpeg, SoX, LAME, id3v2, eyeD3, Mutagen, MP3Gain, the FLAC tools, MP4Box, ExifTool). The audio is hashed apart from its tags (MPEG frames, the PCM data in 10 ms blocks, FLAC frames, M4A samples), so a tag edit, a cut without re-encoding and a re-encode read differently. A WAV cut is recognised when it starts on a 10 ms boundary, and the last part-block of a cut is not compared, so a change in its final 10 ms goes unseen. Cuts are named for audio up to about two and a half hours of WAV or seven hours of MP3 or M4A; longer files read a cut as a change. Ogg, Opus and AIFF are not covered: the C2PA engine used here does not sign them.
- Remote manifests are checked only when you give a folder that holds them or turn on fetching; otherwise they read as `remote`, unverified. `simulate: strip` removes embedded stores, not the XMP link, so on a file with a remote manifest it changes nothing. A manifest fetched by the C2PA engine itself (the library's older `remoteManifestFetch: true` option) skips the address checks above; use `remoteManifests.fetch` instead.
- Soft bindings: ISCC fingerprints are computed and matched here. Watermarks are embedded and decoded only by a plug-in you give it; ProvenancePath trusts its output as far as the JSON contract goes, and a decoder can report a watermark that is not there. This repository measures TrustMark only in CI, because its models download from Adobe's server. Its first two runs kept the watermark through 33 of 42 steps and read one in 2 of 97 unmarked images ([results](docs/compatibility.md#found-again-by-watermark-adobe-trustmark-2026-12-19)); there is no baseline yet. HEIC output is not decoded on every machine; where it is not, its fingerprint is compared on bytes alone and the report says "not decoded here". The same goes for audio and video on a machine without `fpcalc` or FFmpeg. Chromaprint finds nothing in a clip of two seconds or less (such as the audio fixtures), so it gets no Audio-Code. An MP4 or MOV gets a Video-Code from its picture only, as in `iscc-sdk`; one with no video track gets an Audio-Code. Codes made with other FFmpeg or `fpcalc` versions than the test vectors' (FFmpeg 6.1.1, `fpcalc` 1.5.1; `iscc-sdk` 0.9.7 downloads FFmpeg 8.1 and `fpcalc` 1.6.0) were not compared bit for bit. HLS and DASH output is not fingerprinted. The `resolver` command is a test server with an optional bearer token, not a production service; real resolution services use OAuth 2.0.
- ProvenancePath tests and explains. It does not sign production content or manage production keys.
- It produces engineering evidence. It does not certify compliance with any law, including California's AI Transparency Act; have counsel review how you use its output.

## License

Apache License 2.0. See [LICENSE](LICENSE).
