# Lessons and self-review log

Each round ends with a short review: what broke, what was learned, what to change next.

## Round 1 (2026-12-11)

**Findings from real runs**

- `@contentauth/c2pa-node` 0.12.3: `Builder.signAsync` rejects a `LocalSigner` (it expects a callback signer). Use `Builder.sign` for local test signing.
- c2pa-rs now requires the first action to be `c2pa.created` or `c2pa.opened`; a manifest without actions fails to sign.
- The engine refuses to sign with a certificate that is expired at signing time, so an "expired signer" fixture cannot be produced by normal signing. Deferred; it needs a back-dated signing path or a pre-built file.
- ImageMagick 6.9 keeps the APP11 store on JPEG re-encode, so the output carries a credential that fails as tampered. sharp, Pillow and ffmpeg drop it.
- Inserting any segment ahead of the APP11 store breaks the data hash even when pixels are untouched. This is the `carried-container-rewritten` cause.

**Bug caught by the tests**

- `Buffer#slice` returns a view, not a copy. The tamper helper modified the shared fixture buffer in place, which made the "stripped" fixture silently differ from its source. Fixed by copying with `new Uint8Array(buf)`; a regression test now checks that helpers never mutate their input.

**Gaps to close next**

- No CLI yet, so the work is only usable as a library.
- Essence hashing tells "same coded data" from "different coded data", but not "re-encoded to identical pixels" (for example lossless `jpegtran -optimize`). A decode-based pixel comparison, as an optional adapter feature, would close that.
- Trust is binary against one anchor set; real deployments need the C2PA trust list plus local anchors, with the list version recorded in every result.

## Round 2 (2026-12-11)

**Findings from real runs**

- ImageMagick 6.9.12 treats JPEG APP11 as an opaque profile. A store that fits in one segment is copied unchanged (so a re-encode leaves a stale manifest that reads as tampered), but a store larger than one segment is concatenated and re-cut at 65,533 bytes without the JPEG XT packet header on each continuation. The engine then cannot even read it ("JUMBF box declares 222498 bytes, but APP11 segments provide 65525"). Forensics now detects this and the diagnosis says so.
- Derived (re-signed) JPEG fixtures carry their parent's manifest, so they exceed 64 KiB and hit the same ImageMagick problem. Real platforms re-sign derivatives, so large stores are the normal case, not an edge case.
- The first tampered fixtures for PNG and WebP flipped a bit in compressed data, which made them undecodable. Every pipeline step then crashed on them and the run reported errors instead of results. Tampered PNG now changes one filtered pixel byte and recompresses; tampered WebP swaps in the coded data of another encode of the same size. All three decode, and all three still fail validation.

**Review of my own output**

- The first terminal report repeated the same two-line explanation and fix for every failing file (29 times in one run). Causes and fixes are now grouped once per pipeline, and each file gets one line with the chain of verdicts and where it broke.
- A test caught that my test HTTP server matched the request URL including its query string; the adapter was right. Worth remembering that a failing test can be the test.

**Gaps to close next**

- The http adapter reads the whole response before checking its size when the server sends no length. Stream with a byte cap instead.
- Grouped causes show the first case's specifics (for example a store size) for the whole group.
- The JSON report keeps every observation in full (about 650 KB for 54 cases). Fine for CI artifacts; a summary mode would help for large inputs.
- Not yet checked in a browser: the HTML report's layout. It is escaped and has a no-script CSP, and its structure is tested, but nobody has looked at it.

## Round 3 (2026-12-11)

**Findings from real runs**

- Re-signing a resized fixture with the original as parent ingredient gives a valid credential, a byte-identical embedded parent manifest and the same disclosure class, on every format: the fix the diagnoses recommend works with the reference engine.
- When the re-signer does not repeat the parent's digital source type, the AI disclosure survives only in the ingredient chain. A viewer that reads only the active manifest would show no AI label. ProvenancePath now reports this as `basis: ingredient-chain`.

**Bugs caught by the tests**

- Lineage first compared each output only with the step right before it, so `resize → resign (parent: original)` reported no lineage. It now looks for the parent among all earlier assets.
- The ingredient-chain walk kept its visited set per call, so a cyclic (or crafted) chain recursed until the stack overflowed. The set is now shared across the walk; a test covers the cycle.
- My own manual check of the baseline exit code was wrong: I piped the CLI into `tail`, so `$?` was `tail`'s. The CLI test now asserts exit 1 on a regression and 0 on known failures.

**Closed from round 2**

- The http adapter now stops reading a response as soon as it passes the size cap, even without a Content-Length.

**Gaps to close next**

- The terminal and HTML reports do not yet show lineage and disclosure per step (they are in JSON).
- The Action has been exercised locally through its script, including an input crafted to inject shell code; its first real run is the CI self-test on the pull request.
- Still not checked in a browser: the HTML report's layout.

## Round 4 (2026-12-11)

**Findings from real runs**

- The first CI run failed on Linux, and the failure was a finding: GitHub's `ubuntu-latest` (26.04) ships ImageMagick 7.1.2, which drops the credential on a JPEG re-encode, while ImageMagick 6.9 keeps it and leaves the file reading as tampered. My tests had assumed version 6. They now assert each version's behaviour, and CI prints the version it installed.
- The compatibility matrix on 9 tools: most drop the credential, but ExifTool (setting a single tag), `jpegtran -copy all -optimize` and OptiPNG keep it while changing bytes it covers, so the file reads as tampered. Lossless and metadata-only tools are the risk, not re-encoders.

**Review of my own output**

- The first compat terminal output stripped the symbols with a regex that only removed the first one, so a split cell printed a stray emoji. It now renders plain words for the terminal and symbols only in Markdown, and says why a kept credential is invalid.

**Limits I hit**

- I could not install the extra tools in my own environment, so the 9-tool table comes from CI. Downloading the CI artifact was blocked by my network, so I copied the table from the job log; the next run's summary will carry the causes too.

**Gaps to close next**

- OptiPNG's lossless recompression is reported as a re-encode; a decoded-pixel comparison would say "pixels unchanged". (I expected this for jpegtran too, but the second CI run showed jpegtran kept the coded image data and only rewrote the container. My guess was wrong; the measurement corrected it.)
- Closed in this round: terminal and HTML reports now say "ai-generated label lost" when a step drops an AI disclosure, and show lineage when a step re-signs.

## Independent code review (2026-12-11)

An independent review of the whole pull request found 5 important issues and 5 small ones. All are fixed, each with a test in `packages/runner/test/review-fixes.test.ts`.

**Important**

- A credential that points to a remote manifest, or a file too damaged to parse, was reported as an embedded, invalid credential. The verifier now reports `remote` when the engine asks for a remote fetch, and `none` when no C2PA store is in the bytes at all.
- The resign adapter and the fixture signer used the engine's default context, which fetches remote manifests. A pipeline output could make the test machine fetch any URL. Both now use an offline context with remote and OCSP fetches turned off.
- `digitalSourceTypeKept` failed after a re-sign even when the AI label survived in the ingredient chain. It now passes when every wanted label is in the chain.
- A re-sign two steps after the original, with a lossless step in between, was reported as "replaced". Lineage now checks every earlier step's manifest.
- The HTTP adapter overwrote a configured `Content-Type` and could send a header that broke multipart bodies.

**Small**

- A command that wrote over 16 MB, or was cancelled, was reported as a timeout. Each cause now has its own message.
- A truncated JPEG with no end marker counted its last bytes as trailing data.
- The PNG tamper helper miscounted row length for interlaced images.
- With a baseline, the Markdown and terminal headline coloured known failures as new failures. It now follows regressions.
- Two case ids that sanitise to the same folder name overwrote each other's artifacts. Folders now get a short hash suffix when sanitising changes the id.

**Lesson**

- My own reviews while building missed all of these. A fresh review with no stake in the design found the network-fetch risk, which matters most for a tool that runs on untrusted pipeline output. I will run one before every merge.

## Round 5: real files and real services (2026-12-11)

Garry asked to keep building and make sure it really works before any release. So this round ran ProvenancePath on files and services it did not make.

**What real signed files showed**

- An expired signing certificate (a 2022 Nikon image) was reported as `broken`, as if the file were tampered. It is a trust problem, so it is now `untrusted` with the reason ("expired").
- A C2PA conformance sample whose ingredient signature is invalid was reported as fine, because the active manifest is fine. Ingredient failures are now reported separately.
- Bing Image Creator marks its images as AI-generated only in a free-text action description, with no IPTC digital source type. Tools that read the IPTC type, as ProvenancePath did, call them `unknown`. It now reports `ai-generated` with basis `free-text`, and says machine-readable tools will miss it.
- ChatGPT (DALL-E) puts the AI label only in the ingredient manifest. The ingredient-chain rule from Round 3 already caught it.
- AVIF, HEIC, MP4, GIF and SVG files were all reported as malformed, because the forensics only knew JPEG, PNG and WebP. They are now recognised, and AVIF, HEIC and MP4 are taken apart (the C2PA `uuid` box, with `iloc` offsets rewritten when it is removed).
- An XMP `self#jumbf=` pointer was shown as a remote manifest address. Only http and https pointers count now.
- With the C2PA trust list and the interim Verify list, the Bing and ChatGPT images verify as trusted.
- Truepic's 2023 sample files, listed as valid on the Verify site then, fail `assertion.dataHash.mismatch` under today's c2pa-rs. I left them out of the corpus rather than pin a result I can't explain yet.

**What real services showed**

- Next.js 16.5.1 Image dropped the credential and the AI label in all 24 cases (4 formats, 3 Accept headers), and turned WebP and AVIF into JPEG for `Accept: */*`.
- Thumbor 7.8.0 dropped them in every case, even when asked for no change.
- sharp's `keepMetadata()` keeps EXIF, ICC and XMP but not the C2PA store.
- The same happened to the real Bing and ChatGPT images in all three services.

**Fixes the runs forced**

- These services fetch images by URL instead of taking an upload, so the `http` step had no way to test them. It now serves the input from a one-off local address (`serveInput`), and says so when the service never fetched it.
- A PNG that sharp re-encodes with its own default settings can come out with byte-identical image data, and was diagnosed as a metadata-only rewrite with a fix that only fits that case. The fix text now covers both.
- Files outside the config's folder showed up as `../../.corpus/x.jpg`. They are now named by file name.

**Limits I hit**

- I ran Next.js and Thumbor on my own machine. Round 6 moved them into CI.
- I could not get real Gemini or Adobe Firefly images with a known source and licence, so the corpus has none.

**Independent review of Round 5**

A fresh review found 7 bugs, all fixed with tests in `packages/runner/test/review-round5.test.ts`:

- A trust file whose first line was a URL made the engine fetch that URL, because the engine fetches any trust value that starts with `http`. Only the PEM blocks are passed on now.
- A service that opened a connection to the served input and never finished its request could hold a run open forever. Open connections are now closed when the step ends, with short request timeouts.
- An 18 KB HEIC with a crafted `iloc` box ran the process out of memory. Every `iloc` read is now bounded to the box and the extent count is capped.
- Removing a C2PA box that sat after the first `mdat` left later item offsets pointing past the end of the file. Every offset past the box is shifted now.
- An HTML error page with an inline SVG was taken for an SVG image, so a failed request looked like a stripped credential. The SVG root element must be `<svg>`.
- The free-text AI rule matched the Spanish word "imagen" and sentences such as "no generative AI was used", and called a composite with an AI-made part AI-generated. It now needs "Google Imagen", skips negations and follows ingredient relationships like the IPTC rule.
- Two inputs could get the same id. Ids are now checked across all inputs, and a file outside the config's folder is named by file name only when that name is unique. Baselines that used `../` ids from this branch would need updating; none were released.

The lesson from Round 4 held: the review found real problems my own tests did not, two of them security problems in code that handles untrusted service responses and files.

## Round 6: services in CI (2026-12-11)

- The service examples now run in CI against committed baselines, using ProvenancePath's own baseline feature. The check fails in both directions: when a service breaks credentials differently, and when it stops breaking them, because then the README and compatibility notes would be wrong.
- Next.js refused to build the example inside the repo: it found the repo's pnpm lockfile and took the repo root as the workspace. The example now sets `turbopack.root` to its own folder.
- I checked the baselines are stable by running all three services twice with no differences, and checked the failure path by pointing a pipeline at a different endpoint.
- Every dependency is pinned, including dependencies of dependencies: npm lockfiles for the Node examples (installed with `npm ci`) and a full `pip freeze` for Thumbor. A new release of a service then shows up as a deliberate baseline update, not a surprise.
- A second review of the CI script found that recording a baseline while a service was down would have saved a baseline full of errors, and that cases dropped from a run never failed it. Both are fixed: a baseline is only written when every case ran, and a missing case fails the check. It also asked whether stopping `npx next start` stops Next.js. It didn't: a server from my first run was still running. The script now starts the `next` binary directly, and refuses to start when a port is already taken, since the health check would otherwise reach the wrong server.

A second, full review of the Round 6 pull request found one important gap and eight small ones, all fixed:

- The baseline ignored the final verdict. A service that started turning `broken` into `missing` would have matched, as would a passing case whose result changed. A failing case now regresses when its final verdict changes too, and the new `--strict-baseline` flag fails on any difference at all: regressions, fixed cases, passing cases with another verdict, new cases and missing ones. The service check uses it, since there we want to hear about every change in a service we don't control.
- `--update-baseline` itself now refuses to record a run in which any case errored, so the check no longer depends on the script running the tests twice.
- Smaller fixes: the Next.js example's `start` script listens on 127.0.0.1 only, the upload server caps uploads at 50 MB and says it is a test fixture, the workflow uses Python 3.13 (the version the Thumbor pins came from) and does not keep the checkout token, and the READMEs explain the upload server's 4 known failures and why its PNG "resize" cases are only re-encodes.

The lesson: a regression check is only as good as what it compares. "Same status, same cause" looked complete until I asked what else a service could change without the check noticing.

## Round 7: pixels and real AI images

- Comparing coded image data was not enough. OptiPNG and `jpegtran -optimize` change the compressed bytes without changing a pixel, and ProvenancePath called that a re-encode. A hash of the decoded pixels (every frame, with grey and palette storage expanded to RGBA so the same picture matches however it is stored) now tells a lossless re-compression from a real one. The useful message for a platform is "nobody touched the picture, and the credential still reads as tampered".
- The service baselines caught the change at once: Thumbor's no-op URL returns PNGs with identical pixels, so 6 cases moved from `stripped-and-reencoded` to `stripped-lossless`. That is the strict baseline doing its job, and the baseline was updated on purpose.
- Real files found a real bug. Google's C2PA 2.2 sample is AI-generated, then transcoded; the transcode manifest declares only `algorithmicallyEnhanced`. ProvenancePath read the active manifest first and called the image an enhancement. An edit declared on top of an AI-made parent now keeps the parent's AI class, and says that a reader of the active manifest alone will miss it.
- Real files also expire. Adobe's credentials carry a timestamp from an authority on the trust lists, so they stay verified after the certificate expires. Google's timestamps come from Google's own authority, which those lists don't include, so a Gemini image verified today will read as untrusted after February 2027. The corpus now records an expiry date and the expected result after it, instead of failing on that day. The C2PA publishes a separate time-stamping trust list that includes Google; the engine version used here does not take it, which is the next thing to fix.
- `inspect --json` did not include the disclosure, though the terminal output did. It does now.

A review of the Round 7 pull request found 3 important issues and 7 small ones, all fixed:

- My first pixel hash converted everything to sRGB, which maps different values to the same output: a P3 image converted to sRGB by sharp's defaults hashed as "identical", the opposite of what the hash is for. It now hashes the samples as stored, with no colour management, and records the colour profile separately, so a dropped profile is named instead of hidden. Float and 32-bit samples are not fingerprinted, frame timing is part of an animation's hash, and the memory limit is by bytes.
- The `never-looks-tampered` check in the starter config, the README and the basic example listed the old tampered causes, so it would silently have stopped catching lossless optimizers once they got their own cause. Every new cause has to be added wherever causes are listed; the lists now include `carried-lossless`.
- The Gemini file's expiry was a date, but the certificate expires at 15:15 UTC, so CI would have failed for 15 hours that day. Expiry is now the exact `notAfter` time.

A second review, before merging, found 1 important issue and 4 small ones, all fixed:

- sharp converts CMYK to sRGB on decode even when told to keep the profile, so the "CMYK keeps its four bands" comment was false and close CMYK values hashed as identical. CMYK now stays in CMYK, and a test with two close values proves it. The same mistake as the first review, in a colour space I had not tried: the claim in a comment needs a test that would fail if it were wrong.
- Dropping an EXIF orientation tag rotates the picture on screen, so it is now part of the hash. Animated PNGs and colour spaces sharp converts (such as Lab) are not fingerprinted, because sharp decodes only the first APNG frame and converts the others.
- The colour profile note now shows on container-only causes too.
- Splitting `carried-lossless` out of `carried-reencoded` would have silently weakened any existing config that listed only `carried-reencoded` in `causeNot`. Ruling out a re-encode cause now also rules out its lossless kind.

## Round 8: time-stamp trust

- In Round 7 I passed the C2PA TSA trust list as signer anchors, saw no change, and wrote that the engine could not take it. The engine has a separate `tsaTrust` setting; I had not looked for it. With it, both of Google's expired samples verify. The lesson: "the library can't" needs the library's own settings reference behind it, not one failed attempt.
- A credential can verify today and fail on a date nobody chose. That date is in the file (the signing certificate's expiry) and is only lifted by a trusted timestamp, so ProvenancePath now reports the timestamp on every result and warns on `inspect` when a verified credential depends on its certificate staying valid. For a platform that re-signs, the `timestamp` expectation turns this into a CI check.
- Only Google's credentials needed the TSA list. The corpus keeps both answers: every file is checked with and without the list, and the Google files record how their result differs.

A review of the Round 8 pull request found 3 important issues and 4 small ones, all fixed:

- My first version reported Firefly's, Bing's and ChatGPT's timestamps as "trusted". The engine reports `timeStamp.trusted` for every claim version 1 manifest whatever the trust settings, even with no trust list at all, so that was the engine's default and not a check. "trusted" now needs a version 2 claim and a trust policy; version 1 timestamps are `unchecked`. I had read the code name and believed it.
- A timestamp that does not match its signature was reported as "not checked (no trust policy)". It is now `invalid`, and named.
- Dropping the Gemini file's expiry date would have broken CI on 2027-02-20 in the run without the TSA list, which still expires. The corpus now has an after-expiry result for that run only.
- Smaller: the `timestamp` expectation skips outputs with no valid credential instead of passing them as "none", a bad PEM file gives a usage error instead of a stack trace, and every corpus file is now checked without the TSA list too.


A second review, before merging, found 2 important issues and 5 small ones, all fixed:

- No test showed that the TSA list from a config or from `--tsa` reached the verifier: the tests used the fixture signer, which adds no timestamp, so they passed with the list or without it. Tests now run a pipeline and `inspect` on the real Gemini and Google files, and each fails if the list is dropped. A test of a setting has to use an input whose result depends on that setting.
- `inspect` chose the reason a timestamp was not checked from the trust result, so an expired claim version 2 file with no trust policy was blamed on claim version 1. The reason now comes from the trust policy and the claim version.
- Smaller: the `--tsa` hint no longer shows when `--tsa` was given; a certificate block that does not parse is refused, and the error names the option that holds it (before, the engine dropped it without a word); the library refuses `timestampAnchors` without a trust policy, like the CLI and the config; the HTML report shows the timestamp; and the compatibility table had the wrong verdict for the bad-signature sample.

## Round 9: AVIF, HEIC and credential history

- The first AVIF run said ExifTool's change was a lossless re-encode, because ProvenancePath hashed the whole `mdat` box and ExifTool puts its new Exif item there. The image item was untouched. Hashing the image items found through `iinf` and `iloc` gives the right answer, and a real single-image HEIC agrees. A format-specific shortcut (one box holds the image) was true for the files I made and not for the files tools make.
- The roadmap promised "lineage and disclosure in the reports", but those were already there; what was missing was the chain behind them. Google's sample turned out to be four manifests deep, two of them AI-created, which no single line could show.
- Hosted CDNs were the part I could not do: they need accounts, and the free proxy and the imgproxy image were both out of reach from this machine. The table says so rather than leaving a gap.

Review of the Round 9 pull request. An independent review found that the item hash was right for stills and wrong elsewhere. An animated AVIF keeps its frames as track samples that no item points at, so a changed frame went unnoticed: a false "image unchanged", the worst kind of answer for this tool. A crafted file that pointed 65,535 extents at the same megabyte took 35 seconds to inspect. A grid kept in `idat` fell back to the whole `mdat`, and the docs called a single-image HEIC "multi-tile". The item hash now applies only to files with no `moov` box, reads `idat`, includes the item properties (so a rotate or crop counts), and gives up past twice the file's size. Each fix has a test that fails on the old code. The lesson repeats Round 8's: a shortcut that is right for the files in front of you needs a test from the files you haven't made yet, and the review is where those come from.

Second review of the Round 9 pull request. The item hash covered the coded bytes and the item properties, but not what decides which picture a file shows: the primary item (`pitm`), the item references (grid tile order, alpha, thumbnails), the hidden flags and the item ids. A second review changed each of these in real files made by heif-enc and avifenc, and the hash stayed the same while the decoded picture changed. Those are now part of the hash, with references from metadata items left out so ExifTool's tag still reads as a container rewrite. Data kept in another file (a `dref` index) now falls back to hashing `mdat`. Diagnosis also no longer says "image data unchanged" when the decoded pixels differ, so a gap in the hash can't produce that answer again. History lines in the terminal now replace control characters from titles. The pattern repeats: a hash that stands for "the image" has to cover everything that decides the image, and the cheap guard is a second, independent signal that can overrule it.

## Round 10: MP4 video

- ProvenancePath already read MP4, but it hashed the whole `mdat` box as "the image data". Every FFmpeg remux and fast start therefore read as a re-encode, though no frame changed. The fix was to read the sample tables and hash each frame and audio packet in decode order; the same hash then comes out of a plain file, a fast-start file and a fragmented one. Decoding frames, which I planned first, was not needed: the coded samples answer the question, and FFmpeg's frame checksums confirmed it.
- A cut made with `-c copy` was the case I had not planned for. It is neither "unchanged" nor "re-encoded", and calling it a re-encode would send a platform looking for the wrong fix. Hashing each group of frames from one keyframe to the next shows which part of the original was kept. The new causes refine the re-encode causes, so existing configs keep catching them.
- Stripping an MP4 used to refuse, because removing a box moves every frame. It now moves the chunk offsets too, including fragment base offsets and the fragment index that FFmpeg writes at the end of a fragmented file, which I found only by listing the boxes of a real file. A test inserts a box into a real fragmented file and checks that stripping gives back the original bytes.

Review of the Round 10 pull request. An independent review found 5 important issues and 1 small one, all fixed:

- The sample hash covered the coded bytes and nothing else, so a speed change, a rotation, a crop in the codec settings, a disabled track or an edit list that skipped a second all read as "video and audio unchanged". The same mistake as Round 9: a hash that stands for "the video" has to cover what decides what a viewer sees. Each track now has a second hash of its codec settings, rotation, timing and edit list, normalised only where muxers really differ (encoder names, bitrate boxes, priming, the first and last frame's duration), and an edit that keeps the frames but changes how they are shown is named as one.
- A cut was recognised by keyframe groups, and the last group was not checked, so new content spliced after a cut read as a cut. Audio was "shorter" if it had fewer packets in the same codec, so replaced audio beside a cut video read as a cut too. Every frame and packet now has its own short hash, and a cut must be a run of the original's, byte for byte. The hashes stay out of JSON reports.
- A start trim with `-ss` keeps every video frame and hides the first part with an edit list, and was called a re-encode. It is now an edit.
- Fragments whose data follows the previous fragment's, with no explicit base offset, were read from the wrong place, so one FFmpeg fragmenting option read as a re-encode.
- Smaller: stripping an encrypted MP4 now moves its encryption data offsets (`saio`), and a file whose tables can be read is no longer compared with one hashed as a block.

Second review of the Round 10 pull request: 3 important and 3 minor findings, all fixed.

- The tolerance for muxer differences at a track's ends was measured against the longest frame anywhere in the track, so on a variable-frame-rate clip a frame held for two seconds let a 1.5-second start trim read as unchanged, and a first frame stretched to a minute did too. Tolerances are now tied to the frame at that end and capped at half a second. A tolerance has to be bounded by the thing it forgives, not by the largest value in the file.
- The track hash left out which codec settings entry each frame uses, and the presentation hash left out the movie-wide rotation matrix and the audio volume. Both are now covered; the lesson from Round 9 again, that every field a player reads belongs in the hash.
- A few dozen bytes of fragment could describe two million empty samples and cost a quarter of a gigabyte of memory. A file may now describe no more samples than it has bytes.
- A plain remux of a file with chapters read as an edit, because muxers add or rewrite chapter and data tracks. Only video and audio now decide the verdict.
- When one file's sample tables could not be read, the report still said "re-encoded". It now says it can't tell.

## Release candidate 0.1.0-rc.1

Review of the release pull request: 3 important and 4 minor findings, all fixed. The release workflow installed dependencies, whose install scripts run arbitrary code, in the same job that held the npm token and the OIDC token; it is now split into an unprivileged job that tests and packs, and a publish job in a protected environment that only uploads those tarballs with `--ignore-scripts`. The token is an environment secret limited to `v*` tags, and the docs say a first publish needs a token that covers a package that doesn't exist yet. The pack check installed every tarball at once, so the wrapper package's own command was never run (the CLI package declared the same command and won) and a missing dependency would have been hidden by its neighbours; it now installs the wrapper alone, resolves the rest from the tarballs as the registry would, and checks the command comes from the wrapper. A test now checks that only one package declares the command and that the publish order puts every dependency first. Smaller ones: the fixture claim generator's version was hardcoded, the first pre-release also becomes npm's `latest`, the README's `--formats mp4` would have dropped the images, and pnpm users must approve the C2PA engine's install step. The pattern: a smoke test proves only what it installs the way a user would, and a release job should never run code it didn't write while holding the key.

## Round 11: MOV and streaming

- I started by checking what the tools really do before writing code. The C2PA engine signs and verifies MOV like MP4, so MOV needed no new verifier work; the work was in reading it. FFmpeg's MOV is the same frames and packets wrapped differently, and each difference (a version 1 sound entry, the `wave` box, a channel layout that only says "mono", vendor fields, an `hdlr` in the media information) first made a MOV to MP4 conversion read as an edit. Each normalisation is narrow, and a test shows the conversion fails without it; a changed sample rate or a real start delay still reads as a change.
- Both packagers drop the credential. I expected FFmpeg to, since it drops it on a plain remux, but not MP4Box, which keeps it on interleaving. The useful thing to tell a platform is not "the credential was lost" but where a stream's credential has to come from: the C2PA stream model puts it in the init segment with a proof per segment, so it must be made at or after packaging. The diagnosis says that instead of the usual "re-sign the derivative".
- The packagers' output also showed two harmless differences that would have read as edits: FFmpeg's HLS init segment shows the audio's priming packet and delays the video by exactly that packet, and MP4Box keeps QuickTime's `wave` box next to its own `esds`. A third was not harmless: MP4Box interleaving a MOV drops the AAC configuration. A comparison that forgives too much would have hidden that; this one reports it.
- Writing my own DASH test manifests found a bug in my own reader: BaseURL is element text, and my XML reader kept only attributes. Hand-written inputs that use the less common parts of a format are worth the time.
- What I could not do: check the stream reader against a stream signed with per-segment Merkle proofs. That needs `c2patool`, which I did not install in this round.

Review of the Round 11 change, before the pull request: 6 important and 4 minor findings, all fixed.

- The rule I added for FFmpeg's HLS edit list forgave any empty edit within a frame of the first frame's time. With the existing one-frame tolerance, that hid a 100 ms audio delay and a 40 ms video delay, which the previous release caught. Looking again at what FFmpeg writes showed the real pattern: it shows the audio's priming packet and delays the video by exactly that packet. The rule now accepts exactly that and nothing else. A tolerance written to make one example pass has to be checked against the nearby cases it must not pass.
- Reading QuickTime's version 2 sound entries, I kept the channels, rate and sample size and dropped the format flags, which say whether PCM is integer or float and which byte order it uses. The lesson from Rounds 9 and 10 again: every field a decoder reads belongs in the comparison.
- The stream reader checked paths by their text, so a symlink in a packager's output could make it read any file on the machine and copy it into the report artifacts. Files now have to resolve, links included, to regular files inside the output directory. A master playlist that named itself recursed until memory ran out; byte ranges re-read the whole file each time; template padding, segment lists and variant lists were unbounded. A custom packager is a command the user runs, but its output is still input, and the reader now treats it that way.
- Most real DASH output keeps video and audio in separate renditions, and reading one of them reported the other as "removed". The reader now says which kinds it read, and the comparison leaves the unread kind out.
- Smaller: `-map 0` made FFmpeg's HLS muxer fail on a camera MOV with a timecode track; negative byte ranges were accepted; the README claimed live and encrypted streams were refused before the code checked for them; a second init segment part way through a playlist was silently misread.

Second review, before merging: 3 important and 2 minor findings, all fixed.

- The edit-list rule from the first review was still too narrow. The test fixtures have no B-frames, and with B-frames (x264's default, and most cameras and phones) FFmpeg's HLS init segment delays every track by the reorder delay. Each track's empty edit then matched nothing, so the built-in HLS packager reported every typical video as edited. Separate-audio HLS failed the same way, because the audio the rule looked for was in the rendition not read. I replaced rules about particular edit lists with what they are meant to protect: when each track starts relative to the video. That one comparison accepts every packager output tried (48 runs across frame rates, B-frames, sample rates, segment lengths and layouts) and still catches a 40 ms delay. The lesson is the same as the first review's, one level up: a fixture that lacks a common feature (B-frames) hides whole classes of real input, so test media should look like what users have.
- When only the video rendition was read, the summary still said the audio was unchanged. It now says which kind was not compared.
- Smaller: DASH lets the Period, AdaptationSet and Representation each give part of a SegmentTemplate, and MP4Box splits it that way; the reader now merges them. The compatibility table said MP4Box remuxing a MOV was container only, when the tool itself reports the lost AAC configuration.


## Round 12: signed streams

- I built `c2patool` and signed real HLS and DASH streams before writing any verifier code, then read the C2PA library's source for how it hashes a segment. The format leaves room for guesses (which boxes the exclusions reach, where the flag bytes sit, whether the offset is hashed), and each guess I would have made was wrong in at least one place. Porting the algorithm from the source and checking it against `c2patool` on the same bytes was faster than reasoning from the specification.
- The useful finding was not the port but its gap: `c2patool` reports a stream with a segment missing, repeated or swapped as valid. A Merkle proof says a segment belongs to the tree; it says nothing about whether the playlist serves all of them in order. That is exactly what a CDN or a manifest rewriter can get wrong, so ProvenancePath checks it.
- Checking a stream made the old fixture blind spot show again. My first test clip had no B-frames; the signed one has them at 10 fps, and FFmpeg's leading empty edit (200 ms there) read as a delayed presentation. The allowed lead now adds the video's own reorder delay instead of a fixed figure that only fit 25 to 30 fps.
- A copy step turned a valid stream into "broken", because the step's output went on as one file and lost its segments. A step that passes bytes through unchanged now passes the stream through too; any other step's output is a file unless the step itself returns a stream.
- The first attempt at the recommended fix (package, then sign with the source as parent) produced an invalid manifest: I wrote a `c2pa.opened` action by hand, which `c2patool` does not link to the parent. The example now leaves that action to `c2patool`. Testing the fix you recommend is part of recommending it.

Review of the Round 12 change, before the pull request: 3 important and 4 minor findings; all fixed but one minor.

- The segment check was correct but slow on hostile input: placing each top-level offset scanned every other one, and each proof box hashed the whole segment again. A segment padded with 160,000 empty boxes took a minute, and so did 4,000 copies of a real proof box, which the signer's own exclusions leave out of the hash. Offsets are now placed in one sorted pass, a segment is hashed once per algorithm, and a segment with more proofs than the manifest has trees is refused. Both cases now take well under a second. A port can be faithful to the reference and still inherit its cost; untrusted input needs its own bounds.
- My fix for FFmpeg's HLS edit lists forgave the B-frame wait whatever the edit list did with it, so a 0.2 or 0.3 second delay at 10 fps, which the previous release caught, read as on time. The allowance is now the exact pattern the muxers write: the wait shown with no empty edit (MP4Box), or an empty edit exactly as long as the wait in front of an edit that skips it (FFmpeg's HLS). One gap remains and is documented: a delay of exactly the wait looks the same as what FFmpeg writes. Same lesson as Round 11, again: a tolerance has to be tested against the nearby inputs it must not pass.
- The recommended flow broke streams of 11 or more segments, because `c2patool` signs segments in file name order and `seg_10` sorts before `seg_2`. The four-segment fixtures hid it. The example now zero-pads the names and was checked with a 12-segment stream, and the compatibility notes say why.
- Smaller: `inspect` and `diff` crashed with a stack trace on a playlist naming a missing segment, and the reader's messages spoke of "the packager" for playlists the user supplied; a stream with no media segments read as valid; the compatibility table guessed what `c2patool` does with a stream joined into one file (it reports it invalid, which I then checked). Not changed: where the C2PA library and this port differ on input no signer writes (a box of size 0 in a segment, the default hash algorithm of a tree that names none), the port is stricter; it can only reject a stream, never pass a changed one.

## Round 13: audio files

- I signed files in all four formats and ran every audio tool on them before writing the diagnosis, as in Round 12. The measurements changed the design twice: the credential's hash covers the tags as well as the audio, so a tag edit breaks it (the opposite of what a reader might expect from images, where XMP edits are the usual way in), and LAME and MP3Gain copy the old manifest onto changed audio. Neither would have been in a design written from the specification.
- MP3Gain's tag mode first read as a changed signed file with unknown cause. It writes an ID3v2.4 tag with the unsynchronisation flag set, and the tag reader did not undo it, so it no longer found the credential that was still there. ID3 has three versions that unsynchronise differently (the whole tag in 2.2 and 2.3, per frame in 2.4); the reader now handles all three and refuses to rewrite a tag it can only read. A format's rarely used flags are used by somebody's tool.
- FFmpeg's `-t 1` on a WAV cuts at its own 4096-byte packets, not at the boundary of a 10 ms block, so the cut read as a re-encode. The comparison now lets PCM audio end anywhere inside its last block. It still has to start on a block boundary; a cut that does not reads as re-encoded, and the README says so.
- Sniffing got harder with audio. An MP3 can start with a bare frame sync (11 bits, easy to find in random data), so a file is only called MP3 when three frames in a row are valid (two right after an ID3 tag, or two that end the file); an ID3 tag can sit in front of MP3, FLAC or nothing.

Review of the Round 13 change, before the pull request: 3 important and 7 minor findings, all fixed.

- A GEOB frame whose MIME type had no terminating zero in the first 100 KB crashed `inspect`: the text was decoded by spreading the bytes into a function call, which overflows the stack. The MIME type is now read only from the first 64 bytes. Small helpers written for short strings end up reading attacker-sized ones.
- In a CRC-protected MP3 (LAME's `-p`), I looked for the Info frame two bytes too far in, because the frame header says a CRC follows. LAME and FFmpeg write it in the same place either way, so the Info frame counted as audio and a plain remux read as a cut. Both places are now tried. I had followed the specification of the frame where the writers follow each other.
- Short hashes per frame stopped at 100,000, a limit set for video. At 10 ms per WAV block that is under 17 minutes, so a cut of any longer recording read as re-encoded. Audio now keeps up to a million (about two and a half hours of WAV). A limit carried over from another format has to be checked against the new format's sizes.
- The rule that lets a WAV cut end inside a block forgave the last block whatever it held, and applied to any track whose codec was called PCM, MOV included. It now applies only to WAV, and only when that block is shorter than a full one. A change inside the final part-block still goes unseen, which the README says.
- Smaller: ID3 frames with a group byte, ID3v2.2 `GEO` frames and iTunes-style v2.4 frame sizes hid the credential; stripping left an empty ID3 tag (which still made `flac` refuse the file) and dropped bytes after a WAV's RIFF container; a WAV written to a pipe read as having no chunks; an ID3 tag in front of quiet PCM was sometimes taken for MP3; the tampered FLAC fixture was described as decoding cleanly when the reference decoder reports it; and the unsynchronisation test used a tag that was never unsynchronised. Each now has a test.

Second review, before merging: 2 important and 5 minor findings; all fixed but one minor, which stays by choice.

- The first review's fix for long recordings raised the per-frame hash limit for MP3, WAV and FLAC but not for M4A, which goes through the MP4 reader. A cut of an M4A podcast longer than about 38 minutes still read as re-encoded. Any sound track now gets the audio limit. A fix for one bug class has to be applied everywhere that class can occur, not only where it was found.
- To word audio as audio, I had made the timed-media wording apply when either side of a step was timed. That changed the wording for taking a poster frame out of a video, a common step, from an image re-encode to a video one. The wording now needs both sides timed, as before. A test now covers a mixed step.
- Smaller: M4A was given the "edit tags before signing" fix meant for MP3, WAV and FLAC, when its real fix is the movie one; audio frames and WAV blocks were called samples; the tool-matrix test ran no tool (it now runs the installed tag editors); a test name and three doc sentences no longer matched the code. Kept: ExifTool's MP3, WAV and FLAC cells and `flac`'s re-encode cell always read as errors, because the tools refuse those files. That refusal is itself worth knowing for a pipeline, so the rows stay.

## Round 14: remote manifests

- I signed every format with a remote manifest and ran the whole tool matrix on it before writing the diagnosis. The result was the opposite of what "the manifest is outside the file, so edits can't hurt it" suggests: the manifest's hash covers the whole file, XMP included, and the tools that keep XMP are exactly the ones that change the file. On a JPEG, every tool that keeps the link breaks it. MP3 surprised too: FFmpeg drops an embedded MP3 store but keeps the link to a remote one, because the two live in different ID3 frames.
- A link inside a file is an address chosen by whoever made the file. Following it is a server-side request forgery risk in any CI runner or service that verifies uploads. The fetcher therefore checks every hop on its own (scheme, port, credentials in the address, host list) and resolves names itself, keeping only public addresses, so a host name that resolves to 127.0.0.1 or a redirect to a private address is refused before a connection is made. The engine's own fetch has none of these checks, so it stays off.
- Node's `BlockList` checks an IPv4-mapped IPv6 address (`::ffff:10.0.0.1`) against the IPv4 rules by itself. I first added `::ffff:0:0/96` as a blocked IPv6 range, which made every IPv4 address read as private, 8.8.8.8 included. The test that caught it checks a public address as well as private ones. A deny list needs a test that something is allowed.
- The first wording for a remote file that kept its link through a re-encode was the embedded wording ("kept the manifest... segments"), which is wrong when nothing was kept but a URL. The diagnosis now names the link in both directions: lost, or kept on a file it no longer describes.
- The install check, not the unit tests, found that re-signing lost the history of a parent whose manifest was remote or a sidecar: the engine reads an ingredient's credential only from inside its bytes, so it saw a parent with none. The `resign` step now passes the detached manifest to the engine as the ingredient's manifest data, checked against the parent first, and the lineage check reads per-manifest hashes from a detached store too. It also showed that adding fixture cases to the default set changes every user's baseline, so the remote and sidecar cases are made only when asked for. A new kind of input has to go through every existing step, not only the new ones.

Review of the Round 14 change, before the pull request: 1 important and 9 minor findings, all fixed.

- A sidecar named `photo.c2pa` was applied to every `photo.*`, so a PNG converted from a signed JPEG was checked against the JPEG's manifest and read as tampered. `photo.c2pa` now belongs to a file only when it is the only `photo.*` next to it; `photo.jpg.c2pa` always counts. A name that points at a file has to point at exactly one.
- Runs checked the remote fixtures through their manifest file as if it were a sidecar, so the folder mapping was never used, and the test named for it would have passed without it. Remote fixtures now go through their link, and the test checks where the manifest came from. A test has to assert the path it is named for, not just the result.
- Smaller: a FIFO in a mapped folder hung the lookup (it is now checked before it is opened); two IPv6 forms that embed an IPv4 address were not blocked, and NAT64 addresses were refused even when the IPv4 address in them is public, which would have stopped fetching on IPv6-only networks; an extra CA replaced the default roots instead of adding to them; a manifest named by a Link header lost where it was read from; a later step after such a manifest was described as removing a carrier the file never had; two fixture folders answered for the same address (each set of fixtures now gets its own); and the README overstated the DNS check.


## Round 15: soft bindings

- An ISCC fingerprint is only useful if it matches what other tools compute for the same file, so the port is checked against the reference, not against itself. The image code depends on how `iscc-sdk` prepares the picture with Pillow: its integer gray conversion and its fixed-point bicubic resize to 32 by 32. Any other resize gives a different code for the same file, so the normalisation ports Pillow's code step by step, and the tests compare with vectors written by the reference (`scripts/iscc-vectors.py`). CMYK and 16-bit files can still differ by a few bits, which the code notes. For an identifier, close is not good enough.
- I measured the fingerprint through every image tool before writing the docs. HEIC output scored about 50, which read as "not found" and would have told a platform that converting to HEIC defeats the lookup. It was sharp on this machine being unable to decode HEIC, so only bytes were compared. The report now says "not decoded here" for that case. A low score has to be checked for whether the measurement ran at all.
- The network helper written for remote manifests returns success for any HTTP status, because the remote manifest code checks the status itself. The resolver client first treated a 403 page as an answer. Both its requests now require 200. A shared helper's contract has to be read again by each new caller.
- A manifest found by lookup was checked against a re-encoded file, so its hash failed, and the trust line then read "not applicable", hiding whether the signer was trusted. That is the one fact a reader of a lookup needs. Trust is now read from the signer's own status codes, apart from the hash.

Review of the Round 15 change, before the pull request: 4 important and 5 minor findings, all fixed.

- A lookup trusted the services it asked. A service that sent a web page instead of a manifest got "signature valid" and an exit code of 0, because the check looked only for failure codes and a page produces none. A manifest altered after signing also read as validly signed, and the hash line then blamed the file. A service could name one manifest and send another, and its similarity score was shown and ranked as if measured. The check now fails closed: the signature must be shown to validate, any failure other than the file's own hash makes the manifest unsound, the manifest sent must be the one named, and the score comes from the manifest's own fingerprint when it has one. A check for "nothing went wrong" has to be a check that something went right.
- The fingerprint decoded images up to sharp's default of 268 million pixels, so a small PNG of a huge blank image used about 2 GB, through `verify()` of any file with an ISCC binding, `lookup` and the test server. It now stops at Pillow's own limit (89 million pixels), which keeps it under about 750 MB, and a larger image gets a fingerprint of its bytes only. The test server takes at most 16 MiB per upload. Input that is small on disk is not small once decoded.
- Smaller: the bearer token went to any port on the service's host name (it now goes only to the same scheme, host and port); a match's endpoint on another host inherited leave to reach private addresses (it no longer does); the test server answered a JSON `null` body with an error 500; a featureless Image-Code stored by another tool was still compared; and `findable` failed a step whose output this machine could not decode, where the compatibility table says "not decoded here" (it now skips). Two tests did not check what they were named for: the one that says only the fingerprint is sent now records every request the server receives.

Second review, before merging: 5 important and about 12 minor findings, all fixed.

- The first fix let a manifest's own fingerprint outrank a service's claimed score, but a manifest with no fingerprint still counted as found on the service's word alone, so `lookup` exited 0 on a random picture. A score is counted now only when it was computed here. Fixing how a claim is ranked is not the same as deciding whether it counts.
- The first review fixed a JSON `null` body on the server and missed the same answer arriving at the client, which crashed the lookup. Each fix was checked on one side of the same exchange only. The client now refuses an answer that is not a JSON object.
- Every failed decode had been called "not decoded here", so a step that wrote a corrupt image passed `findable`. Only a missing decoder (HEVC for HEIC) or the pixel limit counts as that now; a corrupt image is scored on its bytes and is not found. An excuse for one known case has to be narrow enough not to excuse everything else.
- Smaller: a missing store or a bad index folder ended in a raw error and a stack trace (now a message and exit code 2); `index` lost every file when one could not be read (it now goes on and exits 1); the index is saved by rename, keeps one entry per binding with its newest store and says how many invalid entries it left out; the test server stops on Ctrl-C even with a client connected, warns when it serves beyond this machine without a token, and no longer echoes error messages; `verify()` cannot lose a verification to the optional fingerprint check, and a segmented stream's init segment is not fingerprinted as if it were the content; `findable` says a stream was not fingerprinted instead of blaming the input; the token can come from `PROVENANCEPATH_RESOLVER_TOKEN`, which keeps it out of the process list; and the package now carries the notices for the code ported from Pillow and Project Nayuki. Not done: each step that keeps its binding is fingerprinted twice, once by `verify()` and once by the runner; it costs time, not correctness.

## Release candidate 0.1.0-rc.2

- rc.1 was prepared and merged but never published, so the changelog for rc.2 says that plainly and lists everything after rc.1 as new; a reader on npm will never see rc.1.
- The check that mattered most was installing the packed tarballs with npm into an empty project and running the README's own examples there, not the workspace's. Every example ran as written. A workspace hides a missing dependency or file; a fresh install does not.
- `npm audit` found two advisories, both in the install script of the C2PA engine binding we depend on, which is already at its latest version. Reading that script showed it extracts one known file to a path it chooses, so the Zip Slip path the advisory covers is not reached. That is a known issue to state in the release notes, not a reason to hold the release, and not something to fix by pinning around the binding.

## README: who it's for, a quick start and use cases

- After 15 rounds the README explained every feature well and never said who it was for. A reader decides in the first screen, so it now opens with the users and what they get, then a five-minute start that needs no keys, then four use cases that each point to a working example.
- The quick start's output and the `diff` example were captured by running the packed release in an empty folder, not written by hand, so they match what a new user will see.

## The first release run

- The release workflow's first step failed on the first tag ever pushed: `node -p 'require(path)'` treats `packages/cli/package.json` as a module name, not a path. Nothing was published, because the build job stops before the publish job. The workflow only runs on a tag, so none of the 20 pull requests before it ever ran that line. A test now extracts that step from the workflow and runs it, so the shell that only runs on release day is exercised on every pull request.
- The second run passed the build and failed the publish, again before anything went out: `npm publish dist-packages/x.tgz` reads a bare `dir/file` as a GitHub `owner/repo` and tries git. A path starting with `./` is a local file. The lesson from the first failure applies to every step that only runs on release day, not just the one that broke, so a second test now runs the publish step too, with a stand-in `npm` that dry-runs the real one on the same argument.

## Dependency alerts, December 15

- GitHub listed 45 open alerts. 43 were Pillow in the Thumbor example: Thumbor 7.8.0 asks for Pillow below 13, and 13.0.0 is the fixed version. Thumbor's own main branch already allows Pillow 13, so the example now installs Thumbor with `--no-deps` on Pillow 13.0.0. The Thumbor service example matched its baseline exactly on Pillow 13 before the change was made, which is what made the workaround safe to take.
- The other two were `unzipper` 0.10.14 and the `glob` it pulls in, both through the C2PA engine binding's install script. The rc.2 note above still holds for what we publish: a user who installs from npm gets that version through the binding, and the Zip Slip path is not reached. An override in the root `package.json` moves this repository's own installs (contributors and CI) to `unzipper` 0.12.5, which keeps the `ParseOne` call the script uses; a clean install downloaded and unpacked the engine with it and every test passed. The fix for users has to come from the binding moving to `unzipper` 0.12.
