# Compatibility matrix

What common image, video and audio tools do to a C2PA Content Credential, measured with the reference engine (c2pa-rs) on freshly signed fixtures. Each operation runs on a small manifest store and on one larger than a single JPEG segment (> 64 KB), because tools handle the two differently.

Run it on your own machine to see what your installed versions do:

```sh
provenancepath compat --markdown compat.md --json compat.json
```

CI measures it again on every pull request ([workflow](../.github/workflows/compat.yml)); the table is in each run's job summary and artifact.

## Ubuntu 26.04 (GitHub `ubuntu-latest`), 2026-12-11

Measured 2026-12-11 on linux x64, Node v22.23.5, verified with c2pa-rs via @contentauth/c2pa-node 0.12.3.

| Tool | Operation | JPEG | PNG | WebP |
|---|---|---|---|---|
| Byte copy (control) | copy | ✅ kept | ✅ kept | ✅ kept |
| sharp 0.35.6 (libvips 8.18.8) | re-encode | ➖ removed | ➖ removed | ➖ removed |
| sharp 0.35.6 (libvips 8.18.8) | resize | ➖ removed | ➖ removed | ➖ removed |
| sharp 0.35.6 (libvips 8.18.8) | resize, keepMetadata() | ➖ removed | ➖ removed | ➖ removed |
| ImageMagick 7.1.2-18 | re-encode | ➖ removed | ➖ removed | ➖ removed |
| ImageMagick 7.1.2-18 | -resize 50% | ➖ removed | ➖ removed | ➖ removed |
| libvips CLI 8.18.0 | vips resize 0.5 | ➖ removed | ➖ removed | ➖ removed |
| Pillow 12.1.1 | resize and save | ➖ removed | ➖ removed | ➖ removed |
| FFmpeg 8.0.1-3ubuntu2 | scale=iw/2 | ➖ removed | ➖ removed | ➖ removed |
| jpegtran 2.1.5 | -copy all -optimize (lossless) | ⚠️ kept, now invalid | · | · |
| jpegtran 2.1.5 | -copy none | ➖ removed | · | · |
| cwebp 1.5.0 | to WebP, -metadata all | ➖ removed | ➖ removed | · |
| ExifTool 13.50 | set one tag | ⚠️ kept, now invalid | ⚠️ kept, now invalid | ⚠️ kept, now invalid |
| ExifTool 13.50 | -all= | ➖ removed | ➖ removed | ➖ removed |
| OptiPNG 7.9.1 | optimize (lossless) | · | ⚠️ kept, now invalid | · |

✅ the credential still validates · ➖ it was removed · ⚠️ it is still there but fails validation or cannot be read, so the file looks tampered · · not applicable

Why the ⚠️ cells fail, from the diagnosis: ExifTool and `jpegtran -optimize` rewrite the container around unchanged image data (`carried-container-rewritten`); OptiPNG recompresses the image data without changing a pixel (`carried-lossless`, found by comparing decoded pixels).

## Ubuntu 24.04 with ImageMagick 6, 2026-12-11

| Tool | Operation | JPEG | PNG | WebP |
|---|---|---|---|---|
| ImageMagick 6.9.12-98 | re-encode | ⚠️ kept, now invalid; > 64 KB store: ⚠️ kept, unreadable | ➖ removed | ➖ removed |
| ImageMagick 6.9.12-98 | -resize 50% | ⚠️ kept, now invalid; > 64 KB store: ⚠️ kept, unreadable | ➖ removed | ➖ removed |

## Services, 2026-12-11

Measured on real running services with the `http` step, on JPEG, PNG, WebP and AVIF fixtures and on real signed images from Bing Image Creator (JPEG) and ChatGPT (WebP). Each folder in [examples](../examples) has the setup and config.

| Service | Request | Result |
|---|---|---|
| Next.js 16.5.1 `/_next/image` | `w=256`, Accept AVIF, WebP or `*/*` | ➖ removed in all 24 cases, AI label lost; with `*/*`, WebP and AVIF come back as JPEG |
| Thumbor 7.8.0 | `/unsafe/256x0/…` resize | ➖ removed in all 8 cases, AI label lost |
| Thumbor 7.8.0 | `/unsafe/…` with no change asked for | ➖ removed in all 8 cases: it re-encodes anyway, and PNGs come back with every pixel identical (`stripped-lossless`) |
| Upload server (sharp 0.35.6) | store as uploaded | ✅ kept |
| Upload server (sharp 0.35.6) | resize, with or without `keepMetadata()` | ➖ removed, AI label lost |

## Image servers and CMSs, 2026-12-18

Each started from a Docker image pinned by digest, on the same JPEG, PNG, WebP and AVIF fixtures (a service that refuses a format is noted). Each folder in [examples](../examples) has the setup, the config and the full results; CI runs them all against their baselines. The summary is in [Which image services keep Content Credentials](services.md).

| Service | Request | Result |
|---|---|---|
| imgproxy 4.0.27 | resize, or no change asked for | ➖ removed in all 24 signed cases, AI label lost; with no change, PNG and lossless WebP come back pixel-identical (`stripped-lossless`) |
| imgproxy 4.0.27 | the same with `strip_metadata` off (`sm:0`) | ➖ removed, the same as with it on |
| imgproxy 4.0.27 | `skip_processing` (`skp:`) | ✅ kept, byte-identical |
| imagor 1.10.8 | resize, or no change asked for | ➖ removed in all 24, AI label lost |
| imagor 1.10.8 | `filters:raw()` | ✅ kept, byte-identical |
| Imaginary 1.2.4 | resize (with or without `stripmeta=false`), convert to WebP | ➖ removed in all 18 (AVIF refused with 406) |
| imageproxy (2021 image) | resize | ➖ removed in 18 of 24; kept in the 6 already smaller than the target, which it passes through |
| imageproxy (2021 image) | no change asked for (`/x/`) | ✅ kept, byte-identical |
| WordPress 7.2 (Imagick, ImageMagick 7.1.1) | the stored upload and the full size up to 2560 px | ✅ kept, byte-identical |
| WordPress 7.2 | `medium` and `thumbnail` sizes, WebP or AVIF output, the `-scaled` copy of an image over 2560 px | ➖ removed, AI label lost, wherever WordPress made a new file (an upload already smaller than `medium` is served as is); the same with `image_strip_meta` off or the GD editor |
| WordPress 7.2 | over 2560 px with `big_image_size_threshold` off | ✅ kept, byte-identical |
| Ghost 6.84.2 (sharp 0.35.6) | the image posts embed, and every `size/` and `format/` URL | ➖ removed in all 18, AI label lost (AVIF uploads refused) |
| Ghost 6.84.2 | the stored original (`_o`), or the served image with `imageOptimization__resize=false` | ✅ kept, byte-identical |
| Directus 12.7.0 (sharp 0.35.5) | `/assets/<id>` with no query | ✅ kept, byte-identical |
| Directus 12.7.0 | `width`, `format`, `quality` or a preset `key` | ➖ removed in all 24, AI label lost; no transform option keeps metadata |

## Real AI images through a lossless optimizer, 2026-12-12

Real signed JPEGs from the [corpus](../corpus/corpus.json): Adobe Firefly, the Gemini app, Google's C2PA 2.2 samples and Bing Image Creator. jpegtran 2.1.5, ImageMagick 6.9.12 and sharp 0.35.6 on Ubuntu 24.04.

| Operation | Result |
|---|---|
| `jpegtran -copy all -optimize` (lossless) | ⚠️ kept, now invalid: every pixel is identical, but the manifest's data hash covers the compressed bytes (`carried-lossless`; `carried-container-rewritten` for the Pixel sample, whose Huffman tables were already optimal) |
| `jpegtran -copy none` | ➖ removed, pixels identical (`stripped-container-only` or `stripped-lossless`); the Pixel sample also loses its colour profile |
| ImageMagick `-strip` | ➖ removed, re-encoded |
| sharp resize | ➖ removed, re-encoded |

The first row is the one to watch: a lossless optimizer, the kind that runs in many build and CDN pipelines, makes a genuine Firefly or Gemini image read as tampered. ProvenancePath's corpus test checks this on every pull request.

## AVIF and HEIC, 2026-12-12

Freshly signed JPEG, PNG and AVIF fixtures on Ubuntu 24.04. In AVIF and HEIC the manifest store is a `uuid` box, not a JPEG segment, but the tools behave the same way.

| Tool | Operation | JPEG | PNG | WebP | AVIF |
|---|---|---|---|---|---|
| Byte copy (control) | copy | ✅ kept | ✅ kept | · | ✅ kept |
| sharp 0.35.6 (libvips 8.18.8) | re-encode | ➖ removed | ➖ removed | · | ➖ removed |
| sharp 0.35.6 (libvips 8.18.8) | resize | ➖ removed | ➖ removed | · | ➖ removed |
| sharp 0.35.6 (libvips 8.18.8) | resize, keepMetadata() | ➖ removed | ➖ removed | · | ➖ removed |
| sharp 0.35.6 (libvips 8.18.8) | to AVIF, keepMetadata() | ➖ removed | ➖ removed | · | · |
| ImageMagick 6.9.12-98 | re-encode | ⚠️ kept, now invalid; > 64 KB store: ⚠️ kept, unreadable | ➖ removed | · | ➖ removed |
| ImageMagick 6.9.12-98 | -resize 50% | ⚠️ kept, now invalid; > 64 KB store: ⚠️ kept, unreadable | ➖ removed | · | ➖ removed |
| ExifTool 12.76 | set one tag | ⚠️ kept, now invalid | ⚠️ kept, now invalid | · | ⚠️ kept, now invalid |
| ExifTool 12.76 | -all= | ➖ removed | ➖ removed | · | ➖ removed |
| avifenc (libavif) 1.0.4 | to AVIF | ➖ removed | ➖ removed | · | · |
| heif-enc (libheif) 1.17.6 | to HEIC | ➖ removed | ➖ removed | · | · |
| heif-enc (libheif) 1.17.6 | to AVIF | ➖ removed | ➖ removed | · | · |

- Every encoder that writes AVIF or HEIC (avifenc, heif-enc, sharp, ImageMagick) drops the credential, also from an AVIF input and also with sharp's `keepMetadata()`. A site that converts uploads to AVIF serves them unlabeled.
- ExifTool keeps the AVIF store while adding an Exif item to the file, so the credential's BMFF hash fails and the image reads as tampered, exactly as with JPEG and PNG. ProvenancePath hashes the image items, and what decides how they are shown (primary item, references, properties), rather than the whole `mdat` box, so it reports this as a container rewrite with the image data unchanged. A real single-image HEIC from the c2pa-rs samples keeps the same image hash after ExifTool tags it. In an animated AVIF or HEIF sequence the frames sit outside the items, so ProvenancePath hashes the whole `mdat` there, and any tag edit reads as a change to the image data.
- Not measured here: hosted image CDNs. Cloudflare Images is in the [service report](services.md); Cloudinary and imgix need an account. The public proxy wsrv.nl and the imgproxy container could not be reached from the machine these measurements ran on.

## MP4 video, 2026-12-12

A freshly signed 2-second H.264 and AAC clip (`fixtures --formats mp4`) on Ubuntu 24.04. In MP4 the manifest store is a `uuid` box near the start of the file, and the credential's hash covers the file's boxes, including the movie box that says where each frame sits. ProvenancePath reads each track's sample tables and hashes every coded frame and audio packet in order, and separately how they are shown (codec settings, rotation, each frame's timing, the edit list), so it can tell a remux from an edit without re-encoding from a re-encode. The MP4Box rows were measured with GPAC 2.2.1 built for this machine; the scheduled run includes them only where GPAC can be installed from the runner's package archive.

| Tool | Operation | MP4 | Diagnosis |
|---|---|---|---|
| Byte copy (control) | copy | ✅ kept | |
| FFmpeg 6.1.1 | `-c copy` (remux) | ➖ removed | container only, frames unchanged |
| FFmpeg 6.1.1 | `-c copy -movflags +faststart` | ➖ removed | container only, frames unchanged |
| FFmpeg 6.1.1 | `-c copy`, fragmented MP4 | ➖ removed | container only, frames unchanged |
| FFmpeg 6.1.1 | `-t 1 -c copy` (cut) | ➖ removed | `stripped-and-edited`: video 15 of 30 frames kept, audio 17 of 33 samples kept |
| FFmpeg 6.1.1 | `-an -c copy` (drop audio) | ➖ removed | `stripped-and-edited`: video unchanged, audio track removed |
| FFmpeg 6.1.1 | `-ss 0.5 -c copy`, `-itsscale 0.5`, `-display_rotation 90` (not in the matrix) | ➖ removed | `stripped-and-edited`: same frames, shown differently |
| FFmpeg 6.1.1 | re-encode video, copy audio | ➖ removed | `stripped-and-reencoded`, audio untouched |
| qt-faststart (FFmpeg 6.1.1) | move the movie box to the front | ⚠️ kept, now invalid | container rewrite, frames unchanged |
| MP4Box (GPAC) 2.2.1 | `-add -new` (remux) | ➖ removed | container only, frames unchanged |
| MP4Box (GPAC) 2.2.1 | `-inter 250` | ⚠️ kept, now invalid | container rewrite, frames unchanged |
| MP4Box (GPAC) 2.2.1 | `-frag 500` | ➖ removed | container only, frames unchanged |
| ExifTool 12.76 | set one tag | ⚠️ kept, now invalid | container rewrite, frames unchanged |
| ExifTool 12.76 | `-all=` | ➖ removed | container only, frames unchanged |

- **Every FFmpeg command drops the credential, even a plain `-c copy`.** FFmpeg does not copy unknown `uuid` boxes. Nothing about the frames changes, so a pipeline that only remuxes or adds fast start loses the label for no reason. Sign after the last remux.
- **The tools that keep the store break it.** qt-faststart, MP4Box interleaving and ExifTool move the movie box or the media data and leave the manifest where it was, so the file reads as tampered although no frame changed. ProvenancePath reports these as a container rewrite with the video and audio unchanged.
- **An edit without re-encoding is named as an edit.** ProvenancePath keeps a short hash of each frame and audio packet, so a trim with `-c copy` shows which frames were kept, and a dropped audio track shows as removed. A start trim with `-ss`, a speed change or a rotation keeps every frame but changes how they are shown, and is reported as such, not as "unchanged". New content spliced onto a cut, or audio replaced next to a cut video, reads as a re-encode. A configuration that rules out `stripped-and-reencoded` also catches `stripped-and-edited`.
- Not measured: YouTube, Vimeo and social platforms, which need an account and transcode on upload. MOV and HLS and DASH packaging are in the next section.

## MOV and streaming, 2026-12-12

The same clip as a QuickTime MOV (`fixtures --formats mov`), plus HLS and DASH packaging of both, on Ubuntu 24.04 with FFmpeg 6.1.1, MP4Box (GPAC) 2.2.1 and ExifTool 12.76. The C2PA engine signs and verifies MOV the way it does MP4. A packaging row runs the packager, then reads its playlist back and verifies the init segment followed by the media segments, which is what a player decodes. The `-frag` rows are MP4 only.

| Tool | Operation | MP4 | MOV | Diagnosis |
|---|---|---|---|---|
| Byte copy (control) | copy | ✅ kept | ✅ kept | |
| FFmpeg 6.1.1 | `-c copy` (remux), fast start, cut, drop audio, re-encode | ➖ removed | ➖ removed | as for MP4 |
| FFmpeg 6.1.1 | MOV to MP4, `-c copy` | · | ➖ removed | container only, frames unchanged |
| FFmpeg 6.1.1 | HLS, fMP4 segments, `-c copy` | ➖ removed | ➖ removed | container only, no C2PA box in the init segment or any segment |
| qt-faststart (FFmpeg 6.1.1) | move the movie box to the front | ⚠️ kept, now invalid | ⚠️ kept, now invalid | container rewrite, frames unchanged |
| MP4Box (GPAC) 2.2.1 | `-add -new` (remux) | ➖ removed | ➖ removed | MP4: container only. MOV: `stripped-and-edited`, the audio's decoder configuration was dropped |
| MP4Box (GPAC) 2.2.1 | `-inter 250` | ⚠️ kept, now invalid | ⚠️ kept, now invalid | MP4: container rewrite. MOV: `carried-edited`, the audio's decoder configuration was dropped |
| MP4Box (GPAC) 2.2.1 | DASH, 1-second segments | ➖ removed | ➖ removed | container only, no C2PA box in the init segment or any segment |
| ExifTool 12.76 | set one tag / `-all=` | ⚠️ kept, now invalid / ➖ removed | ⚠️ kept, now invalid / ➖ removed | as for MP4 |

- **MOV behaves like MP4, and converting between them changes nothing in the media.** FFmpeg writes the same frames and audio packets into a MOV with QuickTime's own wrapping (a version 1 sound entry, a `wave` box around the AAC configuration, a channel layout, vendor fields in the video entry). ProvenancePath reads past that wrapping, so MOV to MP4 with `-c copy` is reported as a container change that dropped the credential, not as an edit.
- **Both packagers drop the credential, even with `-c copy`.** FFmpeg's HLS muxer and MP4Box's DASH segmenter write a new init segment without the C2PA box, and no segment carries one. A credential on the source file cannot survive packaging: C2PA puts a stream's manifest in the init segment, with a Merkle tree over the segments and a proof in each, so the stream has to be signed when or after it is packaged.
- **MP4Box loses a MOV's AAC configuration whenever it rewrites the file** (remux, interleave or fragment). It rewrites the QuickTime `wave` box without the `esds` box that holds the decoder configuration. FFmpeg still decodes the same audio, so ProvenancePath reports the track as the same samples shown differently, but another player may not.
- **The edit lists FFmpeg writes into an HLS init segment keep the sync.** It shows the audio's first (priming) packet instead of hiding it, and delays every track by the video's reorder delay when it has B-frames, or the video by that packet when it has none. ProvenancePath compares when each track starts relative to the video: a track that moves by more than 2 ms reads as an edit, even at 40 ms, except audio moved by exactly its first packet (priming shown in one file, hidden in the other). The whole presentation may start up to a quarter of a second later. Tested with 25, 29.97 and 30 fps video, with and without B-frames, 44.1 and 48 kHz audio, muxed and separate audio, and 1 and 3 second segments.

## Streams signed segment by segment, 2026-12-12

Two 2-second clips, one cut into fMP4 HLS by FFmpeg 6.1.1 and one into DASH by MP4Box 2.2.1, 0.5-second segments, signed by `c2patool` 0.29.1's fragment mode (`c2pa.hash.bmff.v3`, a Merkle tree over the segments and a proof box in each). They are committed in `packages/runner/test/fixtures/signed-streams`.

| What happened to the stream | c2patool 0.29.1 | C2PA library through c2pa-node 0.12.3 | ProvenancePath |
|---|---|---|---|
| Nothing | ✅ valid | ⚠️ reads the init segment only, or the joined stream as broken | ✅ valid, trusted with the test root |
| A byte changed in a segment | ❌ invalid | cannot check segments | ❌ "segment 2 does not match the signed stream" |
| A byte changed in the init segment | ❌ invalid | ❌ invalid | ❌ "the init segment was changed after signing" |
| A segment left out of the playlist | ✅ **valid** | cannot check segments | ❌ "signed segment 2 of 4 is not in the playlist" |
| The last segment left out | ✅ **valid** | cannot check segments | ❌ "signed segment 4 of 4 is not in the playlist" |
| A segment repeated, or two swapped | ✅ **valid** | cannot check segments | ❌ repeated, or out of order |
| A segment from the other stream | ❌ invalid | cannot check segments | ❌ "does not match the signed stream" |
| Joined into one file (`cat`) | ❌ invalid | ❌ invalid | ❌ `carried-container-rewritten`: "turned the signed stream into one file" |
| Remuxed to one MP4 by FFmpeg | removed | removed | ➖ `stripped-container-only` |
| Re-packaged by FFmpeg HLS or MP4Box DASH | removed | removed | ➖ `stripped-container-only`: "re-packaged the signed stream" |
| Packaged, then signed by `c2patool` with the source as parent | ✅ valid | init only | ✅ `re-signed`, lineage verified ([example](../examples/signed-stream)) |

- **A Merkle proof shows a segment belongs, not that the stream is whole.** The C2PA library checks each segment it is given against the tree and leaves completeness to the player. A playlist that drops, repeats or reorders segments still passes it. ProvenancePath checks that every leaf of the tree appears once and in order.
- **Re-packaging drops a stream's credential just as it drops a file's.** The proofs belong to the segment boundaries the signer saw, so any packager that cuts the stream again has to sign it again.
- **`c2patool` numbers segments by file name.** `--fragments_glob "seg_*.m4s"` signs seg_10 before seg_2, so a stream of 11 or more segments named `seg_%d` is signed in an order no player uses, and ProvenancePath reports it out of order. Zero-pad the names (`seg_%05d.m4s`), as the example does.
- **Signing a packaged stream with `c2patool -p <source>` keeps the history.** Leave `c2pa.opened` out of the manifest: with a parent ingredient `c2patool` adds it and links it to the parent, while an opened action written by hand is not linked and makes the manifest invalid (`assertion.action.ingredientMismatch`).

## Audio, 2026-12-12

Freshly signed 2-second MP3, WAV, FLAC and M4A files (`fixtures --formats mp3,wav,flac,m4a`) on Ubuntu 24.04, signed and verified with c2pa-rs via @contentauth/c2pa-node 0.12.3. C2PA keeps the manifest store in an ID3v2 `GEOB` frame for MP3, in an ID3v2 tag the signer puts in front of `fLaC` for FLAC, in a `C2PA` chunk for WAV, and in a `uuid` box for M4A. For MP3, FLAC and WAV the credential's hash covers every byte of the file except the store itself, tags included. ProvenancePath hashes the audio apart from the tags: each MPEG frame (leaving out the Xing or Info frame, whose encoder delay and padding count as how the audio is played), each FLAC frame (found by its checksum), the WAV PCM data in 10 ms blocks, and each M4A sample.

| Tool | Operation | MP3 | WAV | FLAC | M4A | Diagnosis |
|---|---|---|---|---|---|---|
| Byte copy (control) | copy | ✅ kept | ✅ kept | ✅ kept | ✅ kept | |
| FFmpeg 6.1.1 | `-c copy` (remux) | ➖ removed | ➖ removed | ➖ removed | ➖ removed | container only, audio unchanged |
| FFmpeg 6.1.1 | `-t 1 -c copy` (cut) | ➖ removed | ➖ removed | ➖ removed | ➖ removed | `stripped-and-edited`: the first half of the frames kept |
| FFmpeg 6.1.1 | to MP3 (libmp3lame) | ➖ removed | ➖ removed | ➖ removed | ➖ removed | `stripped-and-reencoded` |
| SoX 14.4.2 | read and write | ➖ removed | ➖ removed | ➖ removed | · | WAV: container only; MP3 and FLAC: re-encoded |
| SoX 14.4.2 | `trim 0 1` | ➖ removed | ➖ removed | ➖ removed | · | WAV: a cut; MP3 and FLAC: re-encoded |
| LAME 3.100 | `--mp3input` re-encode | ⚠️ kept, now invalid | · | · | · | `carried-reencoded`: the old manifest copied onto new audio |
| id3v2 0.1.12 | `-t` (set title) | ➖ removed | · | · | · | container only: it rewrites the tag as ID3v2.3 without the `GEOB` frame |
| eyeD3 0.9.7 | `--title` | ⚠️ kept, now invalid | · | · | · | tags rewritten, audio unchanged |
| Mutagen 1.48.1 | set the title | ⚠️ kept, now invalid | · | ⚠️ kept, now invalid | ⚠️ kept, now invalid | tags rewritten, audio unchanged |
| MP3Gain 1.6.2 | `-r` (apply track gain) | ⚠️ kept, now invalid | · | · | · | `carried-reencoded`: the gain field of every frame changes |
| MP3Gain 1.6.2 | `-s i` (write gain tags only) | ⚠️ kept, now invalid | · | · | · | tags rewritten, audio unchanged |
| FLAC 1.4.3 | `metaflac --set-tag` | · | · | ⚠️ kept, now invalid | · | tags rewritten, audio unchanged |
| FLAC 1.4.3 | `flac -8` (re-encode) | · | · | ❌ error | · | `flac` refuses a file that starts with an ID3 tag |
| MP4Box (GPAC) 2.2.1 | `-add -new` (remux) | · | · | · | ➖ removed | container only, audio unchanged |
| MP4Box (GPAC) 2.2.1 | `-inter 250` | · | · | · | ⚠️ kept, now invalid | container rewrite, audio unchanged |
| ExifTool 12.76 | set one tag | ❌ error | ❌ error | ❌ error | ⚠️ kept, now invalid | ExifTool does not write MP3, WAV or FLAC |
| ExifTool 12.76 | `-all=` | ❌ error | ❌ error | ❌ error | ➖ removed | |

Large stores (> 64 KB) gave the same results. Not in the matrix: Ogg Vorbis and Opus, and AIFF, which the C2PA engine used here does not sign.

- **Every tag editor that keeps the credential breaks it.** eyeD3, Mutagen, MP3Gain's tag mode, `metaflac` and ExifTool on M4A keep the store but change bytes its hash covers, so a title change makes a correctly labelled file read as tampered. ProvenancePath reports these as `carried-container-rewritten` with the audio unchanged, and says to edit tags before signing. This is the audio form of the image lesson: metadata tools are the dangerous ones.
- **A re-encode can carry the old manifest along.** LAME copies the ID3 tag, `GEOB` frame included, onto the newly encoded audio, so its output claims a history it no longer has. MP3Gain's `-r` changes the gain field in every frame and keeps the tag the same way. Both read as `carried-reencoded`.
- **FFmpeg and SoX drop the credential on any write,** even a plain copy, as they do for video. id3v2 drops it too: it rewrites the tag as ID3v2.3 and leaves the `GEOB` frame out.
- **A signed FLAC file is not a plain FLAC file.** The signer puts an ID3 tag in front of `fLaC`; FFmpeg, SoX and Mutagen read it, but the reference `flac` encoder refuses it as input. Test the FLAC tools your pipeline uses on signed files before relying on them.
- **A cut without re-encoding is named as a cut,** for MP3, FLAC and M4A frame by frame, and for WAV when it starts on a 10 ms boundary (it may end anywhere; the final part-block is not compared). FFmpeg's `-t` and SoX's `trim` on WAV both read as cuts.

## Remote manifests, 2026-12-12

The same operations on files whose manifest is remote: signed with c2pa-node 0.12.3 with the manifest left out of the file (`setNoEmbed`) and a link written into XMP `dcterms:provenance` (`setRemoteUrl`), on Ubuntu 24.04 with ImageMagick 6. Each output was verified against the original manifest, read from a local folder. "Link removed" means the output no longer links to any manifest.

| Tool | Operation | JPEG | PNG | WebP | AVIF | MP4 | MOV | MP3 | WAV | FLAC | M4A |
|---|---|---|---|---|---|---|---|---|---|---|---|
| Byte copy (control) | copy | ✅ link kept, valid | ✅ link kept, valid | ✅ link kept, valid | ✅ link kept, valid | ✅ link kept, valid | ✅ link kept, valid | ✅ link kept, valid | ✅ link kept, valid | ✅ link kept, valid | ✅ link kept, valid |
| sharp 0.35.6 (libvips 8.18.8) | re-encode | ➖ link removed | ➖ link removed | ➖ link removed | ➖ link removed | · | · | · | · | · | · |
| sharp 0.35.6 (libvips 8.18.8) | resize | ➖ link removed | ➖ link removed | ➖ link removed | ➖ link removed | · | · | · | · | · | · |
| sharp 0.35.6 (libvips 8.18.8) | resize, keepMetadata() | ⚠️ link kept, now invalid | ➖ link removed | ➖ link removed | ➖ link removed | · | · | · | · | · | · |
| sharp 0.35.6 (libvips 8.18.8) | to AVIF, keepMetadata() | ➖ link removed | ➖ link removed | · | · | · | · | · | · | · | · |
| ImageMagick 6.9.12-98 | re-encode | ⚠️ link kept, now invalid | ➖ link removed | ➖ link removed | ➖ link removed | · | · | · | · | · | · |
| ImageMagick 6.9.12-98 | -resize 50% | ⚠️ link kept, now invalid | ➖ link removed | ➖ link removed | ➖ link removed | · | · | · | · | · | · |
| libvips CLI 8.15.1 | vips resize 0.5 | ⚠️ link kept, now invalid | ➖ link removed | ➖ link removed | · | · | · | · | · | · | · |
| Pillow 13.0.0 | resize and save | ➖ link removed | ➖ link removed | ➖ link removed | · | · | · | · | · | · | · |
| FFmpeg 6.1.1-3ubuntu5 | scale=iw/2 | ➖ link removed | ➖ link removed | ➖ link removed | · | · | · | · | · | · | · |
| FFmpeg 6.1.1-3ubuntu5 | -c copy (remux) | · | · | · | · | ➖ link removed | ➖ link removed | ⚠️ link kept, now invalid | ➖ link removed | ➖ link removed | ➖ link removed |
| FFmpeg 6.1.1-3ubuntu5 | -c copy -movflags +faststart | · | · | · | · | ➖ link removed | ➖ link removed | · | · | · | · |
| FFmpeg 6.1.1-3ubuntu5 | -c copy, fragmented MP4 | · | · | · | · | ➖ link removed | · | · | · | · | · |
| FFmpeg 6.1.1-3ubuntu5 | -t 1 -c copy (cut) | · | · | · | · | ➖ link removed | ➖ link removed | ⚠️ link kept, now invalid | ➖ link removed | ➖ link removed | ➖ link removed |
| FFmpeg 6.1.1-3ubuntu5 | to MP3 (libmp3lame) | · | · | · | · | · | · | ⚠️ link kept, now invalid | ➖ link removed | ➖ link removed | ➖ link removed |
| FFmpeg 6.1.1-3ubuntu5 | -an -c copy (drop audio) | · | · | · | · | ➖ link removed | ➖ link removed | · | · | · | · |
| FFmpeg 6.1.1-3ubuntu5 | re-encode video, copy audio | · | · | · | · | ➖ link removed | ➖ link removed | · | · | · | · |
| FFmpeg 6.1.1-3ubuntu5 | MOV to MP4, -c copy | · | · | · | · | · | ➖ link removed | · | · | · | · |
| FFmpeg 6.1.1-3ubuntu5 | HLS, fMP4 segments (-c copy) | · | · | · | · | ➖ link removed | ➖ link removed | · | · | · | · |
| qt-faststart 6.1.1-3ubuntu5 | move moov to the front | · | · | · | · | ⚠️ link kept, now invalid | ⚠️ link kept, now invalid | · | · | · | · |
| MP4Box (GPAC) 2.2.1 | -add -new (remux) | · | · | · | · | ➖ link removed | ➖ link removed | · | · | · | ➖ link removed |
| MP4Box (GPAC) 2.2.1 | -inter 250 | · | · | · | · | ⚠️ link kept, now invalid | ⚠️ link kept, now invalid | · | · | · | ⚠️ link kept, now invalid |
| MP4Box (GPAC) 2.2.1 | -frag 500 | · | · | · | · | ➖ link removed | · | · | · | · | · |
| MP4Box (GPAC) 2.2.1 | DASH, 1 s segments | · | · | · | · | ➖ link removed | ➖ link removed | · | · | · | · |
| jpegtran 2.1.5 | -copy all -optimize (lossless) | ⚠️ link kept, now invalid | · | · | · | · | · | · | · | · | · |
| jpegtran 2.1.5 | -copy none | ➖ link removed | · | · | · | · | · | · | · | · | · |
| cwebp 1.3.2 | to WebP, -metadata all | ⚠️ link kept, now invalid | ⚠️ link kept, now invalid | · | · | · | · | · | · | · | · |
| ExifTool 12.76 | set one tag | ⚠️ link kept, now invalid | ⚠️ link kept, now invalid | ⚠️ link kept, now invalid | ⚠️ link kept, now invalid | ⚠️ link kept, now invalid | ⚠️ link kept, now invalid | ❌ error | ❌ error | ❌ error | ⚠️ link kept, now invalid |
| ExifTool 12.76 | -all= | ➖ link removed | ➖ link removed | ➖ link removed | ➖ link removed | ➖ link removed | ➖ link removed | ❌ error | ❌ error | ❌ error | ➖ link removed |
| LAME 3.100 | --mp3input re-encode | · | · | · | · | · | · | ⚠️ link kept, now invalid | · | · | · |
| SoX 14.4.2 | read and write | · | · | · | · | · | · | ➖ link removed | ➖ link removed | ➖ link removed | · |
| SoX 14.4.2 | trim 0 1 | · | · | · | · | · | · | ➖ link removed | ➖ link removed | ➖ link removed | · |
| id3v2 0.1.12 | -t (set title) | · | · | · | · | · | · | ➖ link removed | · | · | · |
| eyeD3 0.9.7 | --title | · | · | · | · | · | · | ⚠️ link kept, now invalid | · | · | · |
| Mutagen 1.48.1 | set the title | · | · | · | · | · | · | ⚠️ link kept, now invalid | · | ⚠️ link kept, now invalid | ⚠️ link kept, now invalid |
| MP3Gain 1.6.2 | -r (apply track gain) | · | · | · | · | · | · | ⚠️ link kept, now invalid | · | · | · |
| MP3Gain 1.6.2 | -s i (write gain tags only) | · | · | · | · | · | · | ⚠️ link kept, now invalid | · | · | · |
| FLAC tools 1.4.3 | metaflac --set-tag | · | · | · | · | · | · | · | · | ⚠️ link kept, now invalid | · |
| FLAC tools 1.4.3 | flac -8 (re-encode) | · | · | · | · | · | · | · | · | ❌ error | · |
| OptiPNG 0.7.8 | optimize (lossless) | · | ⚠️ link kept, now invalid | · | · | · | · | · | · | · | · |
| avifenc (libavif) 1.0.4 | to AVIF | ➖ link removed | ➖ link removed | · | · | · | · | · | · | · | · |
| heif-enc (libheif) 1.17.6 | to HEIC | ➖ link removed | ➖ link removed | · | · | · | · | · | · | · | · |
| heif-enc (libheif) 1.17.6 | to AVIF | ➖ link removed | ➖ link removed | · | · | · | · | · | · | · | · |

- **On a JPEG, every tool that keeps the link breaks it.** A remote manifest's hash covers the whole file, XMP included, so ExifTool, `jpegtran -copy all`, ImageMagick 6, libvips and sharp's `keepMetadata()` all leave a file that points at a manifest it no longer matches. An embedded credential is lost to the same tools, but some of them (sharp, libvips) at least drop it; with a remote manifest they keep the link.
- **Video and audio remuxes drop the link,** as they drop an embedded store: FFmpeg `-c copy`, fast start with FFmpeg, fragmenting and packaging. qt-faststart and MP4Box interleaving keep it and break it.
- **MP3 behaves differently from other audio.** The link sits in the ID3 tag, and FFmpeg, LAME, eyeD3, Mutagen and MP3Gain copy it, so it survives remuxes, cuts and re-encodes that change the audio, and the file reads as tampered. An embedded MP3 store is dropped by FFmpeg; the link to a remote one is not. id3v2 and SoX drop the link.
- **A sidecar is lost on any write.** A `.c2pa` file next to the asset is not part of the asset, so every step that writes a new file leaves it behind. The diagnosis for that is `detached-unlinked`.
- **Removing the link is not a fix.** Sign the output with the input as a parent ingredient and publish its manifest at an address of its own, or embed it.

## Found again by fingerprint, 2026-12-13

The image fixtures signed with an ISCC soft binding (`io.iscc.v0`, fingerprinted before signing), through the same image operations on Ubuntu 24.04 with ImageMagick 6. Each output's fingerprint was computed and scored against the binding in the original manifest (IEP-0020 similarity, out of 100; a lookup finds the manifest at 80 or more). The score of 100 means the bytes are the ones that were fingerprinted; a plain copy scores 99 because it still holds the credential.

| Tool | Operation | JPEG | PNG | WebP | AVIF |
|---|---|---|---|---|---|
| Byte copy (control) | copy | 🔎 found (99) | 🔎 found (99) | 🔎 found (99) | 🔎 found (99) |
| sharp 0.35.6 (libvips 8.18.8) | re-encode | 🔎 found (96) | 🔎 found (100) | 🔎 found (92) | 🔎 found (92) |
| sharp 0.35.6 (libvips 8.18.8) | resize | 🔎 found (92) | 🔎 found (95) | 🔎 found (91) | 🔎 found (92) |
| sharp 0.35.6 (libvips 8.18.8) | resize, keepMetadata() | 🔎 found (92) | 🔎 found (95) | 🔎 found (91) | 🔎 found (92) |
| sharp 0.35.6 (libvips 8.18.8) | to AVIF, keepMetadata() | 🔎 found (93) | 🔎 found (93) | · | · |
| ImageMagick 6.9.12-98 | re-encode | 🔎 found (96) | 🔎 found (99) | 🔎 found (93) | 🔎 found (92) |
| ImageMagick 6.9.12-98 | -resize 50% | 🔎 found (96) | 🔎 found (94) | 🔎 found (91) | 🔎 found (92) |
| libvips CLI 8.15.1 | vips resize 0.5 | 🔎 found (94) | 🔎 found (96) | 🔎 found (91) | · |
| Pillow 13.0.0 | resize and save | 🔎 found (92) | 🔎 found (96) | 🔎 found (90) | · |
| FFmpeg 6.1.1-3ubuntu5 | scale=iw/2 | 🔎 found (94) | 🔎 found (94) | 🔎 found (88) | · |
| jpegtran 2.1.5 | -copy all -optimize (lossless) | 🔎 found (99) | · | · | · |
| jpegtran 2.1.5 | -copy none | 🔎 found (99) | · | · | · |
| cwebp 1.3.2 | to WebP, -metadata all | 🔎 found (94) | 🔎 found (93) | · | · |
| ExifTool 12.76 | set one tag | 🔎 found (99) | 🔎 found (99) | 🔎 found (99) | 🔎 found (99) |
| ExifTool 12.76 | -all= | 🔎 found (100) | 🔎 found (99) | 🔎 found (100) | 🔎 found (100) |
| OptiPNG 0.7.8 | optimize (lossless) | · | 🔎 found (99) | · | · |
| avifenc (libavif) 1.0.4 | to AVIF | 🔎 found (92) | 🔎 found (93) | · | · |
| heif-enc (libheif) 1.17.6 | to HEIC | ❔ not decoded here (50) | ❔ not decoded here (49) | · | · |
| heif-enc (libheif) 1.17.6 | to AVIF | 🔎 found (92) | 🔎 found (93) | · | · |

- **The fingerprint survives every image operation measured,** with scores of 88 to 100, including the ones that drop the credential: re-encodes, resizes to half size, conversion to WebP and AVIF, and ExifTool `-all=`. A platform that keeps its manifests and their fingerprints can find the manifest for a stripped copy.
- **HEIC was not decoded here.** sharp on this machine cannot read HEIC, so only the bytes were compared (score about 50). It is a limit of the machine, not of the fingerprint; the report marks it "not decoded here", not "not found".
- **A match is a lead, not proof.** A similar picture scores high too. `lookup` checks the manifest it finds and says whether its hash matches the file; after any of these re-encodes it does not.

## Found again by watermark: Adobe TrustMark, 2026-12-19

The JPEG, PNG and WebP fixtures (320 px wide), marked with [TrustMark](https://github.com/adobe/trustmark) 0.9.2, variant Q, before signing, through one step each in [examples/trustmark](../examples/trustmark). TrustMark then decoded each output and was compared with the value the original manifest records. Measured in CI, because TrustMark's models download from Adobe's server: two runs on GitHub's `ubuntu-latest`, each with new fixtures and new watermark values. Where the runs differed, the cell gives both.

| Pipeline | JPEG | PNG | WebP |
|---|---|---|---|
| Byte copy (control) | ✅ kept | ✅ kept | ✅ kept |
| Credential stripped | ✅ kept | ✅ kept | ✅ kept |
| sharp re-encode | ✅ kept | ✅ kept | ✅ kept |
| sharp to JPEG at quality 50 | ✅ kept / ❌ lost | ✅ kept | ✅ kept |
| sharp resize to 160 px | ✅ kept | ✅ kept | ❌ lost |
| sharp thumbnail at 96 px | ❌ lost / ⚠️ changed | ✅ kept | ❌ lost |
| sharp to WebP at quality 80 | ✅ kept | ❌ lost / ✅ kept | ✅ kept |
| sharp to AVIF at quality 50 | ✅ kept | ✅ kept | ✅ kept |
| sharp to PNG | ✅ kept | ✅ kept | ✅ kept |
| sharp square crop, 240 px | ✅ kept | ✅ kept | ✅ kept |
| sharp rotate 90° | ❌ lost | ❌ lost | ❌ lost |
| ImageMagick crop | ✅ kept | ✅ kept | ❌ lost |
| ImageMagick resize 50% | ✅ kept | ✅ kept | ❌ lost |
| ImageMagick JPEG at quality 75 | ✅ kept | ✅ kept | ✅ kept |

- **The watermark survived 33 of the 42 steps in each run,** including every step that only strips the credential or re-encodes at the same size, and conversion to AVIF and PNG. JPEG at quality 50 lost it once. A platform that keeps its manifests can find a stripped copy's manifest by its watermark.
- **It was lost on a 90° turn every time, and on some smaller copies:** halving these 320 px images lost it on WebP, and a 96 px thumbnail lost it on WebP, and on JPEG once. Which cases fail changes from run to run. Larger images may hold up better; these fixtures are small.
- **TrustMark read a watermark that isn't there in 2 of 97 unmarked images** (2.1 %) in each run, synthetic AVIF fixtures. Once, a 96 px JPEG thumbnail decoded to a different value than the one embedded (`changed`). So a decoded watermark is a lead: `lookup` counts it only when a manifest records that same value, and then checks that manifest against the file.
- **The sample is small:** three synthetic images per step, two runs, one variant. The ISCC fingerprint above is the other way back to a manifest, and the two can be recorded side by side.

## Timestamps on real AI images, 2026-12-12

Measured with c2pa-node 0.12.3 against the C2PA trust list and the Verify site's interim lists, with and without the C2PA time-stamp authority (TSA) trust list. A claim version 2 credential outlives its signing certificate only when its timestamp is trusted. For claim version 1 credentials the engine accepts the timestamp without checking who issued it, whatever lists are loaded, so ProvenancePath reports those timestamps as `unchecked`.

| File | Timestamp without the TSA list | With the TSA list | Verdict without → with |
|---|---|---|---|
| Adobe Firefly (both samples, claim v1) | unchecked | unchecked | verified → verified |
| Bing Image Creator, ChatGPT (DALL-E) (claim v1) | unchecked | unchecked | verified → verified |
| Gemini app (October 2026) | untrusted | trusted | verified → verified; without the list, untrusted from 2027-02-20 |
| Google C2PA 2.2 samples (certificates expired) | untrusted | trusted | untrusted (expired) → verified |
| Nikon camera (2022) | none | none | untrusted → untrusted |
| C2PA sample with a bad signature (`adobe-20220124-E-sig-CA`) | invalid (`timeStamp.mismatch`) | invalid | broken → broken (`claimSignature.mismatch`) |

## What this means for a platform

- **Load the TSA trust list as well as the signer lists.** Without it, Google's credentials stop verifying when their short-lived certificates expire. If your platform re-signs, use a time-stamp authority on that list, and check it with a `timestamp: [trusted]` expectation.
- **Removing is the common case.** sharp (even with `keepMetadata()`), libvips, Pillow, FFmpeg, ImageMagick 7 and cwebp drop the credential. The output is unlabeled, not mislabeled. Fix: re-sign derivatives with the upload as a parent ingredient (the `resign` step tests this end to end).
- **Lossless and metadata-only tools are the dangerous ones.** ExifTool (setting one tag), `jpegtran -copy all -optimize` and OptiPNG keep the manifest while changing bytes it covers, so a validator reports the file as tampered even though nobody touched the picture. ProvenancePath compares decoded pixels to show that nothing in the picture changed. These tools are typical in optimization and CDN pipelines. Run them before signing, or remove the manifest and re-sign after them.
- **ImageMagick 6 is worse than 7.** IM 6 copies the store unchanged into the re-encoded JPEG (it reads as tampered) and, for a store larger than 64 KB, re-cuts its segments without their JPEG XT headers so no engine can read it at all. IM 7.1.2 drops the store. Re-signed derivatives embed their parent's manifest, so large stores are normal in practice.
- **Converting to AVIF or HEIC drops it, whatever the encoder.** Sign the converted file with the upload as its parent ingredient.
- **Image servers and CMSs drop it too.** Next.js Image, Thumbor, imgproxy, imagor, Imaginary, WordPress, Ghost and Directus re-encode every image they resize or convert, and most re-encode even when nothing about it changes; turning off their metadata stripping does not help. Only the original survives: the upload as stored, or a pass-through option (imgproxy `skip_processing`, imagor `filters:raw()`, imageproxy with no options). A site that shows AI-generated images through them shows them without the label. Serve such images unoptimized, or sign the optimized output with the original as its parent ingredient.
- **Streaming packagers drop it, and signing the source does not help.** FFmpeg HLS and MP4Box DASH write no C2PA box. Sign the packaged stream segment by segment with the source as its parent ingredient (`c2patool -p`, see [examples/signed-stream](../examples/signed-stream)), and test it with a `package` step. Check that players and CDNs serve every signed segment, in order: the C2PA library does not.
- **Audio tag editors break the credential they keep.** eyeD3, Mutagen, `metaflac` and MP3Gain change bytes the manifest's hash covers, and LAME copies the old manifest onto re-encoded audio. Edit tags before signing, and sign a re-encode or a cut as a new asset with the original as its parent ingredient.
- **Video tools behave like image tools.** FFmpeg drops the credential even on a lossless remux; qt-faststart, MP4Box interleaving and ExifTool keep it but break it. Run fast start, interleaving and tag edits before signing, and sign a cut as a new asset with the original as its parent ingredient.
- **A remote manifest is only as good as the link and the file.** Tools that keep the link usually change the file, so the link leads to a manifest of a different file. Make metadata edits before signing, and test with `remoteManifests` (a local folder of the manifests) so these steps are verified, not skipped.
- **Record a fingerprint before you sign, and keep the manifests.** Every image operation above keeps an ISCC fingerprint findable, so a stripped copy can be traced back to its manifest through a soft binding lookup. Test it with a `findable: true` expectation and `provenancepath lookup`.
- **Absence is not evidence.** Every "removed" cell means a platform loses the AI label along with the credential. ProvenancePath reports such outputs as `unknown`, never as human-made.

## Limits of this table

- Fixtures are small synthetic images, and one 2-second synthetic clip, signed by a test CA. Results are about how the tool treats the container, which does not depend on the picture.
- "Every pixel identical" compares the stored samples, the EXIF orientation and, for animations, the frame timing; a changed colour profile is reported on its own. Animated PNGs, Lab and other colour spaces that sharp converts on decode, and float samples are not compared. It does no colour management, so a profile conversion counts as a change even when it looks the same. Encoders that change the colour under fully transparent pixels (`cwebp -lossless` without `-exact`) count as a change too.
- For MP4, a cut is recognised when the kept frames are a run of the original's, byte for byte and with the same codec settings. Tracks over 100,000 samples are still hashed, but a cut in them reads as a re-encode, and files with more than 2,000,000 samples in all are hashed as one block of media data. Files with more samples than bytes are not followed either. Timing is compared in microseconds. A presentation that starts late by exactly the video's wait for B-frames, behind an edit list that skips that wait, reads as on time, because FFmpeg's HLS muxer writes that pattern for every stream with B-frames; a delay of any other length is reported. The first and last frame may run up to half a second (or three typical frames) longer or shorter, and an edit list may hide the first or last frame shown, because muxers write those differently for the same stream; a change that small is not reported. Rotation counts both the track's and the movie's matrix. Only video and audio tracks decide the verdict: chapter, timecode and data tracks, which muxers add and rewrite on a plain remux, are listed but not counted. Samples kept in another file (an external data reference) are not followed. When one file's tables can be read and the other's can't (for example uncompressed audio past the sample limit), the report says it can't tell whether the media changed.
- One operation per tool, with default settings. Tools have flags that change this (for example ExifTool can be told to leave JUMBF alone, and ImageMagick can strip profiles); test your exact command with a `command` step.
