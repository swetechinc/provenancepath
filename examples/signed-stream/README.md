# Signed stream

A streaming packager that keeps Content Credentials. Packaging for HLS or DASH
drops a video's credential, because C2PA signs a stream in its init segment with a
proof in each media segment, and those have to be made after the stream is cut.
`package-and-sign.sh` cuts each upload into fMP4 HLS with FFmpeg, then signs the
stream segment by segment with [`c2patool`](https://github.com/contentauth/c2pa-rs)
(`cargo install c2patool`), naming the upload as its parent ingredient.

```sh
npx provenancepath fixtures fixtures --formats mp4
npx provenancepath test
```

Needs `ffmpeg` and `c2patool` on `PATH`. It signs with the fixtures' test signer; a
real packager signs with its own certificate.

## What it shows (FFmpeg 6.1.1, c2patool 0.29.1, December 2026)

- `package-only`: FFmpeg's HLS drops the credential of every signed input.
- `package-and-sign`: every signed input reads as `re-signed`, and the new manifest
  embeds the upload's manifest unchanged (`lineage verified`). ProvenancePath checks
  the init segment's hash, each segment's Merkle proof, and that every signed segment
  is served once and in order.

Leave `c2pa.opened` out of the manifest you pass to `c2patool`: with `-p` it adds that
action itself, linked to the parent. An opened action written by hand is not linked,
and the manifest is invalid (`assertion.action.ingredientMismatch`).

Name the segments with zero padding (`seg_%05d.m4s`): `c2patool` numbers them in
file name order, so with `seg_%d` a stream of 11 or more segments is signed in an
order no player uses.

After packaging, check that your CDN and player serve the playlist unchanged:

```sh
npx provenancepath inspect path/to/downloaded/index.m3u8
```

A playlist that leaves out, repeats or reorders a segment still passes `c2patool`.
ProvenancePath names the segment.
