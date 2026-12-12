#!/usr/bin/env bash
# Make the streams signed segment by segment that the tests use, with
# c2patool (https://github.com/contentauth/c2pa-rs, `cargo install c2patool`).
#
# Writes packages/runner/test/fixtures/signed-streams/:
#   hls/   FFmpeg's fMP4 HLS: index.m3u8, init.mp4, seg_0..3.m4s
#   dash/  MP4Box's DASH: manifest.mpd, seg_init.mp4, seg_1..4.m4s
#   anchors.pem  the throwaway test root that signed them (the key is not kept)
#
# Each is a 2-second H.264 + AAC clip cut into 0.5-second segments, signed by
# c2patool's fragment mode: a c2pa.hash.bmff.v3 assertion in the init segment
# with a Merkle tree over the media segments, and a proof box in each segment.
# The test certificates are valid for 100 years so the committed streams keep
# verifying. Run from the repository root after `pnpm build`.
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
out="$root/packages/runner/test/fixtures/signed-streams"
for tool in ffmpeg MP4Box c2patool node; do
  command -v "$tool" >/dev/null || { echo "make-signed-streams: $tool is not installed" >&2; exit 1; }
done
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"

node --input-type=module -e "
import { writeFile } from 'node:fs/promises';
const { createTestCa } = await import('$root/packages/fixtures/dist/index.js');
const ca = await createTestCa('ProvenancePath Stream Test Root CA', 36500);
const s = await ca.issueSigner('ProvenancePath stream signer', { validDays: 36500 });
await writeFile('anchors.pem', ca.certPem);
await writeFile('chain.pem', s.certChainPem);
await writeFile('key.pem', s.privateKeyPem);
"
cat > manifest.json <<'JSON'
{
  "alg": "es256",
  "private_key": "key.pem",
  "sign_cert": "chain.pem",
  "claim_generator_info": [{ "name": "provenancepath-fixtures", "version": "1" }],
  "title": "signed stream",
  "assertions": [
    {
      "label": "c2pa.actions",
      "data": { "actions": [{ "action": "c2pa.created", "digitalSourceType": "http://cv.iptc.org/newscodes/digitalsourcetype/digitalCapture" }] }
    }
  ]
}
JSON

ff() { ffmpeg -nostdin -loglevel error -y "$@"; }
# A keyframe every 5 frames (0.5 s at 10 fps), with B-frames, as cameras and x264 write it.
ff -f lavfi -i testsrc2=size=160x120:rate=10 -f lavfi -i sine=frequency=440:sample_rate=48000 -t 2 \
  -c:v libx264 -preset veryfast -crf 35 -g 5 -keyint_min 5 -sc_threshold 0 -bf 2 -pix_fmt yuv420p \
  -c:a aac -b:a 32k -ac 1 -shortest clip.mp4

mkdir -p raw/hls raw/dash signed
ff -i clip.mp4 -map 0 -c copy -f hls -hls_segment_type fmp4 -hls_time 0.5 -hls_playlist_type vod \
  -hls_fmp4_init_filename init.mp4 -hls_segment_filename raw/hls/seg_%d.m4s raw/hls/index.m3u8
MP4Box -quiet -dash 500 -rap -segment-name seg_ -out raw/dash/manifest.mpd clip.mp4

# c2patool numbers segments in file name order. Four segments sort the same either
# way; a longer stream needs zero-padded names (see examples/signed-stream).
sign() { # <dir> <init> <glob>
  c2patool -m manifest.json -o "signed/$1" "raw/$1/$2" fragment --fragments_glob "$3" >/dev/null
  # c2patool writes the signed files under the input's own directory path.
  find "signed/$1" -type f -exec mv -t "signed/$1" {} + 2>/dev/null || true
  find "signed/$1" -mindepth 1 -type d -empty -delete
  c2patool "signed/$1/$2" fragment --fragments_glob "$3" | grep -q '"validation_state": "Valid"' || { echo "make-signed-streams: c2patool does not validate $1" >&2; exit 1; }
}
sign hls init.mp4 'seg_*.m4s'
sign dash seg_init.mp4 'seg_[0-9]*.m4s'
cp raw/hls/index.m3u8 signed/hls/
cp raw/dash/manifest.mpd signed/dash/

rm -rf "$out"
mkdir -p "$out"
cp -r signed/hls signed/dash anchors.pem "$out/"
echo "Wrote $(find "$out" -type f | wc -l) files to ${out#"$root"/}"
