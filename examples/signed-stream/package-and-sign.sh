#!/usr/bin/env bash
# A streaming packager that keeps Content Credentials: it cuts the upload into
# fMP4 HLS with FFmpeg, then signs the stream segment by segment with c2patool,
# naming the upload as its parent ingredient.
#
# Usage: package-and-sign.sh <input.mp4> <outdir>
# Writes <outdir>/index.m3u8, init.mp4 and seg_00000.m4s, seg_00001.m4s, ...
#
# It signs with the fixtures' TEST signer (fixtures/trust/test-signer-*.pem),
# which `npx provenancepath fixtures fixtures --formats mp4` writes. A real packager signs
# with its own certificate and key.
set -euo pipefail
input=$1
out=$2
here=$(cd "$(dirname "$0")" && pwd)
key="$here/fixtures/trust/test-signer-key.pem"
chain="$here/fixtures/trust/test-signer-chain.pem"
[ -f "$key" ] || { echo "no test signer: run npx provenancepath fixtures fixtures --formats mp4 first" >&2; exit 1; }

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir "$work/raw"
ffmpeg -nostdin -loglevel error -y -i "$input" -map 0:v -map '0:a?' -c copy -f hls -hls_segment_type fmp4 \
  -hls_time 0.5 -hls_playlist_type vod -hls_fmp4_init_filename init.mp4 \
  -hls_segment_filename "$work/raw/seg_%05d.m4s" "$work/raw/index.m3u8"

# No c2pa.opened action here: with a parent ingredient, c2patool adds it and
# links it to the parent. An opened action without that link is invalid.
cat > "$work/manifest.json" <<JSON
{
  "alg": "es256",
  "private_key": "$key",
  "sign_cert": "$chain",
  "claim_generator_info": [{ "name": "example-packager", "version": "1" }],
  "assertions": [
    { "label": "c2pa.actions", "data": { "actions": [{ "action": "c2pa.transcoded", "description": "packaged for HLS" }] } }
  ]
}
JSON
# c2patool numbers the segments in the order of their file names, so the names are
# zero-padded: with seg_%d, seg_10 would be signed before seg_2 and a player's order
# would not match the signed one.
c2patool -m "$work/manifest.json" -p "$input" -o "$work/signed" "$work/raw/init.mp4" fragment --fragments_glob "seg_*.m4s" >/dev/null
# c2patool writes the signed files under the input's own directory path.
find "$work/signed" -type f -exec mv -t "$out" {} +
cp "$work/raw/index.m3u8" "$out/"
