#!/usr/bin/env bash
# Measures Adobe TrustMark with ProvenancePath: marks and signs fixtures, runs
# them through the steps in provenancepath.yml, then counts false positives on
# unmarked images. Needs a built CLI (pnpm build), ImageMagick for its two
# pipelines, and python3 with requirements.txt installed (see README.md).
# Writes out/trustmark/: report.json, report.md, summary.md, measure.json.
set -euo pipefail
cd "$(dirname "$0")/../.."
OUT=out/trustmark
pp() { node packages/cli/dist/bin.js "$@"; }
rm -rf "$OUT" examples/trustmark/fixtures
mkdir -p "$OUT"

echo "== Watermarked, signed fixtures"
pp fixtures examples/trustmark/fixtures --formats jpeg,png,webp --cases watermark \
  --watermark-encoder "python3 examples/trustmark/encode.py" --watermark-timeout 600000

echo "== The steps"
# Failed checks (exit 1) are results here; only a run that could not start (exit 2) stops the script.
set +e
pp test --config examples/trustmark/provenancepath.yml --no-color \
  --report "json=$OUT/report.json" --report "markdown=$OUT/report.md" | tee "$OUT/test.txt"
code=${PIPESTATUS[0]}
set -e
if [ "$code" -gt 1 ]; then echo "provenancepath test could not run (exit $code)"; exit "$code"; fi

echo "== Unmarked images"
for seed in $(seq 1 "${UNMARKED_SEEDS:-20}"); do
  pp fixtures "$OUT/unmarked/seed-$seed" --formats jpeg,png,webp,avif --cases unsigned --seed "$seed" > /dev/null
done
node scripts/fetch-corpus.mjs || echo "Some corpus files could not be fetched; false positives are measured on what is there."
unmarked=(--unmarked "$OUT/unmarked")
[ -d .corpus ] && unmarked+=(--unmarked .corpus)

python3 examples/trustmark/measure.py --report "$OUT/report.json" "${unmarked[@]}" --json "$OUT/measure.json" > "$OUT/summary.md"
cat "$OUT/summary.md"
