#!/usr/bin/env bash
# Runs `provenancepath test` for the GitHub Action. Reads its settings from
# PP_* environment variables so no workflow input is ever spliced into code.
set -uo pipefail

: "${PP_BIN:?}" "${PP_CONFIG:=provenancepath.yml}" "${PP_REPORT_DIR:=provenancepath-report}"
report_dir="$(mkdir -p -- "$PP_REPORT_DIR" && cd -- "$PP_REPORT_DIR" && pwd)"

if [ -n "${PP_FIXTURES:-}" ]; then
  node "$PP_BIN" fixtures "$PP_FIXTURES" || exit 2
fi

args=(test --config "$PP_CONFIG"
  --report "json=$report_dir/report.json"
  --report "junit=$report_dir/junit.xml"
  --report "markdown=$report_dir/summary.md"
  --report "html=$report_dir/report.html")
if [ -n "${PP_BASELINE:-}" ]; then
  args+=(--baseline "$PP_BASELINE")
fi

node "$PP_BIN" "${args[@]}"
code=$?

if [ -n "${GITHUB_STEP_SUMMARY:-}" ] && [ -f "$report_dir/summary.md" ]; then
  cat "$report_dir/summary.md" >> "$GITHUB_STEP_SUMMARY"
fi
if [ -n "${GITHUB_OUTPUT:-}" ]; then
  echo "report-dir=$report_dir" >> "$GITHUB_OUTPUT"
fi
exit $code
