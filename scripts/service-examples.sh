#!/usr/bin/env bash
# Starts each service example, runs its ProvenancePath config against the
# committed baseline, and stops the service. Exits non-zero when a service
# breaks credentials differently than recorded (a regression) or stops
# breaking them (the docs would then be out of date).
#
# Expects the examples' dependencies to be installed already:
#   examples/upload-server: npm install
#   examples/nextjs-image:  npm install && npm run build
#   examples/thumbor:       pip install -r requirements.txt (thumbor on PATH, or THUMBOR=/path/to/thumbor)
#
# Usage: scripts/service-examples.sh [upload-server] [nextjs-image] [thumbor]
#        UPDATE=1 scripts/service-examples.sh ...   rewrites the baselines instead
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
cli="$root/packages/cli/dist/bin.js"
out="$root/out/services"
mkdir -p "$out"
summary="${GITHUB_STEP_SUMMARY:-/dev/null}"
examples=("$@")
[ ${#examples[@]} -eq 0 ] && examples=(upload-server nextjs-image thumbor)

pid=""
stop() { if [ -n "$pid" ]; then kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; pid=""; fi; }
trap stop EXIT

wait_for() { # url, seconds
  for _ in $(seq 1 "$2"); do
    if curl -fsS -o /dev/null "$1" 2>/dev/null; then return 0; fi
    sleep 1
  done
  echo "service at $1 did not start" >&2
  return 1
}

status=0
for name in "${examples[@]}"; do
  dir="$root/examples/$name"
  log="$out/$name.service.log"
  case "$name" in
    upload-server)
      (cd "$dir" && exec node server.mjs) >"$log" 2>&1 & pid=$!
      # The server answers 404 to GET; any HTTP answer means it is up.
      for _ in $(seq 1 30); do curl -s -o /dev/null "http://127.0.0.1:3124/" && break; sleep 1; done
      ;;
    nextjs-image)
      (cd "$dir" && exec npx --no-install next start -p 3123 -H 127.0.0.1) >"$log" 2>&1 & pid=$!
      wait_for "http://127.0.0.1:3123/" 60
      ;;
    thumbor)
      (cd "$dir" && exec "${THUMBOR:-thumbor}" -p 8888 -i 127.0.0.1 -c thumbor.conf) >"$log" 2>&1 & pid=$!
      wait_for "http://127.0.0.1:8888/healthcheck" 60
      ;;
    *) echo "unknown example $name" >&2; exit 2 ;;
  esac

  (cd "$dir" && node "$cli" fixtures fixtures >/dev/null)
  echo "::group::$name"
  set +e
  if [ "${UPDATE:-}" = "1" ]; then
    (cd "$dir" && node "$cli" test --no-color --baseline provenancepath.baseline.json --update-baseline)
    code=$?
  else
    (cd "$dir" && node "$cli" test --no-color --baseline provenancepath.baseline.json \
      --report "json=$out/$name.json" --report "markdown=$out/$name.md")
    code=$?
  fi
  set -e
  echo "::endgroup::"
  stop

  [ "${UPDATE:-}" = "1" ] && { [ $code -eq 0 ] || status=1; continue; }
  { echo "### $name"; cat "$out/$name.md"; echo; } >>"$summary"
  fixed=$(node -e 'const r=require(process.argv[1]); console.log(r.baseline?.fixed?.length ?? 0)' "$out/$name.json")
  if [ $code -ne 0 ]; then
    echo "$name: results differ from the baseline (exit $code)" >&2
    status=1
  elif [ "$fixed" != "0" ]; then
    echo "$name: $fixed cases now keep the credential; update the baseline and the example's README" >&2
    status=1
  else
    echo "$name: matches the baseline"
  fi
done
exit $status
