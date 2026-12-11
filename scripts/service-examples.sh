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

# Waits until our own process answers HTTP at the url. Any HTTP status counts,
# but the process must still be alive: if it died (say, the port was taken by
# another server), the answer would come from the wrong server.
wait_for() { # url, seconds
  for _ in $(seq 1 "$2"); do
    kill -0 "$pid" 2>/dev/null || { echo "the service exited; see its log" >&2; return 1; }
    code=$(curl -s -o /dev/null -w "%{http_code}" "$1" 2>/dev/null || true)
    [ "$code" != "000" ] && [ -n "$code" ] && return 0
    sleep 1
  done
  echo "service at $1 did not start" >&2
  return 1
}

status=0
for name in "${examples[@]}"; do
  dir="$root/examples/$name"
  log="$out/$name.service.log"
  rm -f "$out/$name.json" "$out/$name.md" "$out/$name.check.json"
  port=$(case "$name" in upload-server) echo 3124;; nextjs-image) echo 3123;; thumbor) echo 8888;; *) echo 0;; esac)
  if [ "$(curl -s -o /dev/null -w "%{http_code}" "http://127.0.0.1:$port/" 2>/dev/null || true)" != "000" ]; then
    echo "$name: port $port is already in use; stop whatever is running there first" >&2
    { echo "### $name"; echo "Port $port was already in use."; echo; } >>"$summary"
    status=1; continue
  fi
  started=0
  case "$name" in
    upload-server)
      (cd "$dir" && exec node server.mjs) >"$log" 2>&1 & pid=$!
      wait_for "http://127.0.0.1:3124/" 30 && started=1
      ;;
    nextjs-image)
      (cd "$dir" && exec node_modules/.bin/next start -p 3123 -H 127.0.0.1) >"$log" 2>&1 & pid=$!
      wait_for "http://127.0.0.1:3123/" 60 && started=1
      ;;
    thumbor)
      (cd "$dir" && exec "${THUMBOR:-thumbor}" -p 8888 -i 127.0.0.1 -c thumbor.conf) >"$log" 2>&1 & pid=$!
      wait_for "http://127.0.0.1:8888/healthcheck" 60 && started=1
      ;;
    *) echo "unknown example $name" >&2; exit 2 ;;
  esac
  if [ $started -ne 1 ]; then
    echo "$name: the service did not start; last lines of its log:" >&2
    tail -20 "$log" >&2 || true
    { echo "### $name"; echo "The service did not start."; echo; } >>"$summary"
    stop; status=1; continue
  fi

  (cd "$dir" && node "$cli" fixtures fixtures >/dev/null)
  echo "::group::$name"
  set +e
  if [ "${UPDATE:-}" = "1" ]; then
    # Record a baseline only from a run where every case ran: a broken service
    # (every case an error) must not become the expected result.
    (cd "$dir" && node "$cli" test --no-color --report "json=$out/$name.check.json" >/dev/null)
    errored=$(node -e 'const r=require(process.argv[1]); console.log(r.summary?.errored ?? -1)' "$out/$name.check.json" 2>/dev/null || echo -1)
    if [ "$errored" != "0" ]; then
      echo "$name: $errored cases errored, so the baseline was not updated" >&2
      code=1
    else
      (cd "$dir" && node "$cli" test --no-color --baseline provenancepath.baseline.json --update-baseline)
      code=$?
    fi
  else
    (cd "$dir" && node "$cli" test --no-color --baseline provenancepath.baseline.json \
      --report "json=$out/$name.json" --report "markdown=$out/$name.md")
    code=$?
  fi
  set -e
  echo "::endgroup::"
  stop

  [ "${UPDATE:-}" = "1" ] && { [ $code -eq 0 ] || status=1; continue; }
  if [ ! -f "$out/$name.json" ]; then
    echo "$name: the test run wrote no report (exit $code)" >&2
    status=1; continue
  fi
  [ -f "$out/$name.md" ] && { echo "### $name"; cat "$out/$name.md"; echo; } >>"$summary"
  read -r fixed missing < <(node -e 'const b=require(process.argv[1]).baseline ?? {}; console.log((b.fixed?.length ?? 0) + " " + (b.missing?.length ?? 0))' "$out/$name.json")
  if [ $code -ne 0 ]; then
    echo "$name: results differ from the baseline (exit $code)" >&2
    status=1
  elif [ "$fixed" != "0" ]; then
    echo "$name: $fixed cases now keep the credential; update the baseline and the example's README" >&2
    status=1
  elif [ "$missing" != "0" ]; then
    echo "$name: $missing cases in the baseline did not run; update the baseline if that is intended" >&2
    status=1
  else
    echo "$name: matches the baseline"
  fi
done
exit $status
