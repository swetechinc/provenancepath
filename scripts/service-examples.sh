#!/usr/bin/env bash
# Starts each service example, runs its ProvenancePath config against the
# committed baseline, and stops the service. Exits non-zero when a service
# breaks credentials differently than recorded (a regression) or stops
# breaking them (the docs would then be out of date).
#
# Expects the examples' dependencies to be installed already:
#   examples/upload-server: npm install
#   examples/nextjs-image:  npm install && npm run build
#   examples/thumbor:       see its README (thumbor on PATH, or THUMBOR=/path/to/thumbor)
# The others run in Docker (DOCKER overrides the command, e.g. DOCKER="sudo docker"),
# from the images pinned below; set an *_IMAGE variable to try another version.
#
# Usage: scripts/service-examples.sh [upload-server] [nextjs-image] [thumbor]
#          [imgproxy] [imagor] [imaginary] [imageproxy] [ghost] [directus] [wordpress]
#        UPDATE=1 scripts/service-examples.sh ...   rewrites the baselines instead
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
cli="$root/packages/cli/dist/bin.js"
out="$root/out/services"
mkdir -p "$out"
summary="${GITHUB_STEP_SUMMARY:-/dev/null}"
examples=("$@")
[ ${#examples[@]} -eq 0 ] && examples=(upload-server nextjs-image thumbor)

docker=${DOCKER:-docker}
# Pinned by digest so the baselines measure the same build every time (December 2026).
IMGPROXY_IMAGE=${IMGPROXY_IMAGE:-darthsim/imgproxy@sha256:04d72e2fbac0b2a20a203b94de28aeb46bba707c5a8dfa0af3e83d8186736cc6}         # 4.0.27
IMAGOR_IMAGE=${IMAGOR_IMAGE:-shumc/imagor@sha256:db4341be3016045f007ed49dc5945fdec1903c745dfbbe38edbb84dda0702f3d}                 # 1.10.8
IMAGINARY_IMAGE=${IMAGINARY_IMAGE:-h2non/imaginary@sha256:7facb4221047a5e79b9e902f380247f4e5bf4376400d0badbeb738d3e1c2f654}        # 1.2.4
IMAGEPROXY_IMAGE=${IMAGEPROXY_IMAGE:-willnorris/imageproxy@sha256:21d0c90f4c315beb5dc93a6d1c23929f3f067685c89e7a5fda6d5d9ef4bf4ba7} # Docker Hub, 2021
GHOST_IMAGE=${GHOST_IMAGE:-ghost@sha256:d5a5dca9acc07ce0b7c84cd9c7aceacbe0270742b6c40dbf2fa88072b4cfb570}                         # 6.84.2
DIRECTUS_IMAGE=${DIRECTUS_IMAGE:-directus/directus@sha256:f197911d949a37d882f781b0381955b851c86625435014cd67bdaf3eabcff2a7}         # 12.7.0
export WP_IMAGE=${WP_IMAGE:-wordpress@sha256:572ef519ee464a6c39a3dbbfb2920c82b43298993bd58e085065bc475c47cb39}                     # 7.2
export WP_CLI_IMAGE=${WP_CLI_IMAGE:-wordpress@sha256:763ed3990dea52127095dd77d94affa910569eb1840992887dcd9bc0e7145d0e}             # wordpress:cli
export DB_IMAGE=${DB_IMAGE:-mariadb@sha256:2b25eed044d8a905fc485627cd479a424b44561ae5f5a39b63cc3e89edbb20d8}                       # 11.8
export DOCKER="$docker"

pid=""
container=""
stack=""
stop() {
  if [ -n "$pid" ]; then kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; pid=""; fi
  if [ -n "$container" ]; then $docker rm -f -v "$container" >/dev/null 2>&1 || true; container=""; fi
  if [ -n "$stack" ]; then "$stack" down || true; stack=""; fi
}
trap stop EXIT

# Is the service we started still running? A process, a container, or a Docker stack.
alive() {
  if [ -n "$container" ]; then [ "$($docker inspect -f '{{.State.Running}}' "$container" 2>/dev/null)" = "true" ]; return; fi
  if [ -n "$pid" ]; then kill -0 "$pid" 2>/dev/null; return; fi
  return 0
}
# Starts a container on the host network, detached.
run_container() { # name, docker run arguments...
  container="$1"; shift
  $docker rm -f -v "$container" >/dev/null 2>&1 || true
  $docker run -d --name "$container" --network host "$@" >/dev/null
}

# Waits until our own process answers HTTP at the url. Any HTTP status counts,
# but the process must still be alive: if it died (say, the port was taken by
# another server), the answer would come from the wrong server.
wait_for() { # url, seconds
  for _ in $(seq 1 "$2"); do
    alive || { echo "the service exited; see its log" >&2; return 1; }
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
  rm -f "$out/$name.json" "$out/$name.md"
  port=$(case "$name" in upload-server) echo 3124;; nextjs-image) echo 3123;; thumbor) echo 8888;;
    imgproxy) echo 8090;; imagor) echo 8091;; imaginary) echo 9001;; imageproxy) echo 8092;;
    ghost) echo 2368;; directus) echo 8055;; wordpress) echo 8081;; *) echo 0;; esac)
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
    imgproxy)
      run_container pp-imgproxy -e IMGPROXY_BIND=127.0.0.1:8090 -e IMGPROXY_ALLOW_LOOPBACK_SOURCE_ADDRESSES=true "$IMGPROXY_IMAGE"
      wait_for "http://127.0.0.1:8090/health" 60 && started=1
      ;;
    imagor)
      run_container pp-imagor -e PORT=8091 -e IMAGOR_UNSAFE=1 "$IMAGOR_IMAGE"
      wait_for "http://127.0.0.1:8091/" 60 && started=1
      ;;
    imaginary)
      run_container pp-imaginary -e PORT=9001 "$IMAGINARY_IMAGE" -enable-url-source
      wait_for "http://127.0.0.1:9001/health" 60 && started=1
      ;;
    imageproxy)
      run_container pp-imageproxy "$IMAGEPROXY_IMAGE" -addr 127.0.0.1:8092
      wait_for "http://127.0.0.1:8092/" 60 && started=1
      ;;
    ghost)
      run_container pp-ghost -e NODE_ENV=development -e url=http://127.0.0.1:2368 \
        -e server__host=127.0.0.1 -e server__port=2368 -e database__client=sqlite3 \
        -e database__connection__filename=/var/lib/ghost/content/data/ghost.db \
        -e security__staffDeviceVerification=false "$GHOST_IMAGE"
      if wait_for "http://127.0.0.1:2368/ghost/api/admin/site/" 120; then
        # Any answer means it is listening; the API answers 200 once Ghost has finished starting.
        for _ in $(seq 1 90); do [ "$(curl -s -o /dev/null -w "%{http_code}" http://127.0.0.1:2368/ghost/api/admin/site/)" = "200" ] && break; sleep 1; done
        GHOST_ADMIN_API_KEY=$(cd "$dir" && node setup.mjs) && export GHOST_ADMIN_API_KEY && started=1
      fi
      ;;
    directus)
      run_container pp-directus -e SECRET=pp-local-test-secret-not-for-production-0123456789 \
        -e ADMIN_EMAIL=admin@example.com -e ADMIN_PASSWORD=pp-local-test-password -e ADMIN_TOKEN=pp-local-test-token \
        -e DB_CLIENT=sqlite3 -e DB_FILENAME=/directus/database/database.sqlite \
        -e HOST=127.0.0.1 -e PORT=8055 -e PUBLIC_URL=http://127.0.0.1:8055 "$DIRECTUS_IMAGE"
      if wait_for "http://127.0.0.1:8055/server/ping" 120; then
        for _ in $(seq 1 90); do [ "$(curl -s -o /dev/null -w "%{http_code}" http://127.0.0.1:8055/server/ping)" = "200" ] && break; sleep 1; done
        started=1
      fi
      ;;
    wordpress)
      stack="$dir/stack.sh"
      "$stack" up >"$log" 2>&1 && wait_for "http://127.0.0.1:8081/wp-login.php" 30 && started=1
      ;;
    *) echo "unknown example $name" >&2; exit 2 ;;
  esac
  if [ $started -ne 1 ]; then
    if [ -n "$container" ]; then $docker logs "$container" >>"$log" 2>&1 || true; fi
    echo "$name: the service did not start; last lines of its log:" >&2
    tail -20 "$log" >&2 || true
    { echo "### $name"; echo "The service did not start."; echo; } >>"$summary"
    stop; status=1; continue
  fi

  (cd "$dir" && node "$cli" fixtures fixtures >/dev/null)
  echo "::group::$name"
  set +e
  if [ "${UPDATE:-}" = "1" ]; then
    # --update-baseline refuses to record a run where any case errored, so a
    # broken service (every case an error) never becomes the expected result.
    (cd "$dir" && node "$cli" test --no-color --baseline provenancepath.baseline.json --update-baseline)
    code=$?
  else
    # --strict-baseline fails on any difference: a regression, a fixed case, a
    # case that ends with another verdict, or a case added or missing.
    (cd "$dir" && node "$cli" test --no-color --baseline provenancepath.baseline.json --strict-baseline \
      --report "json=$out/$name.json" --report "markdown=$out/$name.md")
    code=$?
  fi
  set -e
  echo "::endgroup::"
  if [ -n "$container" ]; then $docker logs "$container" >"$log" 2>&1 || true; fi
  stop

  [ "${UPDATE:-}" = "1" ] && { [ $code -eq 0 ] || status=1; continue; }
  if [ ! -f "$out/$name.json" ]; then
    echo "$name: the test run wrote no report (exit $code)" >&2
    status=1; continue
  fi
  [ -f "$out/$name.md" ] && { echo "### $name"; cat "$out/$name.md"; echo; } >>"$summary"
  if [ $code -eq 0 ]; then
    echo "$name: matches the baseline"
  else
    counts=$(node -e 'const b=require(process.argv[1]).baseline ?? {}; const n=(k)=>b[k]?.length ?? 0; console.log(`${n("regressions")} regressed, ${n("fixed")} fixed, ${n("changed")} ended with another verdict, ${n("added")} new, ${n("missing")} missing`)' "$out/$name.json" 2>/dev/null || echo "unknown differences")
    echo "$name: results differ from the baseline (exit $code): $counts. If the change is intended, run with UPDATE=1 and update the example's README." >&2
    status=1
  fi
done
exit $status
