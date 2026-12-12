#!/usr/bin/env bash
# Pack every package the way `pnpm publish` would, install the tarballs into an
# empty project with npm, and use the installed command the way a new user
# would. Catches a missing file, a workspace-only import or a broken bin before
# anything reaches the registry. Needs a built checkout (pnpm build).
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
mkdir "$work/tarballs" "$work/app"

cd "$root"
pnpm -r --filter './packages/*' pack --pack-destination "$work/tarballs" >/dev/null
ls "$work/tarballs"
for t in "$work/tarballs"/*.tgz; do
  # Read whole listings first: grep -q stops early, which pipefail would count as a failure.
  manifest="$(tar -xzOf "$t" package/package.json)"
  files="$(tar -tzf "$t")"
  if grep -q '"workspace:' <<<"$manifest"; then echo "workspace: dependency left in $(basename "$t")"; exit 1; fi
  grep -qx 'package/LICENSE' <<<"$files" || { echo "no LICENSE in $(basename "$t")"; exit 1; }
  grep -qx 'package/README.md' <<<"$files" || { echo "no README.md in $(basename "$t")"; exit 1; }
  if grep -Eq '(^|/)test/|\.tsbuildinfo$' <<<"$files"; then echo "test files or build info in $(basename "$t")"; exit 1; fi
done

cd "$work/app"
npm init -y >/dev/null
npm install --no-audit --no-fund "$work"/tarballs/*.tgz >/dev/null
pp=(npx --no-install provenancepath)

want="$(node -p 'require(process.argv[1]).version' "$root/packages/provenancepath/package.json")"
got="$("${pp[@]}" --version)"
[ "$got" = "$want" ] || { echo "--version says $got, expected $want"; exit 1; }

"${pp[@]}" fixtures fixtures >/dev/null
"${pp[@]}" inspect fixtures/jpeg/captured.jpg >/dev/null
"${pp[@]}" diff fixtures/jpeg/captured.jpg fixtures/jpeg/stripped.jpg >/dev/null || true

# The re-sign example: resize with sharp, re-sign with the original as parent. Every check passes.
cp "$root/examples/resign/provenancepath.yml" .
"${pp[@]}" test --report json=report/report.json --report junit=report/junit.xml --report html=report/report.html >/dev/null
for f in report.json junit.xml report.html; do test -s "report/$f" || { echo "report/$f missing"; exit 1; }; done
node -e 'const r=require("./report/report.json"); console.log(`installed ${r.tool.name} ${r.tool.version}: ${r.summary.total} cases, ${r.summary.passed} passed`); if (r.summary.failed || r.summary.errored || r.tool.version !== process.argv[1]) process.exit(1)' "$want"

# The library packages import on their own too.
node --input-type=module -e 'import("@provenancepath/core").then(m => { if (typeof m.diagnose !== "function") process.exit(1) })'
node --input-type=module -e 'import("@provenancepath/forensics").then(m => { if (typeof m.inspect !== "function") process.exit(1) })'
echo "pack and install: ok"
