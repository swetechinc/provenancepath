#!/usr/bin/env bash
# Pack every package the way `pnpm publish` would, install the tarballs into an
# empty project with npm, and use the installed command the way a new user
# would. Catches a missing file, a workspace-only import or a broken bin before
# anything reaches the registry. Needs a built checkout (pnpm build).
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
mkdir "$work/tarballs"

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

# Install a package the way a user would: only that tarball, with npm resolving
# its @provenancepath/* dependencies to the other local tarballs (as the
# registry would) through overrides. Anything a package forgets to declare fails here.
install_only() { # <dir> <package name>
  mkdir -p "$1"
  node - "$1" "$2" "$work/tarballs" <<'JS'
const { readdirSync, writeFileSync } = require("node:fs");
const { join } = require("node:path");
const [dir, want, tarballs] = process.argv.slice(2);
const files = {};
for (const f of readdirSync(tarballs)) {
  files[f] = `file:${join(tarballs, f)}`;
}
const nameOf = (f) => {
  // pnpm names scoped tarballs provenancepath-<pkg>-<version>.tgz and the wrapper provenancepath-<version>.tgz
  const m = /^provenancepath-(?:([a-z][a-z0-9-]*?)-)?(\d[^]*)\.tgz$/.exec(f);
  if (!m) throw new Error(`unexpected tarball ${f}`);
  return m[1] ? `@provenancepath/${m[1]}` : "provenancepath";
};
const byName = Object.fromEntries(Object.keys(files).map((f) => [nameOf(f), files[f]]));
if (!byName[want]) throw new Error(`no tarball for ${want}`);
const overrides = Object.fromEntries(Object.entries(byName).filter(([n]) => n !== want));
writeFileSync(join(dir, "package.json"), JSON.stringify({ name: "smoke", private: true, dependencies: { [want]: byName[want] }, overrides }, null, 2));
JS
  (cd "$1" && npm install --no-audit --no-fund >/dev/null)
}

install_only "$work/app" provenancepath
cd "$work/app"
# The command must come from the wrapper package's own bin.js.
[ "$(readlink -f node_modules/.bin/provenancepath)" = "$(readlink -f node_modules/provenancepath/bin.js)" ] \
  || { echo "node_modules/.bin/provenancepath is not the provenancepath package's bin.js"; exit 1; }
pp=(npx --no-install provenancepath)

want="$(node -p 'require(process.argv[1]).version' "$root/packages/provenancepath/package.json")"
got="$("${pp[@]}" --version)"
[ "$got" = "$want" ] || { echo "--version says $got, expected $want"; exit 1; }

"${pp[@]}" fixtures fixtures >/dev/null
"${pp[@]}" inspect fixtures/jpeg/captured.jpg >/dev/null
"${pp[@]}" diff fixtures/jpeg/captured.jpg fixtures/jpeg/stripped.jpg >/dev/null || true

# Soft bindings: index a signed file by its fingerprint, then find its manifest again from the file alone.
"${pp[@]}" fixtures sb --formats png --cases soft-binding >/dev/null
"${pp[@]}" index sb-index sb/png/soft-binding.png --trust sb/trust/anchors.pem >/dev/null
"${pp[@]}" fingerprint sb/png/soft-binding.png --json | node -e 'let s="";process.stdin.on("data",d=>s+=d).on("end",()=>{const [r]=JSON.parse(s); if (r.codes.length !== 3) process.exit(1)})'
"${pp[@]}" lookup sb/png/soft-binding.png --index sb-index --trust sb/trust/anchors.pem | grep -q "binding    matches this exact file" \
  || { echo "lookup did not find the soft-binding fixture's manifest"; exit 1; }

# The re-sign example: resize with sharp, re-sign with the original as parent. Every check passes.
cp "$root/examples/resign/provenancepath.yml" .
"${pp[@]}" test --report json=report/report.json --report junit=report/junit.xml --report html=report/report.html >/dev/null
for f in report.json junit.xml report.html; do test -s "report/$f" || { echo "report/$f missing"; exit 1; }; done
node -e 'const r=require("./report/report.json"); console.log(`installed ${r.tool.name} ${r.tool.version}: ${r.summary.total} cases, ${r.summary.passed} passed`); if (r.summary.failed || r.summary.errored || r.tool.version !== process.argv[1]) process.exit(1)' "$want"

# The library packages install and import on their own too.
install_only "$work/lib" @provenancepath/forensics
(cd "$work/lib" && node --input-type=module -e 'const m = await import("@provenancepath/forensics"); if (typeof m.inspect !== "function") process.exit(1)')
install_only "$work/sb" @provenancepath/softbinding
(cd "$work/sb" && node --input-type=module -e 'const m = await import("@provenancepath/softbinding"); const fp = await m.fingerprint(new Uint8Array(4096).fill(7)); if (fp.codes.length !== 2) process.exit(1)')
install_only "$work/core" @provenancepath/core
(cd "$work/core" && node --input-type=module -e 'const m = await import("@provenancepath/core"); if (typeof m.diagnose !== "function") process.exit(1)')
# The badge: the summary subpath needs no React; the components render with the React that npm installs as its peer.
install_only "$work/badge" @provenancepath/badge
(cd "$work/badge" && npm install --no-audit --no-fund "react-dom@$(node -p 'require("react/package.json").version')" >/dev/null && node --input-type=module -e '
const { toSummary, describe } = await import("@provenancepath/badge/summary");
const s = toSummary({ verification: { presence: "none", integrity: "not-applicable", trust: "not-applicable", format: "jpeg", manifestLabels: [], codes: { success: [], informational: [], failure: [] } } });
if (!describe(s).detail.startsWith("No Content Credentials found. This doesn'"'"'t say how it was made.")) process.exit(1);
const { createElement } = await import("react");
const { renderToStaticMarkup } = await import("react-dom/server");
const { CredentialBadge } = await import("@provenancepath/badge");
if (!renderToStaticMarkup(createElement(CredentialBadge, { summary: s })).includes("aria-expanded=\"false\"")) process.exit(1);
' && test -s node_modules/@provenancepath/badge/styles.css)
echo "pack and install: ok"
