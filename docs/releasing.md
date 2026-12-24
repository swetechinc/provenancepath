# Releasing

Every package in `packages/` is published together, at the same version. Nothing is published from a pull request: only pushing a version tag starts [the release workflow](../.github/workflows/release.yml).

## One-time setup (a maintainer)

1. An npm account with two-factor authentication, and an npm organization named `provenancepath`, so the `@provenancepath/*` names can be published. The unscoped `provenancepath` package is published by the same account.
2. An npm access token that can publish without a one-time password (a granular token with read and write access and "bypass 2FA" allowed, or an automation token). Its scope must cover the `@provenancepath` organization **and** the unscoped `provenancepath` package. A granular token can only name packages that already exist, so for the very first publish give it access to all of the account's packages, then narrow it once `provenancepath` exists.
3. In the repository settings, create the environment `npm`:
   - save the token there as the **environment** secret `NPM_TOKEN` (not a repository secret, so no other workflow can read it);
   - under deployment branches and tags, allow only tags matching `v*`;
   - optionally, add required reviewers, so every publish waits for an approval.
4. Add a tag ruleset for `v*` that only maintainers can bypass, so nobody else can push a release tag.

### Switch to trusted publishing (no stored token)

Once the packages exist, npm's trusted publishing replaces the token: npm checks that the publish comes from this repository's release workflow and environment, with a short-lived OIDC credential, and adds provenance by itself. The publish job already runs on Node 24 (npm 11.5.1 or later) with `id-token: write`, so only npm needs setting up:

1. For **each of the ten packages** on npmjs.com (`provenancepath` and every `@provenancepath/*`), open **Settings → Trusted Publisher → GitHub Actions** and enter: organization `swetechinc`, repository `provenancepath`, workflow filename `release.yml`, environment `npm`.
2. Publish the next version. npm uses trusted publishing first and the token only for a package with no trusted publisher, so a package you missed still publishes. The run's log shows which one was used.
   `@provenancepath/badge` is new after 0.1.0: npm sets up a trusted publisher only for a package that exists, so its first release goes out with the token, and its trusted publisher is added after that.
3. Then delete the `NPM_TOKEN` secret from the `npm` environment, revoke the token on npmjs.com, and on each package choose **Settings → Publishing access → Require two-factor authentication and disallow tokens**.

A new trusted publisher that has not published within two days expires on npm's side, so set it up shortly before a release.

## Each release

1. Set the version in every `packages/*/package.json` (they must all match) and add a section to [CHANGELOG.md](../CHANGELOG.md). Merge that through a pull request; CI packs and installs every package (`scripts/pack-smoke.sh`).
2. Tag the merge commit and push the tag:

   ```sh
   git tag v0.2.0 <merge commit>
   git push origin v0.2.0
   ```

3. The release workflow runs in two jobs. The first, with no secrets, checks that the tag matches every package version, builds from clean, runs the tests and the pack-and-install check, and packs the tarballs. The second, in the `npm` environment, publishes exactly those tarballs with npm provenance and `--ignore-scripts`, dependencies first. If it fails halfway, re-run it: versions already published are skipped. If the first job fails, nothing was published: fix the cause in a pull request, then move the tag to the new merge commit (`git push --delete origin v0.2.0`, then tag and push again; a tag ruleset may need a maintainer's bypass for the delete).

   A version with a hyphen (`0.1.0-rc.2`) goes to the `next` dist-tag, a plain version (`0.1.0`) to `latest`. A stable release leaves `next` on the last release candidate, so `npx provenancepath@next` gets an older version until the next candidate. To point it at the stable release too, run this once with an npm login that has two-factor authentication (trusted publishing can only publish, not move tags):

   ```sh
   v=0.2.0
   for p in provenancepath @provenancepath/core @provenancepath/forensics @provenancepath/softbinding @provenancepath/verifier-c2pa @provenancepath/fixtures @provenancepath/runner @provenancepath/reporters @provenancepath/cli; do
     npm dist-tag add "$p@$v" next
   done
   ```
4. Create a GitHub release for the tag with the changelog section as its notes. Mark a release candidate as a pre-release. The GitHub Action is then usable as `swetechinc/provenancepath@v0.2.0`.

A published version can't be replaced. If something is wrong, deprecate it (`npm deprecate`) and publish the next version.

The GitHub Action needs no step of its own. It downloads the packages at its commit's version from npm and uses their compiled files only when their source is the same as the commit's (`scripts/action-prebuilt.mjs`). Until the publish finishes, and at any commit after it that changes a package, it builds from source, which gives the same result a few seconds later.
