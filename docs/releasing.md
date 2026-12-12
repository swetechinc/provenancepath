# Releasing

Every package in `packages/` is published together, at the same version. Nothing is published from a pull request: only pushing a version tag starts [the release workflow](../.github/workflows/release.yml).

## One-time setup (a maintainer)

1. An npm account with two-factor authentication, and an npm organization named `provenancepath`, so the `@provenancepath/*` names can be published. The unscoped `provenancepath` package is published by the same account.
2. An npm access token that can publish to that organization (a granular token limited to the `@provenancepath` scope and the `provenancepath` package), saved as the repository secret `NPM_TOKEN`. npm's trusted publishing (OIDC) can replace the token once the packages exist.
3. Optionally, required reviewers on the `npm` environment in the repository settings, so every publish waits for an approval.

## Each release

1. Set the version in every `packages/*/package.json` (they must all match) and add a section to [CHANGELOG.md](../CHANGELOG.md). Merge that through a pull request; CI packs and installs every package (`scripts/pack-smoke.sh`).
2. Tag the merge commit and push the tag:

   ```sh
   git tag v0.1.0-rc.1 <merge commit>
   git push origin v0.1.0-rc.1
   ```

3. The release workflow checks that the tag matches every package version, builds from clean, runs the tests and the pack-and-install check, and publishes with npm provenance. A version with a hyphen (`0.1.0-rc.1`) goes to the `next` dist-tag; a plain version goes to `latest`.
4. Create a GitHub release for the tag with the changelog section as its notes. The GitHub Action is then usable as `swetechinc/provenancepath@v0.1.0-rc.1`.

A published version can't be replaced. If something is wrong, deprecate it (`npm deprecate`) and publish the next version.
