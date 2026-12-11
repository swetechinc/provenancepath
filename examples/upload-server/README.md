# Upload server

A small upload endpoint of the kind many sites have: it takes a multipart upload and
stores the image as is, resized, or resized with sharp's `keepMetadata()`.

```sh
npm ci && npm start                     # http://127.0.0.1:3124
npx provenancepath fixtures fixtures
npx provenancepath test
```

## What we found (sharp 0.35, December 2026)

- `/upload/original` keeps the credential, as expected.
- `/upload/resize` drops it, which is sharp's default.
- `/upload/keep-meta` drops it too. `keepMetadata()` keeps EXIF, ICC and XMP, but not
  the C2PA manifest store, so "keep metadata" is not enough to keep a credential.

PNG inputs that sharp re-encodes with the same settings that made them can come out
with byte-identical image data. ProvenancePath then reports
`stripped-container-only`, since it cannot tell such a re-encode from a metadata-only
rewrite.

## Checked in CI

`provenancepath.baseline.json` records what this service did to each case. The
[Service examples workflow](../../.github/workflows/services.yml) starts the service on every
pull request and fails if the results change in either direction, or a recorded case no
longer runs. To run it yourself, build the CLI at the repo root (`pnpm install && pnpm build`)
and install this example's dependencies as above, then:

```sh
scripts/service-examples.sh upload-server            # from the repo root
UPDATE=1 scripts/service-examples.sh upload-server   # record new results
```
