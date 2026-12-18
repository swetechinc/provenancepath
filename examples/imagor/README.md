# imagor

Tests what [imagor](https://github.com/cshum/imagor), a Thumbor-compatible image server built on libvips, does to Content Credentials.

```sh
docker run -d --name pp-imagor --network host -e PORT=8091 -e IMAGOR_UNSAFE=1 shumc/imagor
npx provenancepath fixtures fixtures
npx provenancepath test
```

`IMAGOR_UNSAFE=1` turns on unsigned URLs so the test can ask for any image. Don't use it on a public server.

| Pipeline | URL |
|---|---|
| `imagor-resize` | `/unsafe/256x0/…`, a thumbnail |
| `imagor-no-op` | `/unsafe/…`, no change asked for |
| `imagor-raw` | `/unsafe/filters:raw()/…`, which returns the source unprocessed |

## What we found (imagor 1.10.8, December 2026)

Of 108 cases (36 JPEG, PNG, WebP and AVIF inputs in each of 3 pipelines), 56 passed and 52 failed.

| Pipeline | Credential | AI label |
|---|---|---|
| Resize | removed from all 24 signed inputs | lost |
| No change asked for | removed from all 24: imagor re-encodes anyway; 6 PNG inputs come back with every pixel identical and only the manifest removed (`stripped-container-only`) | lost |
| `filters:raw()` | kept, byte-identical, in all 24 | kept |

**What to do:** serve originals with `filters:raw()` or link to the original. A resized image needs a new manifest; see [examples/resign](../resign/provenancepath.yml).

## Checked in CI

`provenancepath.baseline.json` records what this service did to each case. The [Service examples workflow](../../.github/workflows/services.yml) starts it with Docker, from an image pinned by digest in [scripts/service-examples.sh](../../scripts/service-examples.sh), and fails on any difference. To run it yourself after `pnpm install && pnpm build` at the repo root:

```sh
scripts/service-examples.sh imagor            # from the repo root
UPDATE=1 scripts/service-examples.sh imagor   # record new results
```
