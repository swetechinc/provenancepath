# Imaginary

Tests what [Imaginary](https://github.com/h2non/imaginary), an HTTP image service built on libvips, does to Content Credentials.

```sh
docker run -d --name pp-imaginary --network host -e PORT=9001 h2non/imaginary -enable-url-source
npx provenancepath fixtures fixtures
npx provenancepath test
```

`-enable-url-source` lets Imaginary fetch the test file by URL. The `h2non/imaginary` image on Docker Hub is version 1.2.4, from 2020; it answers 406 to AVIF, so the config leaves AVIF inputs out.

| Pipeline | URL |
|---|---|
| `imaginary-resize` | `/resize?width=256&url=…` |
| `imaginary-resize-keep-metadata` | the same with `stripmeta=false` |
| `imaginary-convert-webp` | `/convert?type=webp&url=…` |

## What we found (Imaginary 1.2.4, December 2026)

Of 81 cases (27 JPEG, PNG and WebP inputs in each of 3 pipelines), 27 passed and 54 failed.

| Pipeline | Credential | AI label |
|---|---|---|
| Resize | removed from all 18 signed inputs | lost |
| Resize with `stripmeta=false` | removed from all 18, the same as the default | lost |
| Convert to WebP | removed from all 18 | lost |

Imaginary has no way to return the source as is, so every image it serves has lost its credential. Serve originals from storage, and sign resized images with the original as their parent; see [examples/resign](../resign/provenancepath.yml).

## Checked in CI

`provenancepath.baseline.json` records what this service did to each case. The [Service examples workflow](../../.github/workflows/services.yml) starts it with Docker, from an image pinned by digest in [scripts/service-examples.sh](../../scripts/service-examples.sh), and fails on any difference. To run it yourself after `pnpm install && pnpm build` at the repo root:

```sh
scripts/service-examples.sh imaginary            # from the repo root
UPDATE=1 scripts/service-examples.sh imaginary   # record new results
```
