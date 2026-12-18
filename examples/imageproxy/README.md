# imageproxy

Tests what [imageproxy](https://github.com/willnorris/imageproxy), a caching image proxy written in Go, does to Content Credentials.

```sh
docker run -d --name pp-imageproxy --network host willnorris/imageproxy -addr 127.0.0.1:8092
npx provenancepath fixtures fixtures
npx provenancepath test
```

imageproxy takes the image address as the rest of the path, not URL-encoded, so the config uses `{input_url_raw}`. The `willnorris/imageproxy` image on Docker Hub was built in September 2021; newer builds are published on GitHub's registry.

| Pipeline | URL |
|---|---|
| `imageproxy-resize` | `/256x/…`, a thumbnail |
| `imageproxy-no-op` | `/x/…`, no change asked for |

## What we found (imageproxy, Docker Hub image of September 2021, December 2026)

Of 72 cases (36 JPEG, PNG, WebP and AVIF inputs in each of 2 pipelines), 49 passed and 23 failed.

| Pipeline | Credential | AI label |
|---|---|---|
| Resize | removed from 18 of 24 signed inputs. The other 6 are 160 px wide already: imageproxy does not enlarge, so it sends them as they came, credential and all | lost where removed |
| No change asked for | kept, byte-identical, in all 24 | kept |

Of the image servers measured here, imageproxy is the only one that passes an image through untouched when there is nothing to do. A real resize still drops the credential.

## Checked in CI

`provenancepath.baseline.json` records what this service did to each case. The [Service examples workflow](../../.github/workflows/services.yml) starts it with Docker, from an image pinned by digest in [scripts/service-examples.sh](../../scripts/service-examples.sh), and fails on any difference. To run it yourself after `pnpm install && pnpm build` at the repo root:

```sh
scripts/service-examples.sh imageproxy            # from the repo root
UPDATE=1 scripts/service-examples.sh imageproxy   # record new results
```
