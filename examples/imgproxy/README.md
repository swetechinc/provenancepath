# imgproxy

Tests what the open-source [imgproxy](https://github.com/imgproxy/imgproxy) image server does to Content Credentials.

```sh
docker run -d --name pp-imgproxy --network host \
  -e IMGPROXY_BIND=127.0.0.1:8090 -e IMGPROXY_ALLOW_LOOPBACK_SOURCE_ADDRESSES=true \
  darthsim/imgproxy:latest
npx provenancepath fixtures fixtures
npx provenancepath test
```

With no key and salt set, imgproxy accepts unsigned (`/insecure/`) URLs, so the test can ask for any image, and `IMGPROXY_ALLOW_LOOPBACK_SOURCE_ADDRESSES` lets it fetch the test file from 127.0.0.1. Don't run it like this on a public server.

| Pipeline | URL |
|---|---|
| `imgproxy-resize` | `/insecure/rs:fit:256:0/plain/…`, a thumbnail |
| `imgproxy-no-op` | `/insecure/plain/…`, no change asked for |
| `imgproxy-resize-keep-metadata` | the thumbnail with `sm:0` (`strip_metadata: false`) |
| `imgproxy-no-op-keep-metadata` | no change, with `sm:0` |
| `imgproxy-skip-processing` | `skp:jpg:png:webp:avif`, which serves the source as is when the output format matches |

## What we found (imgproxy 4.0.27, December 2026)

Of 180 cases (36 JPEG, PNG, WebP and AVIF inputs in each of 5 pipelines), 80 passed and 100 failed.

| Pipeline | Credential | AI label |
|---|---|---|
| Resize | removed from all 24 signed inputs | lost |
| No change asked for | removed from all 24: imgproxy re-encodes every image; 6 PNG and lossless WebP inputs come back with every pixel identical (`stripped-lossless`) | lost |
| Resize or no change, with `strip_metadata` off | removed from all 24, the same as with it on | lost |
| `skip_processing` | kept, byte-identical, in all 24 | kept |

The failures in the kept pipeline are the inputs signed by an untrusted signer, which stay untrusted, and the inputs that had no intact credential to begin with.

**What to do:** turning off metadata stripping does not help. To serve the original with its credential, use `skip_processing` (per URL with `skp:`, or for whole formats with `IMGPROXY_SKIP_PROCESSING_FORMATS`) or link to the original. A resized image needs a new manifest that names the original as its parent; see [examples/resign](../resign/provenancepath.yml).

## Checked in CI

`provenancepath.baseline.json` records what this service did to each case. The [Service examples workflow](../../.github/workflows/services.yml) starts it with Docker, from an image pinned by digest in [scripts/service-examples.sh](../../scripts/service-examples.sh), and fails on any difference. To run it yourself after `pnpm install && pnpm build` at the repo root:

```sh
scripts/service-examples.sh imgproxy            # from the repo root
UPDATE=1 scripts/service-examples.sh imgproxy   # record new results
```
