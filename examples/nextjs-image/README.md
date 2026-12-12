# Next.js Image

Tests what `next/image` (the `/_next/image` optimizer) does to Content Credentials.
ProvenancePath serves each input from a short-lived local address (`serveInput: true`),
asks the optimizer for it the way a browser would, and checks what comes back.

```sh
npm ci && npm run build && npm start   # Next.js on http://127.0.0.1:3123
npx provenancepath fixtures fixtures
npx provenancepath test
```

`next.config.mjs` allows remote images from `127.0.0.1` under `/provenancepath/**`,
which is where ProvenancePath serves the inputs. `dangerouslyAllowLocalIP` is only
there so the optimizer will fetch from your own machine during the test.

## What we found (Next.js 16.5.1, December 2026)

Every input that arrived signed lost its credential (72 of 108 cases, including the
ones signed by an untrusted signer): JPEG, PNG,
WebP and AVIF inputs, with AVIF, WebP and `*/*` Accept headers. The other 36 cases are
inputs with no intact credential to keep (unsigned, stripped or tampered). Every output was re-encoded without the credential, and AI-generated
inputs lost their label. With `Accept: */*`, WebP and AVIF inputs also came back as JPEG.
The same happened to real signed images from Bing Image Creator and ChatGPT.

If your site serves AI-generated or camera-signed images through `next/image`, the
credential does not reach your visitors. Serve the original for those images
(`unoptimized` on the `<Image>`), or sign the optimized output with the original as
its parent ingredient.

## Checked in CI

`provenancepath.baseline.json` records what this service did to each case. The
[Service examples workflow](../../.github/workflows/services.yml) starts the service on every
pull request and fails on any difference: a case that fails or passes where it did not, ends
with another verdict or cause, is new, or no longer runs. To run it yourself, build the CLI at the repo root (`pnpm install && pnpm build`)
and install this example's dependencies as above, then:

```sh
scripts/service-examples.sh nextjs-image            # from the repo root
UPDATE=1 scripts/service-examples.sh nextjs-image   # record new results
```
