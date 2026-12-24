# Cloudflare Images

Tests what [Cloudflare Images](https://developers.cloudflare.com/images/) resizing does to Content Credentials, on Cloudflare's own servers.

You need a Cloudflare account. The free plan is enough. The default settings can be tested on the `workers.dev` address that comes with the account; [the setting that keeps credentials](#with-preserve-content-credentials-on) needs a domain on it.

```sh
npx provenancepath fixtures fixtures --formats jpeg,png,webp
node prepare.mjs                  # copies the images, and nothing else, to ./public
npx wrangler login
npx wrangler deploy               # prints the address
export CF_IMAGES_URL=https://provenancepath-image-test.<your-subdomain>.workers.dev
npx provenancepath test
npx wrangler delete               # when you are done
```

`wrangler deploy` creates one Worker, `provenancepath-image-test`. It has no code. It serves the test images as static files at a public address, and `wrangler.jsonc` turns on Cloudflare's `/cdn-cgi/image/` resizing for them and for nothing else. The images are synthetic and signed by a test certificate.

Fixtures are signed again each time they are made, so run `prepare.mjs` and deploy again whenever you make new ones. `fetch.mjs` finds each image on the Worker by its SHA-256.

A run sends 162 images through Cloudflare's resizing. The free plan includes 5,000 unique transformations a month, and answers with an error (9422), not a charge, after that. On a paid Images plan, more than the included number is billed.

| Pipeline | What it asks for |
|---|---|
| `cloudflare-original` | the file as uploaded, with no resizing |
| `cloudflare-resize` | `width=120`, a thumbnail |
| `cloudflare-resize-webp` | the thumbnail as WebP |
| `cloudflare-resize-avif` | the thumbnail as AVIF |
| `cloudflare-no-op` | `width=2000`, wider than the image, so there is nothing to resize |
| `cloudflare-no-op-auto` | the same with `format=auto`, which picks the format from the browser's `Accept` header |
| `cloudflare-resize-keep-metadata` | the thumbnail with `metadata=keep` |

Each request sends Chrome's `Accept` header (`CF_IMAGES_ACCEPT` changes it). AVIF inputs are left out: Cloudflare documents them as Enterprise only.

`wrangler dev` runs the same configuration on your machine, which is handy for checking the setup. It resizes with a local stand-in, so its results say nothing about Cloudflare.

## What we found (Cloudflare Images, December 24, 2026)

**By default, every resized or converted image loses its credential. With Preserve Content Credentials on, every one keeps it, re-signed by Cloudflare.** Both were measured on the free plan.

### With the default settings

Of 189 cases (27 JPEG, PNG and WebP inputs in each of 7 pipelines), 88 passed and 101 failed. A second run right after gave the same result for every case.

| Pipeline | Credential | AI label |
|---|---|---|
| Original | kept, byte-identical, in all 18 signed inputs | kept |
| Resize, also as WebP or AVIF | removed from all 18 | lost |
| Resize with `metadata=keep` | removed from all 18, the same as without it | lost |
| Nothing to resize | kept, byte-identical, in the 12 signed JPEG and PNG inputs; removed from the 6 WebP inputs, which come back as JPEG | kept for JPEG and PNG, lost for WebP |
| Nothing to resize, `format=auto` | removed from all 18: every image is converted | lost |

The failures where the credential is kept are the inputs signed by an untrusted signer, which stay untrusted. No credential was kept but made invalid: an image that Cloudflare changes comes out unlabeled.

- **The output format follows the browser.** For a client whose `Accept` header does not name WebP or AVIF, `format=webp` and `format=avif` returned a JPEG.
- **A WebP image that needs no resizing** comes back untouched only when the URL also says `format=webp`. Without a format it was converted to JPEG, even for Chrome. We checked this on one image.

### With Preserve Content Credentials on

[The setting](https://developers.cloudflare.com/images/optimization/preserve-content-credentials/) is per domain: in the Cloudflare dashboard, **Images > Transformations**, pick the domain, enable transformations, and turn it on. We ran the same 189 cases on a domain with it on: 136 passed and 53 failed, twice with the same result. Just before the switch, the same address still removed the credential from the three images we tried.

| Pipeline | Credential | AI label |
|---|---|---|
| Original | kept, byte-identical | kept |
| Resize, also as WebP or AVIF, with or without `metadata=keep` | re-signed in all 18 signed inputs | kept, but only in the history |
| Nothing to resize | JPEG and PNG byte-identical; WebP comes back as JPEG, re-signed | the same |
| Nothing to resize, `format=auto` | re-signed in all 18 | kept, but only in the history |

Cloudflare gives each new image its own manifest, with the actions it took (`c2pa.resized`, `c2pa.transcoded`) and an unchanged copy of the source's manifest as the parent. That is the right way to do it, with five things to know:

- **Viewers may not recognize the signer.** The signature is valid, but its certificate, issued to Cloudflare, Inc., was not on the C2PA trust list or the Content Authenticity Initiative's interim lists that day. A viewer that goes by those lists shows an unknown signer.
- **The AI label moves into the history.** The new manifest says `algorithmicallyEnhanced`; "AI-generated" is only in the parent's manifest. A viewer that reads only the newest manifest misses it, and a camera photo reads as `algorithmicallyEnhanced` too. That is why the 9 camera-photo inputs in each re-signed pipeline fail `disclosureKept`.
- **A tampered image gets a valid signature.** Cloudflare also re-signs an image whose credential no longer matched it. It records the mismatch in the parent's entry, so a viewer has to check the history to see it.
- **Small images get big.** The source's whole manifest travels along. Our 120 px JPEG thumbnail of an AI-generated image went from about 2 KB to 122 KB, and to 949 KB from the WebP source, whose manifest is larger. How much it adds depends on the source's manifest.
- **`metadata=none` still removes it**, and an image that arrives unsigned stays unsigned. We checked `metadata=none` on three images.

### What to do

Turn the setting on where labels matter, and check thumbnail sizes after. Without it, link to the original, or sign what you resize, with the original as its parent; see [examples/resign](../resign/provenancepath.yml).

For these measurements the Worker had a few lines of code that served the same images from GitHub, instead of the static files above. The resizing settings were the same.

## Test it with the setting on

Turn the setting on for a domain in the same account, then give the Worker an address there before you deploy, in `wrangler.jsonc`:

```jsonc
"routes": [{ "pattern": "image-test.example.com", "custom_domain": true }]
```

Set `CF_IMAGES_URL` to that address and compare with `preserve-on.baseline.json`. Use an address that never served these images with the setting off, since Cloudflare caches resized images.

## Not checked in CI

The other examples start their service on the CI machine, from a pinned version. Cloudflare's runs only on Cloudflare, has no version to pin, and needs an account, so `provenancepath.baseline.json` (default settings) and `preserve-on.baseline.json` (the setting on) are recorded by hand, on the date above. To check it again, deploy and run:

```sh
npx provenancepath test --baseline provenancepath.baseline.json --strict-baseline
```
