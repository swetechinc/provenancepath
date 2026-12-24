# Which image services keep Content Credentials

Measured December 2026 by [ProvenancePath](../README.md), on real running services, with signed JPEG, PNG, WebP and AVIF test images, some labeled AI-generated or AI-edited. Every result but Cloudflare's is re-checked in CI against a pinned version of the service, so this page changes when a service does.

**The short answer: by default, none of them keep a credential on an image they resize or convert.** Eleven services were measured. With its default settings, each one drops the credential, and with it the AI label, from every image it resizes, re-encodes or converts, and turning off their metadata stripping makes no difference. What survives is the original: the file as uploaded, or a pass-through option that serves it untouched. One service has a setting that does better: with Preserve Content Credentials on, Cloudflare Images re-signs what it resizes and keeps the original's credential as its parent.

| Service | Resized or converted | Original or pass-through | Setting that keeps the credential |
|---|---|---|---|
| [Next.js Image](../examples/nextjs-image) 16.5 | ➖ removed, in every format it serves | not measured: the optimizer always re-encodes | `unoptimized` on the image, which serves the file as is |
| [Thumbor](../examples/thumbor) 7.8 | ➖ removed | ➖ removed: it re-encodes even with no change asked for | none |
| [imgproxy](../examples/imgproxy) 4.0 | ➖ removed, even with `strip_metadata` off | ➖ removed with no options | `skip_processing` (`skp:` or `IMGPROXY_SKIP_PROCESSING_FORMATS`) |
| [imagor](../examples/imagor) 1.10 | ➖ removed | ➖ removed with no options | `filters:raw()` |
| [Imaginary](../examples/imaginary) 1.2 | ➖ removed, even with `stripmeta=false` | no way to ask for it | none |
| [imageproxy](../examples/imageproxy) | ➖ removed | ✅ kept with no options, or when already small enough | no options (`/x/`) |
| [WordPress](../examples/wordpress) 7.2 | ➖ removed from `medium`, `thumbnail`, WebP and AVIF copies, even with `image_strip_meta` off or the GD editor | ✅ kept in the upload and the full size | `big_image_size_threshold` off, for uploads over 2560 px |
| [Ghost](../examples/ghost) 6.84 | ➖ removed from every `size/` and `format/` URL | ➖ removed from the image posts embed; ✅ kept in the stored `_o` original | `imageOptimization__resize=false` |
| [Directus](../examples/directus) 12.7 | ➖ removed from every transform | ✅ kept at `/assets/<id>` with no query | none for transforms |
| [Cloudflare Images](../examples/cloudflare-images), December 24, 2026 | ➖ removed, even with `metadata=keep` | ✅ kept for JPEG and PNG when there is nothing to resize; ➖ removed from WebP, and from everything with `format=auto` | Preserve Content Credentials, a switch per domain: every resized image is re-signed with the original as its parent. [Know the limits](../examples/cloudflare-images#with-preserve-content-credentials-on): the signer was not on the C2PA trust list when measured, and the AI label is only in the history |
| [Upload server with sharp](../examples/upload-server) 0.35 | ➖ removed, even with `keepMetadata()` | ✅ kept when stored as uploaded | store the upload as is |

No service carried an old credential onto a changed image, so none of them made a credential that reads as tampered. The image simply comes out unlabeled. A viewer then cannot tell an AI-generated picture from any other.

## What a platform can do

1. **Serve the original where the label matters.** Every service above can keep it, by storing the upload as is or with the pass-through setting in the table.
2. **Sign what you resize.** A thumbnail is a new image; give it its own manifest that names the original as its parent ingredient, so the history and the AI label carry over. The [resign example](../examples/resign/provenancepath.yml) tests this end to end.
3. **Keep a way back.** Record an ISCC fingerprint and keep the manifests, so a stripped copy can be traced to its credential (`provenancepath lookup`).
4. **Test your own pipeline, and keep testing it.** Settings, versions and CDNs differ from these defaults.

## Test your own service

```sh
npx provenancepath inspect https://your.site/path/to/image.jpg --c2pa-trust   # what each browser gets back
npx provenancepath init --template image-url                                   # a config for a service that fetches by URL
npx provenancepath init --template upload                                      # one for a service you upload to
npx provenancepath fixtures fixtures && npx provenancepath test
```

Add `--baseline provenancepath.baseline.json --update-baseline` once, commit the file, and run with `--baseline` in CI: a version or setting that changes what happens to credentials then fails the build.

## How these were measured

Each service but Cloudflare ran locally, from the version in the table, with its defaults unless a row says otherwise. Cloudflare Images was measured on one day, on Cloudflare's own servers and the free plan: with the default settings from a `workers.dev` address, and with Preserve Content Credentials on from a domain. The test images are made by `provenancepath fixtures`: small synthetic images signed by a test certificate authority, with the result each should give. Each folder in [examples](../examples) has the commands, the config, the exact requests and the full results, and [docs/compatibility.md](compatibility.md) has the command-line tools. Other hosted services (Cloudinary, imgix) need an account and are not measured here yet.
