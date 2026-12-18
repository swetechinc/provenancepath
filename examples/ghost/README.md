# Ghost

Tests what a self-hosted [Ghost](https://github.com/TryGhost/Ghost) does to Content
Credentials in images uploaded through its Admin API, and in the sizes and formats it
serves them in.

```sh
docker run -d --name pp-ghost --network host \
  -e NODE_ENV=development -e url=http://127.0.0.1:2368 \
  -e server__host=127.0.0.1 -e server__port=2368 \
  -e database__client=sqlite3 -e database__connection__filename=/var/lib/ghost/content/data/ghost.db \
  -e security__staffDeviceVerification=false \
  ghost:6
# wait until http://127.0.0.1:2368/ghost/api/admin/site/ answers 200
export GHOST_ADMIN_API_KEY=$(node setup.mjs)
npx provenancepath fixtures fixtures
npx provenancepath test
```

Development mode lets Ghost run on SQLite. `server__host` is set because the image listens
on `::` by default, which fails where IPv6 is off. `setup.mjs` creates the owner account
with throwaway credentials and an integration, and prints its Admin API key. It is for a
local test instance only. `upload.mjs` (Node built-ins only) uploads each input to
`/ghost/api/admin/images/upload/` and downloads one rendition:

| Pipeline | What it downloads |
|---|---|
| `ghost-original` | The untouched original Ghost stores beside the served image (`name_o.jpg`) |
| `ghost-served` | The URL the upload returns, which posts embed |
| `ghost-w600` | `/content/images/size/w600/...`, a responsive size from the theme |
| `ghost-w160` | `/content/images/size/w160/...`, a size smaller than the fixtures |
| `ghost-w160-webp` | `/content/images/size/w160/format/webp/...` |
| `ghost-w160-avif` | `/content/images/size/w160/format/avif/...` |

Ghost serves only the widths the active theme lists in `image_sizes` (the default theme,
Source, lists 160, 320, 600, 960, 1200 and 2000) and redirects any other. Ghost refuses
AVIF uploads (HTTP 415, "Please select a valid image"), so the config leaves AVIF inputs
out.

## What we found (Ghost 6.84, December 2026)

Of 162 cases (27 JPEG, PNG and WebP inputs in each of 6 pipelines), 69 passed and 93 failed.

| Rendition | Credential | AI label | Cases |
|---|---|---|---|
| Stored original (`_o`) | kept, byte-identical | kept (9 of 9) | 27 of 27 unchanged; the 3 failures are the `untrusted-signer` inputs, which stay untrusted |
| Served image | removed | lost (0 of 9) | 18 of 18 signed inputs stripped |
| `size/w600` | removed | lost | the same file as the served image: Ghost never enlarges, and the fixtures are 320 px wide |
| `size/w160` | removed | lost | 18 of 18 stripped |
| `size/w160/format/webp` | removed | lost | 18 of 18 stripped |
| `size/w160/format/avif` | removed | lost | 18 of 18 stripped |

- On upload Ghost resizes the image to at most 2000 px with sharp and keeps the
  result only when it is smaller than the upload. It was for every signed fixture (the
  manifest store alone is larger than the re-encoded image), so the credential and the
  AI label are gone from the image every post embeds. Only the unsigned PNGs, whose
  re-encode was not smaller, came back unchanged. JPEG and WebP come back re-encoded
  (`stripped-and-reencoded`). PNG inputs come back with every pixel identical and only the
  manifest removed (`stripped-container-only`), because Ghost's sharp re-compresses them the way
  ProvenancePath's made them. A different sharp may turn these into
  `stripped-and-reencoded`, which the baseline check reports.
- Ghost keeps the upload byte for byte as `name_o.ext` at a public URL, so the
  credential survives there, but no theme or post links to it.
- Every size and format URL re-encodes and drops the credential. No credential was kept
  but made invalid: Ghost never serves a re-encoded image with the old manifest.

**Setting that keeps credentials.** With `imageOptimization__resize=false` Ghost stores
the upload as is and serves it unchanged at the URL posts embed: we measured all 27 cases
unchanged, with the AI label kept. It then keeps no `_o` copy, and the size and format
URLs still drop the credential, so images that themes put in `srcset` (and feature
images, which go through `{{img_url size=...}}`) lose it either way. This setting has no
pipeline here, since it needs a second Ghost.

## Checked in CI

`provenancepath.baseline.json` records what this service did to each case. The [Service examples workflow](../../.github/workflows/services.yml) starts it with Docker, from an image pinned by digest in [scripts/service-examples.sh](../../scripts/service-examples.sh), and fails on any difference. To run it yourself after `pnpm install && pnpm build` at the repo root:

```sh
scripts/service-examples.sh ghost            # from the repo root
UPDATE=1 scripts/service-examples.sh ghost   # record new results
```
