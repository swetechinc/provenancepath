# WordPress

Tests what a stock [WordPress](https://wordpress.org) install does to Content Credentials
in uploaded images: the file it stores, the full size it serves, the sub-sizes it makes
(`medium`, `thumbnail`), and what a few media settings change.

```sh
DOCKER="sudo docker" ./stack.sh up     # MariaDB on 127.0.0.1:3307, WordPress on 127.0.0.1:8081
npx provenancepath fixtures fixtures
npx provenancepath test
./stack.sh down                        # removes the containers, the volume and the password
```

`stack.sh up` starts `mariadb:11` and `wordpress:latest` with `--network host`, moves
WordPress's Apache to `127.0.0.1:8081`, installs WordPress with the `wordpress:cli` image,
creates an admin and an application password (written to `.wp-app-password`), and prints
the WordPress, PHP and image library versions. The credentials are throwaway and every
service listens on 127.0.0.1 only. `WP_ENVIRONMENT_TYPE=local` lets application passwords
work over plain HTTP. Don't use any of this on a public server.

`upload.mjs` (Node 22, no dependencies) is the `command` step. It uploads `{input}` to
`/wp-json/wp/v2/media` with the application password, the same REST call the block editor
makes, downloads one rendition to `{output}` and deletes the attachment:

| rendition | what is downloaded |
|---|---|
| `original` | the file WordPress stored from the upload: `original_image` when it made a `-scaled` copy, else `source_url` |
| `full` | `source_url`, what WordPress serves as the full size |
| `medium`, `thumbnail`, ... | that sub-size, or the full size when the upload is too small for it, as WordPress serves it |
| `webp`, `avif` | the first sub-size saved in that format (needs an output-format conversion; core does none by default) |

`mu-plugins/provenancepath-variants.php` switches one media setting per upload, from the
`X-ProvenancePath-Variant` header that `upload.mjs --variant` sends: `keep-meta`
(`image_strip_meta` off), `no-big-threshold` (`big_image_size_threshold` off), `gd` (the GD
editor instead of Imagick), and `webp` / `avif` (`image_editor_output_format`).

The `large-*` pipelines test an image over 2560 px, which WordPress treats as a "big
image": each fixture is enlarged to 3000 px with sharp and signed again with the fixture
as its parent ingredient (`resign`), then uploaded.

## What we found (WordPress 7.2, December 2026)

WordPress 7.2 on PHP 8.3.38, with the `WP_Image_Editor_Imagick` editor (imagick 3.8.1,
ImageMagick 7.1.1-43 Q16) as `wordpress:latest` ships it. 36 fixtures per pipeline, 24 of
them arriving with an intact credential (8 of those AI-generated or AI-edited):

| pipeline | intact credentials kept | AI label kept |
|---|---|---|
| `wordpress-original` | 24 of 24, byte for byte | 8 of 8 |
| `wordpress-full` | 24 of 24, byte for byte (the same file) | 8 of 8 |
| `wordpress-medium` | 4 of 24 (only uploads too small to get a `medium` size) | 0 of 8 |
| `wordpress-thumbnail` | 0 of 24 | 0 of 8 |
| `wordpress-medium-keep-meta` | 4 of 24, as `wordpress-medium` | 0 of 8 |
| `wordpress-medium-gd` | 4 of 24, as `wordpress-medium` | 0 of 8 |
| `wordpress-webp-conversion` | 0 of 24 | 0 of 8 |
| `wordpress-avif-conversion` | 0 of 24 | 0 of 8 |
| `large-original` (3000 px) | 24 of 24, byte for byte | 8 of 8 |
| `large-full` (the `-scaled` copy) | 0 of 24 | 0 of 8 |
| `large-full-no-big-threshold` | 24 of 24, byte for byte | 8 of 8 |

- WordPress stores the uploaded file untouched, so `original` and, for images up to
  2560 px, `full` keep the credential. Their 4 failing cases are the `untrusted-signer`
  fixtures, which arrive untrusted and stay untrusted, while the pipelines expect
  `verified` or `re-signed`.
- Every sub-size WordPress makes drops the credential and the AI label
  (`stripped-and-reencoded`), in every format. The 4 kept `medium` cases are the 160 px
  `derived` fixtures: WordPress makes no 300 px `medium` for them and serves the full
  size instead. Themes usually show sub-sizes and `srcset` candidates, so most visitors
  get an image without its credential.
- Over 2560 px, the full size WordPress serves is the `-scaled` copy, which has no
  credential, for PNG too. The upload is still kept as `original_image`.
- WordPress never carries a stale manifest into a re-encoded file: no case came out
  signed but invalid. It drops the manifest instead.
- Turning off `image_strip_meta` does not help: WordPress then stops asking Imagick to
  strip metadata, but ImageMagick does not carry the C2PA manifest store over in any of
  the four formats. The GD editor drops it too, and so does converting sub-sizes to WebP
  or AVIF.
- The one setting that keeps a credential is
  `add_filter('big_image_size_threshold', '__return_false')`: large uploads are then
  served at full size as uploaded, credential intact. Sub-sizes still drop it. To keep
  credentials on sub-sizes, sign them again with the upload as their parent ingredient
  (as [examples/resign](../resign) does), or link the full-size original from the page.

Uploads with EXIF orientation get a `-rotated` copy as the full size, which these
fixtures (no orientation) do not exercise.

## Checked in CI

`provenancepath.baseline.json` records what this service did to each case. The [Service examples workflow](../../.github/workflows/services.yml) starts it with Docker, from an image pinned by digest in [scripts/service-examples.sh](../../scripts/service-examples.sh), and fails on any difference. To run it yourself after `pnpm install && pnpm build` at the repo root:

```sh
scripts/service-examples.sh wordpress            # from the repo root
UPDATE=1 scripts/service-examples.sh wordpress   # record new results
```

A full run uploads 396 cases and takes about four minutes. `WP_IMAGE` makes `stack.sh`
start another WordPress image; `WP_URL`, `WP_USER` and `WP_APP_PASSWORD` point `upload.mjs`
at another install.
