# Directus

Tests what a self-hosted [Directus](https://github.com/directus/directus) does to Content
Credentials in uploaded files, and in the transformed images its `/assets` endpoint serves.

```sh
docker run -d --name pp-directus --network host \
  -e SECRET=pp-local-test-secret-not-for-production-0123456789 \
  -e ADMIN_EMAIL=admin@example.com -e ADMIN_PASSWORD=pp-local-test-password \
  -e ADMIN_TOKEN=pp-local-test-token \
  -e DB_CLIENT=sqlite3 -e DB_FILENAME=/directus/database/database.sqlite \
  -e HOST=127.0.0.1 -e PORT=8055 -e PUBLIC_URL=http://127.0.0.1:8055 \
  directus/directus:latest
# wait until http://127.0.0.1:8055/server/ping answers 200
npx provenancepath fixtures fixtures
npx provenancepath test
```

The credentials are throwaway values for a local test instance only. `upload.mjs` (Node
built-ins only) uploads each input to `POST /files` with the static `ADMIN_TOKEN`
(`DIRECTUS_TOKEN` overrides it) and downloads one rendition:

| Pipeline | What it downloads |
|---|---|
| `directus-original` | `/assets/<id>`, the stored file |
| `directus-width-256` | `/assets/<id>?width=256` |
| `directus-webp` | `/assets/<id>?format=webp` |
| `directus-avif` | `/assets/<id>?format=avif` |
| `directus-quality-90` | `/assets/<id>?quality=90`, a re-encode in the same format |
| `directus-thumbnail` | `/assets/<id>?key=system-large-contain`, a preset the Data Studio uses (800×600, contain) |

## What we found (Directus 12.7, December 2026)

Of 216 cases (36 JPEG, PNG, WebP and AVIF inputs in each of 6 pipelines), 92 passed and
124 failed.

| Rendition | Credential | AI label | Cases |
|---|---|---|---|
| `/assets/<id>` | kept, byte-identical | kept (12 of 12) | 36 of 36 unchanged; the 4 failures are the `untrusted-signer` inputs, which stay untrusted |
| `?width=256` | removed | lost (0 of 12) | 24 of 24 signed inputs `stripped-and-reencoded` |
| `?format=webp` | removed | lost | 24 of 24 stripped |
| `?format=avif` | removed | lost | 24 of 24 stripped |
| `?quality=90` | removed | lost | 24 of 24 stripped |
| `?key=system-large-contain` | removed | lost | 24 of 24 stripped |

- Directus stores uploads as they arrive, so the untransformed asset keeps the credential.
- Every transform runs through sharp without `keepMetadata()`, so it drops the credential
  and the AI label, in every format, even a re-encode that changes nothing but the quality.
  No credential was kept but made invalid.

**No setting keeps credentials in transformed assets.** The `transforms` parameter takes
only the sharp methods on Directus's allow-list, which has no metadata method:
`?transforms=[["withMetadata"]]` and `[["keepMetadata"]]` are refused with HTTP 400
(`INVALID_QUERY`). The `ASSETS_TRANSFORM_*` variables only limit size, operations,
concurrency and time, and the project's "Allowed transformations" setting only limits
which transforms may run. Serving `/assets/<id>` with no query is the only way to keep a
credential. sharp's `keepMetadata()` would not be enough anyway: it keeps EXIF, ICC and
XMP, not the C2PA manifest store (see [upload-server](../upload-server)).

## Checked in CI

`provenancepath.baseline.json` records what this service did to each case. The [Service examples workflow](../../.github/workflows/services.yml) starts it with Docker, from an image pinned by digest in [scripts/service-examples.sh](../../scripts/service-examples.sh), and fails on any difference. To run it yourself after `pnpm install && pnpm build` at the repo root:

```sh
scripts/service-examples.sh directus            # from the repo root
UPDATE=1 scripts/service-examples.sh directus   # record new results
```
