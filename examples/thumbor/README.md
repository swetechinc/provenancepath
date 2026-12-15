# Thumbor

Tests what the open-source [Thumbor](https://github.com/thumbor/thumbor) image server
does to Content Credentials.

```sh
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
.venv/bin/pip install --no-deps thumbor==7.8.0   # see requirements.txt for why --no-deps
.venv/bin/thumbor -p 8888 -i 127.0.0.1 -c thumbor.conf
npx provenancepath fixtures fixtures
npx provenancepath test
```

`thumbor.conf` turns on unsigned URLs so the test can ask for any image. Don't use it
on a public server.

## What we found (Thumbor 7, December 2026)

Every input that arrived signed lost its credential (48 of 72 cases, including the
ones signed by an untrusted signer), even with the no-op URL that asks for no change at
all. Thumbor decodes and re-encodes every image, so the credential is always dropped
and AI-generated inputs lose their label. With the no-op URL, PNG inputs come back with
every pixel identical (`stripped-lossless`): Thumbor re-compressed them and threw the
credential away even though nothing about the image changed. The other 24 cases are
inputs with no intact credential to keep (unsigned, stripped or tampered), which are
reported but not failed. The same happened to real Bing Image Creator
and ChatGPT images.

## Checked in CI

`provenancepath.baseline.json` records what this service did to each case. The
[Service examples workflow](../../.github/workflows/services.yml) starts the service on every
pull request and fails on any difference: a case that fails or passes where it did not, ends
with another verdict or cause, is new, or no longer runs. To run it yourself, build the CLI at the repo root (`pnpm install && pnpm build`)
and install this example's dependencies as above, then:

```sh
scripts/service-examples.sh thumbor            # from the repo root
UPDATE=1 scripts/service-examples.sh thumbor   # record new results
```
