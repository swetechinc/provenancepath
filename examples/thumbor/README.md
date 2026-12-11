# Thumbor

Tests what the open-source [Thumbor](https://github.com/thumbor/thumbor) image server
does to Content Credentials.

```sh
python3 -m venv .venv && .venv/bin/pip install thumbor
.venv/bin/thumbor -p 8888 -i 127.0.0.1 -c thumbor.conf
npx provenancepath fixtures fixtures
npx provenancepath test
```

`thumbor.conf` turns on unsigned URLs so the test can ask for any image. Don't use it
on a public server.

## What we found (Thumbor 7, December 2026)

All 16 cases failed, including the no-op URL that asks for no change at all. Thumbor
decodes and re-encodes every image, so the credential is always dropped and
AI-generated inputs lose their label. The same happened to real Bing Image Creator
and ChatGPT images.
