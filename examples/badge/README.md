# Content Credentials badge: every state

A static page that shows [`@provenancepath/badge`](../../packages/badge) on signed test fixtures and, when the corpus is there, on real files: every state the badge has (verified, unknown or unchecked signer, changed after signing, expired certificate, no credential, not checked) and the AI labels it reads, including one that only an ingredient carries.

```sh
pnpm install && pnpm build
node scripts/fetch-corpus.mjs           # optional: adds real Firefly, DALL-E, Bing, Google and Nikon files
node examples/badge/build.mjs           # writes examples/badge/out/index.html
```

Open `examples/badge/out/index.html` in a browser. The script:

1. makes JPEG fixtures with `provenancepath fixtures` (a throwaway test CA, so they prove nothing about real content),
2. runs `provenancepath inspect --json` on them, with the fixtures' trust anchor and once without a trust list, and on the corpus files with the C2PA trust lists,
3. turns each result into a summary with `toSummary`, and
4. renders the page with `renderToStaticMarkup` and `<CredentialMedia>`.

The panels are in the HTML; about ten lines of plain script open and close them as the React component does, so the page needs no bundler. Each card also shows the summary JSON a server would send to the page.

It uses the React that the badge package installs for its own tests, and installs nothing.
