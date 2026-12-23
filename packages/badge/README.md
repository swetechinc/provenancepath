# @provenancepath/badge

Part of [ProvenancePath](https://github.com/swetechinc/provenancepath), an open-source testing framework for C2PA Content Credentials: it runs signed media through the steps your platform uses and tells you which step lost or broke the credential, and why.

A React badge and details panel that show visitors the Content Credential an image, video or audio file carries: who signed it, whether it says it was made or edited with AI, its history, and whether the credential checks out. It reads the output of `provenancepath inspect --json`.

<p>
  <img src="https://raw.githubusercontent.com/swetechinc/provenancepath/main/docs/images/badge-ai-generated.png" alt="The badge's panel open on an AI-generated test image" width="300">
  <img src="https://raw.githubusercontent.com/swetechinc/provenancepath/main/docs/images/badge-changed.png" alt="The badge's panel open on a test image changed after signing" width="300">
</p>

## Use

Check the file on the server, keep only the summary, and send that to the page:

```sh
npx provenancepath inspect photo.jpg --c2pa-trust --json > photo.inspect.json
```

```ts
// On the server (no React needed): a few hundred bytes of JSON per file.
import { toSummary } from "@provenancepath/badge/summary";
const [result] = JSON.parse(await readFile("photo.inspect.json", "utf8"));
const summary = toSummary(result);
```

```tsx
// On the page.
import { CredentialBadge, CredentialMedia, CredentialPanel } from "@provenancepath/badge";
import "@provenancepath/badge/styles.css";

<CredentialMedia src="/photo.jpg" alt="Harbour at dawn" summary={summary} />
// or the parts on their own:
<CredentialBadge summary={summary} />
<CredentialPanel summary={summary} />
```

To check files from Node without the command line, use the verifier and the same rules `inspect` uses:

```ts
import { classifyDisclosure } from "@provenancepath/core";
import { C2paVerifier } from "@provenancepath/verifier-c2pa";
import { toSummary } from "@provenancepath/badge/summary";

const verifier = new C2paVerifier({ trustAnchors: await readFile("trust-anchors.pem", "utf8") });
const verification = await verifier.verify(await readFile("photo.jpg"));
const summary = toSummary({ verification, disclosure: classifyDisclosure(verification) });
```

Check against a trust list (`--c2pa-trust`, `--trust`): without one, every signer reads as "not checked".

## States

| `state` | The badge says | When |
|---|---|---|
| `verified` | Content Credentials | Signed, unchanged since, and the signer is on the trust list used |
| `untrusted` | Content Credentials · unknown signer (or signer not checked, revoked certificate) | Signed and unchanged, but the signer isn't on the trust list, no list was used, or the certificate was revoked |
| `changed` | Content Credentials · changed after signing | The file no longer matches its credential. The panel says this can come from an edit or from a harmless rewrite, such as a service re-saving the file or rewriting its metadata |
| `expired` | Content Credentials · certificate expired | The certificate has expired and no trusted timestamp shows it was signed while valid |
| `none` | No Content Credentials | "No Content Credentials found. This doesn't say how it was made." |
| `unchecked` | Content Credentials · not checked | A credential stored elsewhere that wasn't fetched, or a file that couldn't be read |

A missing credential never reads as "not AI", and no state says "authentic", "real" or "safe": a credential records who signed a file and what they declared, not that it is true. How the content was made comes from the IPTC digital source type (`trainedAlgorithmicMedia`, `compositeWithTrainedAlgorithmicMedia`, `algorithmicMedia`, `algorithmicallyEnhanced` and the rest). When only an earlier version (an ingredient) carries the AI label, as with transcodes that declare just `algorithmicallyEnhanced` on top of an AI-generated parent, the panel shows the parent's label and says where it came from. A label that is only free text is shown and marked as such. A claim from a signer that isn't on the trust list, or from a credential that no longer matches the file, is marked as unconfirmed.

`describe(summary)` and `describeAi(summary)` give every word the badge shows, so you can reuse or translate them.

## Components

- `<CredentialBadge summary hideWhenNone? defaultOpen? headingLevel? formatDate? className? />`: a pill with a real `<button>` (`aria-expanded`, `aria-controls`) that opens the panel. Focus moves into the panel when it opens; Escape or its Close button closes it and returns focus to the badge; a click outside closes it. The panel is in the server-rendered HTML, `hidden` until opened.
- `<CredentialPanel summary id? headingLevel? formatDate? onClose? hidden? className? panelRef? />`: the details: state, how it was made, signer, certificate issuer, date, app, what was done, ingredients, history and notes.
- `<CredentialMedia summary src? alt? kind? badge?>{children?}</CredentialMedia>`: an `<img>`, `<video>` or `<audio>` (or your own element) with the badge over its corner.

React 18 or 19 is a peer dependency. The only other dependency is `@provenancepath/core`, for its types, which has no dependencies of its own. Nothing touches `window` at import, so it renders on the server, and ids come from `useId`, so it hydrates. Dates render the same on server and client (`2026-02-10 19:19 UTC`); pass `formatDate` to change them.

## Styling

`@provenancepath/badge/styles.css` is small and self-contained: no fonts, images or network requests. Theme it with custom properties on any ancestor: `--ppb-bg`, `--ppb-fg`, `--ppb-muted`, `--ppb-border`, `--ppb-focus`, `--ppb-radius`, `--ppb-shadow`, `--ppb-font`, `--ppb-panel-width`, and one color per state (`--ppb-verified`, `--ppb-untrusted`, `--ppb-changed`, `--ppb-expired`, `--ppb-none`, `--ppb-unchecked`). The defaults keep text at 4.5:1 contrast or more, motion only runs under `prefers-reduced-motion: no-preference`, and forced-colors mode is respected.

The icon is a plain circle with a check, an "i" or an "!", drawn as inline SVG. It is not the C2PA "CR" Content Credentials icon, which has its own usage rules; if you want that icon, follow the C2PA's guidance for it.

See [examples/badge](https://github.com/swetechinc/provenancepath/tree/main/examples/badge) for a page with every state. Documentation, examples and the compatibility matrix are in the [repository](https://github.com/swetechinc/provenancepath). Licensed under Apache-2.0.
