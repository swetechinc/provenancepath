# @provenancepath/softbinding

Part of [ProvenancePath](https://github.com/swetechinc/provenancepath), an open-source testing framework for C2PA Content Credentials: it runs signed media through the steps your platform uses and tells you which step lost or broke the credential, and why.

C2PA soft bindings, so a manifest can be found again after a pipeline strips it:

- **ISCC fingerprints** (`io.iscc.v0`, [IEP-0020](https://ieps.iscc.codes/iep-0020/)): the Image-Code, Audio-Code, Video-Code, Data-Code and Instance-Code of ISO 24138, in TypeScript. They match the reference implementation (`iscc-core` and `iscc-sdk`) bit for bit, Pillow's image normalisation included, on the test images, audio and video in the repository. The Audio-Code and Video-Code need `fpcalc` (Chromaprint) and FFmpeg on the machine, as `iscc-sdk` does (or `PROVENANCEPATH_FPCALC` and `PROVENANCEPATH_FFMPEG`); without them a file gets only its Data-Code and Instance-Code, and `contentNote` says why.
- **The `c2pa.soft-binding` assertion**: make one for a file before signing, and read the bindings back from a manifest.
- **A manifest index**: manifest stores on disk, looked up by soft binding (IEP-0020 similarity for ISCC, exact values for watermarks).
- **A test server** for the C2PA Soft Binding Resolution API (`/matches/byBinding`, `/matches/byContent`, `/manifests/{id}`, `/services/supportedAlgorithms`), to test a product's lookup code against known manifests.

```js
import { fingerprint, isccSoftBindingAssertion, matchIscc } from "@provenancepath/softbinding";

const fp = await fingerprint(bytes, "jpeg"); // fp.codes: ["ISCC:EE…", "ISCC:GA…", "ISCC:IA…"]
const assertion = isccSoftBindingAssertion(fp); // add to the manifest before signing
const m = matchIscc(fp.seq, await fingerprint(thumbnailBytes, "jpeg")); // m.score, m.matches (score ≥ 80)
```

A match means the content looks the same, not that a file came from the signed one: treat a manifest found this way as a lead and check it. Finding the manifest and checking it against the file is in `@provenancepath/verifier-c2pa` (`recoverManifest`), and on the command line as `provenancepath lookup`.

Documentation, examples and the compatibility matrix are in the [repository](https://github.com/swetechinc/provenancepath). Licensed under Apache-2.0. The notices for code ported from `iscc-core` (Apache-2.0), Project Nayuki's fast DCT (MIT) and Pillow (MIT-CMU) are in [NOTICE](NOTICE).
