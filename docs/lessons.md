# Lessons and self-review log

Each round ends with a short review: what broke, what was learned, what to change next.

## Round 1 (2026-12-11)

**Findings from real runs**

- `@contentauth/c2pa-node` 0.12.3: `Builder.signAsync` rejects a `LocalSigner` (it expects a callback signer). Use `Builder.sign` for local test signing.
- c2pa-rs now requires the first action to be `c2pa.created` or `c2pa.opened`; a manifest without actions fails to sign.
- The engine refuses to sign with a certificate that is expired at signing time, so an "expired signer" fixture cannot be produced by normal signing. Deferred; it needs a back-dated signing path or a pre-built file.
- ImageMagick 6.9 keeps the APP11 store on JPEG re-encode, so the output carries a credential that fails as tampered. sharp, Pillow and ffmpeg drop it.
- Inserting any segment ahead of the APP11 store breaks the data hash even when pixels are untouched. This is the `carried-container-rewritten` cause.

**Bug caught by the tests**

- `Buffer#slice` returns a view, not a copy. The tamper helper modified the shared fixture buffer in place, which made the "stripped" fixture silently differ from its source. Fixed by copying with `new Uint8Array(buf)`; a regression test now checks that helpers never mutate their input.

**Gaps to close next**

- No CLI yet, so the work is only usable as a library.
- Essence hashing tells "same coded data" from "different coded data", but not "re-encoded to identical pixels" (for example lossless `jpegtran -optimize`). A decode-based pixel comparison, as an optional adapter feature, would close that.
- Trust is binary against one anchor set; real deployments need the C2PA trust list plus local anchors, with the list version recorded in every result.
