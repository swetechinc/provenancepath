# @provenancepath/forensics

Part of [ProvenancePath](https://github.com/swetechinc/provenancepath), an open-source testing framework for C2PA Content Credentials: it runs signed media through the steps your platform uses and tells you which step lost or broke the credential, and why.

Parsers for where C2PA credentials live (JPEG APP11/JUMBF, PNG `caBX`, WebP `C2PA`, the `uuid` box in AVIF, HEIC and MP4) and hashes of the coded media separate from metadata, including per-track sample hashes for MP4. Also strips a credential while keeping the file valid.
Documentation, examples and the compatibility matrix are in the [repository](https://github.com/swetechinc/provenancepath). Licensed under Apache-2.0.
