# @provenancepath/core

Part of [ProvenancePath](https://github.com/swetechinc/provenancepath), an open-source testing framework for C2PA Content Credentials: it runs signed media through the steps your platform uses and tells you which step lost or broke the credential, and why.

The result model, verdict rules and step diagnosis: given what a verifier and the file forensics saw before and after a step, `diagnose` names the cause (for example `stripped-container-only` or `carried-reencoded`) and the fix.
Documentation, examples and the compatibility matrix are in the [repository](https://github.com/swetechinc/provenancepath). Licensed under Apache-2.0.
