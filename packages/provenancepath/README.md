# provenancepath

Part of [ProvenancePath](https://github.com/swetechinc/provenancepath), an open-source testing framework for C2PA Content Credentials: it runs signed media through the steps your platform uses and tells you which step lost or broke the credential, and why.

For teams whose platforms resize, re-encode, upload or cache media that may carry Content Credentials: it names the step that dropped the credential or made it read as tampered, checks that AI labels survive, and guards your pipeline in CI.

Installs the `provenancepath` command. Try it in an empty folder, with no keys or real content needed:

```sh
npx provenancepath init                   # a starter provenancepath.yml
npx provenancepath fixtures fixtures      # signed test media with a throwaway test CA
npx provenancepath inspect photo.jpg      # where the credential lives and whether it verifies
npx provenancepath diff before.jpg after.jpg
npx provenancepath test                   # run provenancepath.yml
```

Documentation, examples and the compatibility matrix are in the [repository](https://github.com/swetechinc/provenancepath). Licensed under Apache-2.0.
