# Contributing

Thanks for helping. A few ground rules keep results trustworthy:

1. **No mocked verification.** Tests that make claims about C2PA behaviour must sign real files and verify them with the real engine. Use `@provenancepath/fixtures` to create them.
2. **Record versions.** Any claim about how a tool treats credentials must name the tool version and settings.
3. **Keep axes separate.** Do not collapse presence, integrity and trust into one field; add rules to `deriveVerdict` instead.
4. **Small pull requests** with tests. Run `pnpm build && pnpm test` before opening one.

New adapters for image tools, CDNs and storage services are especially welcome.
