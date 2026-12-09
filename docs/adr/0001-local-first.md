# ADR 0001: Local-first TypeScript orchestration

Status: Proposed

Use TypeScript and pnpm; wrap a pinned c2patool binary behind a verifier interface. Avoid native bindings until measured need. Use file-based results and no database. Benefits: fast iteration and privacy. Costs: binary distribution, subprocess overhead, upstream schema changes. Validate on Linux and macOS before release. Treat trust and integrity separately. Revisit after PoC.
