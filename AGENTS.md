# Engineering instructions

Use TypeScript strict mode and Node.js LTS. Keep core independent of CLI. Use small PRs, tests for behavior changes, and explicit ADRs for architectural changes. Never claim content authenticity or legal compliance from credential validity. Preserve raw verifier diagnostics; distinguish missing, invalid, untrusted and execution errors. Never execute untrusted pipeline configs or upload customer assets by default. Pin verifier versions and record trust policy. Do not commit credentials or unlicensed fixtures. Run build and tests before requesting review.
