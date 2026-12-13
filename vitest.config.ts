import { defineConfig } from "vitest/config";
import { fileURLToPath } from "node:url";

const pkg = (name: string) => fileURLToPath(new URL(`./packages/${name}/src/index.ts`, import.meta.url));

export default defineConfig({
  resolve: {
    alias: {
      "@provenancepath/core": pkg("core"),
      "@provenancepath/forensics": pkg("forensics"),
      "@provenancepath/verifier-c2pa": pkg("verifier-c2pa"),
      "@provenancepath/fixtures": pkg("fixtures"),
      "@provenancepath/runner": pkg("runner"),
      "@provenancepath/reporters": pkg("reporters"),
      "@provenancepath/softbinding": pkg("softbinding"),
    },
  },
  test: {
    include: ["packages/*/test/**/*.test.ts"],
    testTimeout: 60_000,
    hookTimeout: 120_000,
  },
});
