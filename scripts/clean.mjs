import { rmSync, readdirSync } from "node:fs";
for (const p of readdirSync("packages")) {
  rmSync(`packages/${p}/dist`, { recursive: true, force: true });
  rmSync(`packages/${p}/tsconfig.tsbuildinfo`, { recursive: true, force: true });
}
