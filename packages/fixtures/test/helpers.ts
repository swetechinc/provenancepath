import { mkdtemp, readFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { VerifyOptions } from "@provenancepath/core";
import { C2paVerifier } from "@provenancepath/verifier-c2pa";
import { ALL_CASES, DETACHED_CASES, generateFixtures, type FixtureIndex } from "@provenancepath/fixtures";

export interface FixtureSet {
  dir: string;
  index: FixtureIndex;
  verifier: C2paVerifier;
  read(id: string): Promise<Buffer>;
  /** What to verify a fixture with: its sidecar, when it has one. */
  options(id: string): Promise<VerifyOptions>;
}

/** Generate the full matrix once into a temp dir, with a verifier that trusts its test CA. */
export async function makeFixtureSet(): Promise<FixtureSet> {
  const dir = await mkdtemp(join(tmpdir(), "pp-fixtures-"));
  // Every case an image format has, the remote and sidecar ones included.
  const index = await generateFixtures({ outDir: dir, cases: [...ALL_CASES, ...DETACHED_CASES] });
  const anchors = await readFile(join(dir, index.trustAnchors), "utf8");
  // The remote fixtures' links are read from the fixture folder, as a run does.
  const directories = Object.fromEntries(Object.entries(index.remoteManifests ?? {}).map(([p, f]) => [p, join(dir, f)]));
  const verifier = new C2paVerifier({ trustAnchors: anchors, remoteManifests: { directories } });
  return {
    dir,
    index,
    verifier,
    async read(id) {
      const rec = index.fixtures.find((f) => f.id === id);
      if (!rec) throw new Error(`no fixture ${id}`);
      return readFile(join(dir, rec.file));
    },
    async options(id) {
      const rec = index.fixtures.find((f) => f.id === id)!;
      return rec.case === "sidecar" && rec.manifest ? { manifest: { bytes: await readFile(join(dir, rec.manifest)), source: "sidecar" } } : {};
    },
  };
}
