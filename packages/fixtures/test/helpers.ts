import { mkdtemp, readFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { C2paVerifier } from "@provenancepath/verifier-c2pa";
import { generateFixtures, type FixtureIndex } from "@provenancepath/fixtures";

export interface FixtureSet {
  dir: string;
  index: FixtureIndex;
  verifier: C2paVerifier;
  read(id: string): Promise<Buffer>;
}

/** Generate the full matrix once into a temp dir, with a verifier that trusts its test CA. */
export async function makeFixtureSet(): Promise<FixtureSet> {
  const dir = await mkdtemp(join(tmpdir(), "pp-fixtures-"));
  const index = await generateFixtures({ outDir: dir });
  const anchors = await readFile(join(dir, index.trustAnchors), "utf8");
  const verifier = new C2paVerifier({ trustAnchors: anchors });
  return {
    dir,
    index,
    verifier,
    async read(id) {
      const rec = index.fixtures.find((f) => f.id === id);
      if (!rec) throw new Error(`no fixture ${id}`);
      return readFile(join(dir, rec.file));
    },
  };
}
