// Finding the manifest of a transcoded video or audio file by its ISCC Video-Code or Audio-Code.
import { execFileSync, spawnSync } from "node:child_process";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { generateFixtures, signCreated, type FixtureIndex } from "@provenancepath/fixtures";
import { ManifestIndex, ffmpegBinary, fpcalcBinary } from "@provenancepath/softbinding";
import { C2paVerifier, indexAsset, recoverManifest } from "@provenancepath/verifier-c2pa";

const hasTools =
  spawnSync(fpcalcBinary(), ["-version"]).error === undefined &&
  /\bsignature\b/.test(spawnSync(ffmpegBinary(), ["-hide_banner", "-filters"]).stdout?.toString() ?? "");

describe.skipIf(!hasTools)("finding a transcoded file's manifest by its Video-Code or Audio-Code", () => {
  let dir: string;
  let fx: string;
  let index: FixtureIndex;
  let verifier: C2paVerifier;
  let manifests: ManifestIndex;
  /** The fixtures' audio is two seconds long, too short for Chromaprint, so the audio is the softbinding test vector's, signed here. */
  const path = (id: string) => (id === "mp3-captured" ? join(dir, "captured.mp3") : join(fx, index.fixtures.find((f) => f.id === id)!.file));
  /** Re-encodes a fixture with ffmpeg; the C2PA manifest does not survive. */
  const transcode = async (id: string, name: string, ...args: string[]) => {
    const out = join(dir, name);
    execFileSync(ffmpegBinary(), ["-nostdin", "-loglevel", "error", "-y", "-i", path(id), ...args, out]);
    return new Uint8Array(await readFile(out));
  };

  beforeAll(async () => {
    dir = await mkdtemp(join(tmpdir(), "pp-av-"));
    fx = join(dir, "fixtures");
    index = await generateFixtures({ outDir: fx, formats: ["mp4"], cases: ["captured"] });
    const signer = { certChainPem: await readFile(join(fx, "trust", "test-signer-chain.pem"), "utf8"), privateKeyPem: await readFile(join(fx, "trust", "test-signer-key.pem"), "utf8") };
    const audio = await readFile(new URL("../../softbinding/test/vectors/av/audio.mp3", import.meta.url));
    await writeFile(path("mp3-captured"), await signCreated(audio, { signer, sourceType: "captured", title: "captured.mp3" }));
    verifier = new C2paVerifier({ trustAnchors: await readFile(join(fx, index.trustAnchors), "utf8") });
    manifests = ManifestIndex.create(join(dir, "index"));
    for (const id of ["mp4-captured", "mp3-captured"]) {
      const r = await indexAsset(verifier, manifests, new Uint8Array(await readFile(path(id))), { name: id });
      expect(r.added).toHaveLength(1);
    }
  });
  afterAll(() => rm(dir, { recursive: true, force: true }));

  it("a smaller, lower-bitrate MP4", async () => {
    const bytes = await transcode("mp4-captured", "small.mp4", "-vf", "scale=96:72", "-c:v", "libx264", "-b:v", "50k", "-c:a", "aac", "-b:a", "32k");
    const r = await recoverManifest(verifier, bytes, { index: manifests });
    expect(r.codes[0]).toMatch(/^ISCC:EM/);
    expect(r.candidates.map((c) => c.result?.activeManifest?.title)).toEqual(["captured.mp4"]);
    expect(r.candidates[0]!.similarityScore).toBeGreaterThanOrEqual(80);
  });

  it("MP3 to WAV", async () => {
    const bytes = await transcode("mp3-captured", "audio.wav", "-c:a", "pcm_s16le");
    const r = await recoverManifest(verifier, bytes, { index: manifests });
    expect(r.codes[0]).toMatch(/^ISCC:EI/);
    expect(r.candidates.map((c) => c.result?.activeManifest?.title)).toEqual(["captured.mp3"]);
    expect(r.candidates[0]!.similarityScore).toBeGreaterThanOrEqual(80);
  });

  it("finds nothing for unrelated video or audio", async () => {
    const run = (name: string, ...args: string[]) => {
      const out = join(dir, name);
      execFileSync(ffmpegBinary(), ["-nostdin", "-loglevel", "error", "-y", ...args, out]);
      return readFile(out);
    };
    const video = await run("other.mp4", "-f", "lavfi", "-i", "mandelbrot=size=160x120:rate=15", "-t", "2", "-c:v", "libx264", "-pix_fmt", "yuv420p");
    const audio = await run("other.wav", "-f", "lavfi", "-i", "aevalsrc=0.6*sin(2*PI*t*(200+300*mod(t*1.7\\,1))):s=16000:d=2");
    for (const bytes of [video, audio]) expect((await recoverManifest(verifier, new Uint8Array(bytes), { index: manifests })).candidates).toEqual([]);
  });
});
