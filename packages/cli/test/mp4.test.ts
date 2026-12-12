import { spawnSync } from "node:child_process";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { main } from "@provenancepath/cli";

const hasFfmpeg = spawnSync("ffmpeg", ["-version"]).error === undefined;

describe.skipIf(!hasFfmpeg)("cli on MP4", () => {
  it("shows tracks in inspect and names a cut in diff", async () => {
    const dir = await mkdtemp(join(tmpdir(), "pp-cli-mp4-"));
    const lines: string[] = [];
    const io = { stdout: (s: string) => lines.push(s), stderr: (s: string) => lines.push(s), cwd: dir, color: false };
    expect(await main(["fixtures", "fx", "--formats", "mp4", "--cases", "captured"], io)).toBe(0);
    lines.length = 0;
    await main(["inspect", "fx/mp4/captured.mp4"], io);
    expect(lines.join("")).toMatch(/tracks\s+video avc1, 30 samples; audio mp4a, 33 samples/);
    const cut = spawnSync("ffmpeg", ["-nostdin", "-loglevel", "error", "-y", "-i", join(dir, "fx/mp4/captured.mp4"), "-map", "0", "-t", "1", "-c", "copy", join(dir, "cut.mp4")]);
    expect(cut.status).toBe(0);
    lines.length = 0;
    await main(["diff", "fx/mp4/captured.mp4", "cut.mp4"], io);
    const out = lines.join("");
    expect(out).toMatch(/stripped-and-edited/);
    expect(out).toMatch(/video and audio changed/);
    expect(out).toMatch(/tracks: video cut 30 → 15/);
  }, 60_000);
});
