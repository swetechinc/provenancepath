import { spawnSync } from "node:child_process";
import { cp, mkdtemp, readFile, writeFile } from "node:fs/promises";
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

describe("cli on a signed stream", () => {
  const streams = join(__dirname, "..", "..", "runner", "test", "fixtures", "signed-streams");
  it("inspects a playlist segment by segment and diffs a dropped segment", async () => {
    const dir = await mkdtemp(join(tmpdir(), "pp-cli-stream-"));
    await cp(streams, join(dir, "s"), { recursive: true });
    const playlist = await readFile(join(dir, "s/hls/index.m3u8"), "utf8");
    await writeFile(join(dir, "s/hls/dropped.m3u8"), playlist.replace(/#EXTINF:[^\n]*\nseg_1\.m4s\n/, ""));
    const lines: string[] = [];
    const io = { stdout: (s: string) => lines.push(s), stderr: (s: string) => lines.push(s), cwd: dir, color: false };
    expect(await main(["inspect", "s/hls/index.m3u8", "--trust", "s/anchors.pem"], io)).toBe(0);
    let out = lines.join("");
    expect(out).toMatch(/verdict\s+verified/);
    expect(out).toMatch(/segments\s+4 media segments, 4 with a proof; each matches the signed Merkle tree/);
    lines.length = 0;
    await main(["diff", "s/hls/index.m3u8", "s/hls/dropped.m3u8", "--trust", "s/anchors.pem"], io);
    out = lines.join("");
    expect(out).toMatch(/\(verified\) → .*\(broken\)/);
    expect(out).toMatch(/signed segment 2 of 4 is not in the playlist/);
  });
});

describe("cli on a broken playlist", () => {
  it("says what is wrong instead of crashing", async () => {
    const dir = await mkdtemp(join(tmpdir(), "pp-cli-badstream-"));
    await writeFile(join(dir, "index.m3u8"), "#EXTM3U\n#EXT-X-MAP:URI=\"init.mp4\"\n#EXTINF:1,\nseg_0.m4s\n#EXT-X-ENDLIST\n");
    const lines: string[] = [];
    const io = { stdout: (s: string) => lines.push(s), stderr: (s: string) => lines.push(s), cwd: dir, color: false };
    expect(await main(["inspect", "index.m3u8"], io)).toBe(2);
    expect(lines.join("")).toMatch(/cannot read the stream: .*is listed in index\.m3u8 but is not there/);
  });
});
