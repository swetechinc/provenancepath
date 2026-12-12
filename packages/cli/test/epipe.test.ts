import { spawn } from "node:child_process";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { expect, it } from "vitest";
import { main } from "@provenancepath/cli";

const bin = join(dirname(fileURLToPath(import.meta.url)), "..", "dist", "bin.js");

it("stops quietly when the reader closes the pipe early (| head)", async () => {
  const dir = await mkdtemp(join(tmpdir(), "pp-epipe-"));
  const io = { stdout: () => {}, stderr: () => {}, cwd: dir, color: false };
  expect(await main(["fixtures", "fx", "--formats", "jpeg", "--cases", "captured"], io)).toBe(0);
  const { code, err } = await new Promise<{ code: number | null; err: string }>((done) => {
    const c = spawn(process.execPath, [bin, "inspect", "fx/jpeg/captured.jpg", "--json"], { cwd: dir, stdio: ["ignore", "pipe", "pipe"] });
    c.stdout.destroy();
    let err = "";
    c.stderr.on("data", (d: Buffer) => (err += d.toString()));
    c.on("close", (code) => done({ code, err }));
  });
  expect(err).not.toMatch(/EPIPE/);
  expect(code).toBe(0);
}, 60_000);
