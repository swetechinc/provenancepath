import { createServer, type Server } from "node:http";
import { mkdtemp, readFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { main } from "@provenancepath/cli";

function io(cwd: string) {
  const out: string[] = [];
  const err: string[] = [];
  return { io: { stdout: (s: string) => out.push(s), stderr: (s: string) => err.push(s), cwd, color: false }, out: () => out.join(""), err: () => err.join("") };
}

let dir: string;
let base: string;
let server: Server;
const accepts: string[] = [];

beforeAll(async () => {
  dir = await mkdtemp(join(tmpdir(), "pp-url-"));
  expect(await main(["fixtures", "fx", "--formats", "jpeg,avif", "--cases", "captured,stripped,unsigned"], io(dir).io)).toBe(0);
  const file = (f: string) => readFile(join(dir, "fx", f));
  const [jpeg, avif, unsigned] = await Promise.all([file("jpeg/captured.jpg"), file("avif/stripped.avif"), file("jpeg/unsigned.jpg")]);
  // A stand-in image CDN: AVIF without the credential to browsers that ask for AVIF, the signed JPEG to everyone else.
  server = createServer((req, res) => {
    const accept = req.headers.accept ?? "";
    accepts.push(accept);
    switch (req.url) {
      case "/negotiated.jpg":
        return void (accept.includes("image/avif") ? res.writeHead(200, { "content-type": "image/avif" }).end(avif) : res.writeHead(200, { "content-type": "image/jpeg" }).end(jpeg));
      case "/same.jpg":
        return void res.writeHead(200, { "content-type": "image/jpeg" }).end(jpeg);
      case "/stripped.avif":
        return void res.writeHead(200, { "content-type": "image/avif" }).end(avif);
      case "/jxl-for-safari.jpg":
        return void (accept.includes("image/jxl") ? res.writeHead(200, { "content-type": "image/jxl" }).end(Buffer.from([0xff, 0x0a, 1, 2, 3])) : res.writeHead(200, { "content-type": "image/jpeg" }).end(jpeg));
      case "/elsewhere.jpg":
        return void res.writeHead(302, { location: `https://localhost:${(server.address() as { port: number }).port}/same.jpg` }).end();
      case "/old.jpg":
        return void res.writeHead(301, { location: "/same.jpg" }).end();
      case "/linked.jpg":
        return void res.writeHead(200, { "content-type": "image/jpeg", link: '<https://manifests.example/photo.c2pa>; rel="c2pa-manifest"' }).end(unsigned);
      case "/page":
        return void res.writeHead(200, { "content-type": "text/html" }).end("<html></html>");
      default:
        return void res.writeHead(404).end();
    }
  });
  await new Promise<void>((done) => server.listen(0, "127.0.0.1", done));
  base = `http://127.0.0.1:${(server.address() as { port: number }).port}`;
});
afterAll(() => new Promise((done) => server.close(done)));

const trust = () => ["--trust", join(dir, "fx", "trust", "anchors.pem")];

describe("inspect and diff of a URL", () => {
  it("reads a URL as each browser, finds the one that loses the credential, and exits 1", async () => {
    accepts.length = 0;
    const r = io(dir);
    expect(await main(["inspect", `${base}/negotiated.jpg`, "--allow-private", ...trust()], r.io)).toBe(1);
    expect(accepts).toHaveLength(4);
    expect(accepts[0]).toBe("*/*");
    expect(accepts[1]).toMatch(/^image\/avif,image\/webp/);
    const out = r.out();
    expect(out).toMatch(/\(as any\)\n {2}served {7}image\/jpeg/);
    expect(out).toMatch(/\(as chrome\)\n {2}served {7}image\/avif/);
    expect(out).toMatch(/compared {5}with what any gets: stripped-and-reencoded, "127\.0\.0\.1:\d+" re-encoded the image and converted JPEG to AVIF/);
    expect(out).toMatch(/\(as firefox\)\n {2}same file as chrome/);
    expect(out).toMatch(/What each profile gets from .* \(by Accept header\)\n {2}any +image\/jpeg .* verified\n {2}chrome +image\/avif .* missing\n/);
    expect(out).toContain("The credential depends on the request: any gets it, chrome, firefox and safari do not.");
  });

  it("exits 0 when every browser gets the same file", async () => {
    const r = io(dir);
    expect(await main(["inspect", `${base}/same.jpg`, "--allow-private", "--as", "chrome,safari", ...trust()], r.io)).toBe(0);
    expect(r.out()).toMatch(/served {7}image\/jpeg, [\d.]+ KB\n/);
    expect(r.out()).toMatch(/verdict {6}verified/);
    expect(r.out()).toContain("safari  image/jpeg");
    expect(r.out()).not.toContain("depends on the request");
  });

  it("shows the other profiles when one can't be checked, and exits 1", async () => {
    const r = io(dir);
    expect(await main(["inspect", `${base}/jxl-for-safari.jpg`, "--allow-private", ...trust()], r.io)).toBe(1);
    expect(r.out()).toMatch(/\(as safari\)\n {2}error {8}.*answered safari with image\/jxl, not an image, video or audio file/);
    expect(r.out()).toMatch(/\n {2}chrome +image\/jpeg .* verified \(same file as any\)\n/);
    expect(r.out()).toMatch(/\n {2}safari +could not be checked\n {2}safari could not be checked; see above\./);
  });

  it("with --require-credential, exits 1 when every profile gets a copy without one", async () => {
    const agree = io(dir);
    expect(await main(["inspect", `${base}/stripped.avif`, "--allow-private", "--as", "any,chrome", ...trust()], agree.io)).toBe(0);
    expect(agree.out()).not.toContain("depends on the request");
    const strict = io(dir);
    expect(await main(["inspect", `${base}/stripped.avif`, "--allow-private", "--as", "any,chrome", "--require-credential", ...trust()], strict.io)).toBe(1);
    const fine = io(dir);
    expect(await main(["inspect", `${base}/same.jpg`, "--allow-private", "--as", "any", "--require-credential", ...trust()], fine.io)).toBe(0);
  });

  it("gives one JSON entry per profile, with what was served", async () => {
    const r = io(dir);
    expect(await main(["inspect", `${base}/negotiated.jpg`, "--allow-private", "--as", "any,chrome", "--json", ...trust()], r.io)).toBe(1);
    const [any, chrome] = JSON.parse(r.out());
    expect(any).toMatchObject({ profile: "any", accept: "*/*", contentType: "image/jpeg", verdict: "verified" });
    expect(chrome).toMatchObject({ profile: "chrome", contentType: "image/avif", verdict: "missing", comparedWith: "any", cause: "stripped-and-reencoded" });
    expect(chrome.sha256).toMatch(/^[0-9a-f]{64}$/);
  });

  it("diffs a local file against what a URL serves, as chrome by default", async () => {
    const r = io(dir);
    expect(await main(["diff", join(dir, "fx", "jpeg", "captured.jpg"), `${base}/negotiated.jpg`, "--allow-private", ...trust()], r.io)).toBe(1);
    expect(r.out()).toMatch(/negotiated\.jpg as chrome: image\/avif/);
    expect(r.out()).toMatch(/cause {6}stripped-and-reencoded \[error\]/);
    const any = io(dir);
    expect(await main(["diff", join(dir, "fx", "jpeg", "captured.jpg"), `${base}/negotiated.jpg`, "--allow-private", "--as", "any", ...trust()], any.io)).toBe(0);
    expect(any.out()).toMatch(/cause {6}unchanged/);
  });

  it("reports a manifest named by the response's Link header", async () => {
    const r = io(dir);
    await main(["inspect", `${base}/linked.jpg`, "--allow-private", "--as", "any"], r.io);
    expect(r.out()).toMatch(/remote {7}https:\/\/manifests\.example\/photo\.c2pa \(from an HTTP Link header\)/);
  });

  it("refuses a server on this machine without --allow-private, plain http, a page, and a bad profile", async () => {
    const local = io(dir);
    expect(await main(["inspect", "https://127.0.0.1:8443/a.jpg"], local.io)).toBe(2);
    expect(local.err()).toMatch(/port 8443 is not followed \(for a server on this machine or your own network, add --allow-private\)/);
    // Plain http is for the first request to this machine only; a redirect is held to https like any other hop.
    const moved = io(dir);
    expect(await main(["inspect", `${base}/old.jpg`, "--allow-private", "--as", "any"], moved.io)).toBe(2);
    expect(moved.err()).toMatch(/only https links are followed/);
    // With --allow-private, a redirect may not leave the host that was named.
    const away = io(dir);
    expect(await main(["inspect", `${base}/elsewhere.jpg`, "--allow-private", "--as", "any"], away.io)).toBe(2);
    expect(away.err()).toMatch(/localhost is not in allowHosts/);
    const publicHttp = io(dir);
    expect(await main(["inspect", "http://example.com/a.jpg"], publicHttp.io)).toBe(2);
    expect(publicHttp.err()).toMatch(/only https links are followed, not http$/m);
    const http = io(dir);
    expect(await main(["inspect", `${base}/same.jpg`], http.io)).toBe(2);
    expect(http.err()).toMatch(/only https links are followed, not http \(for a server on this machine or your own network, add --allow-private\)/);
    const page = io(dir);
    expect(await main(["inspect", `${base}/page`, "--allow-private", "--as", "any"], page.io)).toBe(2);
    expect(page.err()).toMatch(/answered any with text\/html, not an image, video or audio file/);
    const missing = io(dir);
    expect(await main(["inspect", `${base}/nothing.jpg`, "--allow-private", "--as", "any"], missing.io)).toBe(2);
    expect(missing.err()).toMatch(/answered 404/);
    const bad = io(dir);
    expect(await main(["inspect", `${base}/same.jpg`, "--as", "edge"], bad.io)).toBe(2);
    expect(bad.err()).toMatch(/--as takes any, chrome, firefox, safari or all, not edge/);
    const two = io(dir);
    expect(await main(["diff", "a.jpg", `${base}/same.jpg`, "--as", "all"], two.io)).toBe(2);
  });
});
