// Round 14: manifests kept outside the file (remote manifests and sidecars).
import { execFileSync } from "node:child_process";
import { createServer as createHttp } from "node:http";
import { createServer as createHttps, type Server } from "node:https";
import { mkdtemp, mkdir, readFile, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { deriveVerdict, diagnose, type Observation } from "@provenancepath/core";
import { generateFixtures, REMOTE_MANIFEST_BASE, type FixtureIndex } from "@provenancepath/fixtures";
import { inspect } from "@provenancepath/forensics";
import { observe, parseConfig, resolveRemoteManifests, run, sidecarOf } from "@provenancepath/runner";
import { C2paVerifier, c2paLinkFromHeader, isPublicAddress, resolveRemoteManifest } from "@provenancepath/verifier-c2pa";

let dir: string;
let fx: string;
let index: FixtureIndex;
let anchors: string;
let mapped: C2paVerifier;
let unmapped: C2paVerifier;
let base: string;
const read = (id: string) => readFile(join(fx, index.fixtures.find((f) => f.id === id)!.file));
const manifestOf = (id: string) => readFile(join(fx, index.fixtures.find((f) => f.id === id)!.manifest!));

beforeAll(async () => {
  dir = await mkdtemp(join(tmpdir(), "pp-r14-"));
  fx = join(dir, "fixtures");
  index = await generateFixtures({ outDir: fx, formats: ["jpeg", "png", "mp3"], cases: ["captured", "remote", "sidecar"] });
  anchors = await readFile(join(fx, index.trustAnchors), "utf8");
  base = Object.keys(index.remoteManifests ?? {})[0]!;
  mapped = new C2paVerifier({ trustAnchors: anchors, remoteManifests: { directories: { [base]: join(fx, "manifests") } } });
  unmapped = new C2paVerifier({ trustAnchors: anchors });
});

describe("remote and sidecar fixtures", () => {
  it("map their links to the fixture folder in the index", () => {
    expect(base).toMatch(new RegExp(`^${REMOTE_MANIFEST_BASE.replaceAll(".", "\\.")}[0-9a-f]{12}/$`));
    expect(index.remoteManifests).toEqual({ [base]: "manifests" });
    const r = index.fixtures.find((f) => f.id === "jpeg-remote")!;
    expect(r).toMatchObject({ manifest: "manifests/jpeg/remote.c2pa", remoteUrl: `${base}jpeg/remote.c2pa` });
    expect(index.fixtures.find((f) => f.id === "jpeg-sidecar")!.manifest).toBe("jpeg/sidecar.c2pa");
  });

  it("a remote fixture links to its manifest and verifies once the link is mapped to a folder", async () => {
    const bytes = await read("png-remote");
    expect(inspect(bytes).xmp.provenanceUrl).toBe(`${base}png/remote.c2pa`);
    expect(inspect(bytes).c2pa.present).toBe(false);
    const v = await mapped.verify(bytes);
    expect(v).toMatchObject({ presence: "remote", integrity: "valid", trust: "trusted", remote: { status: "verified", source: "directory" } });
    expect(deriveVerdict(v)).toBe("verified");
  });

  it("without a mapping or fetching, a remote fixture is not checked, and says why", async () => {
    const v = await unmapped.verify(await read("jpeg-remote"));
    expect(v).toMatchObject({ presence: "remote", integrity: "not-applicable", remote: { status: "not-fetched", url: `${base}jpeg/remote.c2pa` } });
    expect(v.error).toBeUndefined();
  });

  it("a sidecar fixture is an unchanged file that verifies with the sidecar beside it", async () => {
    const bytes = await read("mp3-sidecar");
    expect(inspect(bytes).xmp.provenanceUrl).toBeUndefined();
    expect((await unmapped.verify(bytes)).presence).toBe("none");
    const v = await unmapped.verify(bytes, undefined, { manifest: { bytes: await manifestOf("mp3-sidecar"), source: "sidecar" } });
    expect(v).toMatchObject({ presence: "remote", integrity: "valid", trust: "trusted", remote: { status: "verified", source: "sidecar" } });
    expect(await sidecarOf(join(fx, "mp3", "sidecar.mp3"))).toBe(join(fx, "mp3", "sidecar.c2pa"));
    expect(await sidecarOf(join(fx, "mp3", "captured.mp3"))).toBeUndefined();
  });

  it("a stem sidecar (photo.c2pa) belongs only to the one file with that stem", async () => {
    const d = join(dir, "stems");
    await mkdir(d, { recursive: true });
    await writeFile(join(d, "photo.jpg"), "a");
    await writeFile(join(d, "photo.c2pa"), "m");
    expect(await sidecarOf(join(d, "photo.jpg"))).toBe(join(d, "photo.c2pa"));
    // A converted copy next to it: photo.c2pa no longer says which file it is for.
    await writeFile(join(d, "photo.png"), "b");
    expect(await sidecarOf(join(d, "photo.jpg"))).toBeUndefined();
    expect(await sidecarOf(join(d, "photo.png"))).toBeUndefined();
    // The exact name always counts.
    await writeFile(join(d, "photo.jpg.c2pa"), "m");
    expect(await sidecarOf(join(d, "photo.jpg"))).toBe(join(d, "photo.jpg.c2pa"));
    expect(await sidecarOf(join(d, "photo.png"))).toBeUndefined();
  });

  it("a sidecar made for another file reads as broken, and one that is not C2PA as not-c2pa", async () => {
    // The sidecar's file with a comment added after SOI: another file.
    const b = await read("jpeg-sidecar");
    const changed = Buffer.concat([b.subarray(0, 2), Buffer.from([0xff, 0xfe, 0, 4, 1, 2]), b.subarray(2)]);
    const other = await unmapped.verify(changed, undefined, {
      manifest: { bytes: await manifestOf("jpeg-sidecar"), source: "sidecar" },
    });
    expect(other).toMatchObject({ presence: "remote", integrity: "invalid" });
    expect(deriveVerdict(other)).toBe("broken");
    expect(other.codes.failure).toContain("assertion.dataHash.mismatch");
    const junk = await unmapped.verify(await read("jpeg-sidecar"), undefined, { manifest: { bytes: new Uint8Array(1000), source: "sidecar" } });
    expect(junk).toMatchObject({ presence: "remote", integrity: "not-applicable", remote: { status: "not-c2pa" } });
  });

  it("an embedded manifest wins over a sidecar", async () => {
    const v = await unmapped.verify(await read("jpeg-captured"), undefined, { manifest: { bytes: await manifestOf("jpeg-sidecar"), source: "sidecar" } });
    expect(v.presence).toBe("embedded");
    expect(v.remote).toBeUndefined();
  });
});

describe("remote manifests in a run", () => {
  let report: Awaited<ReturnType<typeof run>>;
  const step = (pipeline: string, input: string) => report.cases.find((c) => c.id === `${pipeline}/${input}`)!;
  beforeAll(async () => {
    report = await run(
      parseConfig(
        {
          version: 1,
          inputs: [{ fixtures: "fixtures", cases: ["remote", "sidecar"], formats: ["jpeg", "png"] }],
          pipelines: [
            { name: "copy", steps: [{ name: "copy", use: "copy" }] },
            { name: "tamper", steps: [{ name: "tamper", use: "simulate", with: { action: "tamper-essence" } }] },
            { name: "keep", steps: [{ name: "resize", use: "sharp", with: { resize: { width: 100 }, keepMetadata: true } }] },
            { name: "plain", steps: [{ name: "resize", use: "sharp", with: { resize: { width: 100 } } }] },
            {
              name: "resign",
              steps: [
                { name: "resize", use: "sharp", with: { resize: { width: 100 } } },
                { name: "resign", use: "resign", with: { parent: "original" } },
              ],
            },
          ],
        },
        dir,
      ),
    );
  }, 120_000);

  it("finds the fixtures' remote manifests without any config", () => {
    for (const id of ["jpeg-remote", "png-remote", "jpeg-sidecar", "png-sidecar"]) expect([id, step("copy", id).original!.verdict]).toEqual([id, "verified"]);
    // Remote fixtures are checked through their link and the index's folder, never as sidecars.
    for (const id of ["jpeg-remote", "png-remote"]) expect([id, step("copy", id).original!.observation.verification.remote?.source]).toEqual([id, "directory"]);
    for (const id of ["jpeg-sidecar", "png-sidecar"]) expect([id, step("copy", id).original!.observation.verification.remote?.source]).toEqual([id, "sidecar"]);
  });

  it("a copy keeps a sidecar's credential, since it is the very same file", () => {
    const c = step("copy", "jpeg-sidecar");
    expect(c.finalVerdict).toBe("verified");
    expect(c.steps[0]!.observation!.verification.remote?.source).toBe("sidecar");
  });

  it("a changed file that kept its link reads as tampered, and the diagnosis says the link was kept", () => {
    const d = step("tamper", "jpeg-remote").steps[0]!.diagnosis!;
    expect(step("tamper", "jpeg-remote").finalVerdict).toBe("broken");
    expect(d.cause).toBe("carried-reencoded");
    expect(d.storeChanged).toBe(false);
    expect(d.summary).toMatch(/kept the link to the old manifest/);
    expect(d.summary).toMatch(/now leads to a manifest that describes the input/);
    expect(d.remediation).toMatch(/publish its manifest at a URL of its own/);
  });

  it("sharp with keepMetadata keeps a JPEG's link and breaks the credential; without it the link is lost", () => {
    expect(step("keep", "jpeg-remote").steps[0]!.diagnosis!.cause).toBe("carried-reencoded");
    const lost = step("plain", "jpeg-remote").steps[0]!.diagnosis!;
    expect(lost.cause).toBe("stripped-and-reencoded");
    expect(lost.summary).toMatch(/lost the link to it/);
    expect(lost.remediation).toMatch(/dcterms:provenance/);
  });

  it("re-signing with a remote or sidecar parent keeps its history, checked against the detached store", () => {
    for (const id of ["jpeg-remote", "png-remote", "jpeg-sidecar", "png-sidecar"]) {
      const c = step("resign", id);
      expect([id, c.finalVerdict, c.steps[1]!.lineage?.lineage]).toEqual([id, "re-signed", "verified"]);
      expect(c.steps[1]!.disclosure?.class).toBe("captured");
    }
  });

  it("a changed copy of a sidecar-signed file has nothing that leads to the sidecar", () => {
    const d = step("tamper", "png-sidecar").steps[0]!.diagnosis!;
    expect(d.cause).toBe("detached-unlinked");
    expect(d.severity).toBe("warning");
    expect(step("tamper", "png-sidecar").finalVerdict).toBe("stripped");
  });
});

describe("diagnosis of remote manifests that were not checked", () => {
  it("an output that kept a link the run can't follow is remote-unverified", async () => {
    const input = await observe("original", await read("jpeg-remote"), mapped);
    const out = await observe("cdn", await read("jpeg-remote").then((b) => Buffer.concat([b, Buffer.from([0])])), unmapped);
    const d = diagnose(input, out);
    expect(d.cause).toBe("remote-unverified");
    expect(d.summary).toMatch(/not looked up in this run/);
    expect(d.remediation).toMatch(/remoteManifests.directories/);
  });

  it("an embedded manifest moved to a remote manifest that validates is converted-to-remote, ok", async () => {
    const a = await observe("original", await read("jpeg-captured"), unmapped);
    const b: Observation = {
      ...a,
      step: "publish",
      carrier: { ...a.carrier, fileSha256: "x", c2pa: { present: false, ranges: [], manifestLabels: [] } },
      verification: { ...a.verification, presence: "remote", remote: { status: "verified", source: "https", url: "https://m.example/a.c2pa" } },
    };
    const d = diagnose(a, b);
    expect([d.cause, d.severity]).toEqual(["converted-to-remote", "ok"]);
  });
});

describe("looking up a remote manifest", () => {
  it("refuses addresses that are not on the public internet", () => {
    for (const ip of ["127.0.0.1", "10.1.2.3", "172.20.0.1", "192.168.1.1", "169.254.169.254", "100.64.0.1", "0.0.0.0", "::1", "::", "fd00::1", "fe80::1", "::ffff:127.0.0.1", "64:ff9b::7f00:1", "64:ff9b::10.0.0.1", "::127.0.0.1", "::7f00:1", "::ffff:0:7f00:1", "2002:7f00:1::", "not-an-ip"])
      expect([ip, isPublicAddress(ip)]).toEqual([ip, false]);
    // A NAT64 address is judged by the IPv4 address it carries, so fetching works on an IPv6-only network.
    for (const ip of ["8.8.8.8", "1.1.1.1", "::ffff:8.8.8.8", "64:ff9b::808:808", "64:ff9b::8.8.8.8", "2606:4700:4700::1111"]) expect([ip, isPublicAddress(ip)]).toEqual([ip, true]);
  });

  it("reads a mapped folder, and only inside it", async () => {
    const folder = join(dir, "m");
    await mkdir(join(folder, "a"), { recursive: true });
    await writeFile(join(folder, "a", "x.c2pa"), "store");
    await writeFile(join(dir, "secret.c2pa"), "secret");
    await symlink(join(dir, "secret.c2pa"), join(folder, "link.c2pa"));
    const dirs = { directories: { "https://cdn.example/m/": folder } };
    const ok = await resolveRemoteManifest("https://cdn.example/m/a/x.c2pa?v=1", dirs);
    expect(ok.found && Buffer.from(ok.bytes).toString()).toBe("store");
    for (const path of ["../secret.c2pa", "a/../../secret.c2pa", "%2e%2e/secret.c2pa", "a%2f..%2f..%2fsecret.c2pa", "a//x.c2pa", "link.c2pa"]) {
      const r = await resolveRemoteManifest(`https://cdn.example/m/${path}`, dirs);
      expect([path, r.found ? "found" : r.status]).toEqual([path, "refused"]);
    }
    expect(await resolveRemoteManifest("https://cdn.example/m/a/none.c2pa", dirs)).toMatchObject({ found: false, status: "unreachable" });
    // A FIFO is refused without opening it: opening one for reading would wait for a writer forever.
    execFileSync("mkfifo", [join(folder, "fifo.c2pa")]);
    expect(await resolveRemoteManifest("https://cdn.example/m/fifo.c2pa", dirs)).toMatchObject({ found: false, status: "unreachable" });
    // A prefix must end in "/", so cdn.example can't also match cdn.example.evil.com.
    await expect(resolveRemoteManifest("https://cdn.example.evil.com/x", { directories: { "https://cdn.example": folder } })).rejects.toThrow(/must end with/);
  });

  it("fetches nothing unless fetching is on, and only https to public hosts", async () => {
    expect(await resolveRemoteManifest("https://cdn.example/x.c2pa")).toMatchObject({ found: false, status: "not-fetched" });
    expect(await resolveRemoteManifest("http://cdn.example/x.c2pa", { fetch: true })).toMatchObject({ status: "refused" });
    expect(await resolveRemoteManifest("https://127.0.0.1/x.c2pa", { fetch: true })).toMatchObject({ status: "refused" });
    expect(await resolveRemoteManifest("https://[::1]/x.c2pa", { fetch: true })).toMatchObject({ status: "refused" });
    expect(await resolveRemoteManifest("https://localhost/x.c2pa", { fetch: true })).toMatchObject({ status: "refused" });
    expect(await resolveRemoteManifest("https://u:p@cdn.example/x.c2pa", { fetch: true })).toMatchObject({ status: "refused" });
    expect(await resolveRemoteManifest("https://cdn.example:8443/x.c2pa", { fetch: true })).toMatchObject({ status: "refused" });
    expect(await resolveRemoteManifest("https://other.example/x.c2pa", { fetch: { allowHosts: ["*.cdn.example"] } })).toMatchObject({ status: "refused" });
  });

  it("reads the Link header's c2pa-manifest target", () => {
    expect(c2paLinkFromHeader('<https://a.example/s.css>; rel=preload, </m/x.c2pa>; rel="c2pa-manifest"', "https://cdn.example/img/1.jpg")).toBe("https://cdn.example/m/x.c2pa");
    expect(c2paLinkFromHeader("<https://a.example/m.c2pa>; rel=c2pa-manifest")).toBe("https://a.example/m.c2pa");
    expect(c2paLinkFromHeader('<https://a.example/x>; rel="alternate"')).toBeUndefined();
    expect(c2paLinkFromHeader(null)).toBeUndefined();
  });
});

describe("fetching over HTTPS", () => {
  let server: Server;
  let origin = "";
  let ca = "";
  let store: Buffer;
  const opts = (extra: object = {}) => ({ fetch: { allowPrivateNetworks: true, ca, timeoutMs: 3000, ...extra } });
  beforeAll(async () => {
    const tls = join(dir, "tls");
    await mkdir(tls, { recursive: true });
    execFileSync("openssl", ["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-days", "2", "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1", "-keyout", join(tls, "key.pem"), "-out", join(tls, "cert.pem")], { stdio: "ignore" });
    ca = await readFile(join(tls, "cert.pem"), "utf8");
    store = await manifestOf("jpeg-remote");
    server = createHttps({ key: await readFile(join(tls, "key.pem")), cert: ca }, (req, res) => {
      const url = req.url ?? "";
      if (url === "/m.c2pa") return res.writeHead(200, { "content-type": "application/c2pa" }).end(store);
      if (url === "/text.c2pa") return res.writeHead(200, { "content-type": "text/plain" }).end(store);
      if (url === "/big.c2pa") return res.writeHead(200, { "content-type": "application/c2pa" }).end(Buffer.alloc(5000));
      if (url === "/to-http") return res.writeHead(302, { location: "http://127.0.0.1/m.c2pa" }).end();
      if (url === "/loop") return res.writeHead(302, { location: "/loop" }).end();
      if (url === "/hop") return res.writeHead(301, { location: "/m.c2pa" }).end();
      if (url === "/slow") return setTimeout(() => res.end(), 5000);
      res.writeHead(404).end();
    });
    await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
    const addr = server.address();
    origin = `https://127.0.0.1:${typeof addr === "object" && addr ? addr.port : 0}`;
  });
  afterAll(() => {
    server.closeAllConnections();
    return new Promise<void>((r) => server.close(() => r()));
  });

  it("fetches a store, follows a redirect, and notes an unexpected content type", async () => {
    const r = await resolveRemoteManifest(`${origin}/m.c2pa`, opts());
    expect(r.found && Buffer.from(r.bytes).equals(store)).toBe(true);
    expect(r.found && r.detail).toBeFalsy();
    expect((await resolveRemoteManifest(`${origin}/hop`, opts())).found).toBe(true);
    expect(await resolveRemoteManifest(`${origin}/text.c2pa`, opts())).toMatchObject({ found: true, detail: "served as text/plain, not application/c2pa" });
  });

  it("refuses the same server when private networks are not allowed", async () => {
    expect(await resolveRemoteManifest(`${origin}/m.c2pa`, { fetch: { ca } })).toMatchObject({ found: false, status: "refused" });
  });

  it("stops at errors, size, redirect loops, downgrades and time", async () => {
    expect(await resolveRemoteManifest(`${origin}/none`, opts())).toMatchObject({ status: "unreachable", detail: expect.stringMatching(/404/) });
    expect(await resolveRemoteManifest(`${origin}/big.c2pa`, opts({ maxBytes: 1000 }))).toMatchObject({ status: "unreachable", detail: expect.stringMatching(/larger than 1000/) });
    expect(await resolveRemoteManifest(`${origin}/loop`, opts())).toMatchObject({ status: "unreachable", detail: "too many redirects" });
    expect(await resolveRemoteManifest(`${origin}/to-http`, opts())).toMatchObject({ status: "refused" });
    expect(await resolveRemoteManifest(`${origin}/slow`, opts({ timeoutMs: 300 }))).toMatchObject({ status: "unreachable", detail: expect.stringMatching(/timed out/) });
  });

  it("refuses a server whose certificate it does not trust", async () => {
    expect(await resolveRemoteManifest(`${origin}/m.c2pa`, { fetch: { allowPrivateNetworks: true } })).toMatchObject({ found: false, status: "unreachable" });
  });

  it("verifies a remote fixture against the fetched manifest", async () => {
    const v = new C2paVerifier({ trustAnchors: anchors, remoteManifests: opts() });
    const r = await v.verify(await read("jpeg-sidecar"), undefined, { linkUrl: `${origin}/m.c2pa` });
    // The link-header manifest is the remote fixture's, made for another file: found, checked, and it does not match.
    expect(r).toMatchObject({ presence: "remote", integrity: "invalid", remote: { status: "verified", source: "https", linkFrom: "link-header" } });
  });
});

describe("an http step's Link header", () => {
  it("names the output's remote manifest when the file has none", async () => {
    const body = await read("jpeg-sidecar");
    const server = createHttp((req, res) => {
      req.resume();
      req.on("end", () => res.writeHead(200, { "content-type": "image/jpeg", link: '<https://cdn.example/m/sidecar.c2pa>; rel="c2pa-manifest"' }).end(body));
    });
    await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
    const addr = server.address();
    const url = `http://127.0.0.1:${typeof addr === "object" && addr ? addr.port : 0}/up`;
    try {
      const report = await run(
        parseConfig(
          {
            version: 1,
            allowNetwork: true,
            remoteManifests: { directories: { "https://cdn.example/m/": "fixtures/jpeg" } },
            inputs: [{ fixtures: "fixtures", cases: ["captured"], formats: ["jpeg"] }],
            pipelines: [
              {
                name: "cdn",
                steps: [
                  { name: "cdn", use: "http", with: { url } },
                  { name: "resize", use: "sharp", with: { resize: { width: 100 } } },
                ],
              },
            ],
          },
          dir,
        ),
      );
      const s = report.cases[0]!.steps[0]!;
      expect(s.details?.c2paManifest).toBe("https://cdn.example/m/sidecar.c2pa");
      // Read from the mapped folder; the URL came from the header, not the file.
      expect(s.observation!.verification).toMatchObject({ presence: "remote", integrity: "valid", remote: { source: "directory", linkFrom: "link-header" } });
      // The next step makes a new file: nothing in it leads back to the manifest the header named.
      const d = report.cases[0]!.steps[1]!.diagnosis!;
      expect(d.cause).toBe("detached-unlinked");
      expect(d.summary).toMatch(/named only by the HTTP Link header/);
    } finally {
      await new Promise<void>((r) => server.close(() => r()));
    }
  });
});

describe("config", () => {
  it("each set of fixtures gets its own address, and two folders for one address are refused", async () => {
    const other = join(dir, "fixtures2");
    const index2 = await generateFixtures({ outDir: other, formats: ["jpeg"], cases: ["remote"] });
    expect(Object.keys(index2.remoteManifests!)[0]).not.toBe(base);
    const loaded = parseConfig({ version: 1, inputs: [{ fixtures: "fixtures" }, { fixtures: "fixtures2" }], pipelines: [{ name: "p", steps: [{ name: "c", use: "copy" }] }] }, dir);
    const r = await resolveRemoteManifests(loaded);
    expect(Object.keys(r!.directories!)).toHaveLength(2);
    // The same index copied into a second folder claims the same address.
    const copy = join(dir, "fixtures3");
    await mkdir(copy, { recursive: true });
    await writeFile(join(copy, "index.json"), await readFile(join(fx, "index.json")));
    const clash = parseConfig({ version: 1, inputs: [{ fixtures: "fixtures" }, { fixtures: "fixtures3" }], pipelines: [{ name: "p", steps: [{ name: "c", use: "copy" }] }] }, dir);
    await expect(resolveRemoteManifests(clash)).rejects.toThrow(/Two folders hold the remote manifests/);
  }, 60_000);

  it("fetching needs allowNetwork, and folder prefixes must end in /", () => {
    const base = { version: 1, inputs: [{ files: ["a.jpg"] }], pipelines: [{ name: "p", steps: [{ name: "c", use: "copy" }] }] };
    expect(() => parseConfig({ ...base, remoteManifests: { fetch: true } }, dir)).toThrow(/allowNetwork/);
    expect(() => parseConfig({ ...base, allowNetwork: true, remoteManifests: { fetch: { allowHosts: ["cdn.example"] } } }, dir)).not.toThrow();
    expect(() => parseConfig({ ...base, remoteManifests: { directories: { "https://cdn.example": "m" } } }, dir)).toThrow(/URL prefix ending in \//);
  });
});
