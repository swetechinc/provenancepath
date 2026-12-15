/**
 * Starter configs for `provenancepath init --template <name>`. Each one is a
 * working config for a common kind of pipeline, with the one or two lines a
 * user has to change marked "CHANGE". Every template is parsed and run in the
 * tests, so a template that drifts from the config schema fails the build.
 */

const HEADER = `# ProvenancePath config. Docs: https://github.com/swetechinc/provenancepath
version: 1
`;

const TRUST = `
# Trust anchors for your real signers. When unset, the fixtures' TEST anchors are used.
# For the official C2PA lists, run: provenancepath trust-lists trust (it prints the lines to put here)
# trust:
#   anchors: ./trust/anchors.pem
#   # The C2PA TSA trust list keeps credentials valid after their signing certificate expires.
#   timestampAnchors: ./trust/tsa-anchors.pem
`;

const SURVIVES = `      # A credentialed upload should still carry a valid credential, or a new one that links back to it.
      - id: credential-survives
        verdict: [verified, untrusted, re-signed]`;

const NOT_TAMPERED = `      # Never ship a file whose old manifest no longer matches its content.
      - id: never-looks-tampered
        at: each
        causeNot: [carried-reencoded, carried-lossless, carried-container-rewritten, carried-modified]`;

const AI_LABEL = `      # Each input's disclosure (AI-generated, AI-edited, captured, ...) must still be readable.
      - id: disclosure-kept
        disclosureKept: true`;

export interface Template {
  name: string;
  summary: string;
  /** What to run after writing the config, shown to the user. */
  next: string;
  body: string;
}

export const TEMPLATES: Template[] = [
  {
    name: "sharp",
    summary: "a sharp thumbnail step, runs as is (the default)",
    next: "provenancepath fixtures fixtures && provenancepath test",
    body: `${HEADER}
# Test files signed by a throwaway test CA. Make them with: provenancepath fixtures fixtures
inputs:
  - fixtures: ./fixtures
    formats: [jpeg, png, webp]
${TRUST}
pipelines:
  - name: thumbnail
    steps:
      - name: resize
        use: sharp
        with: { resize: { width: 160 }, keepMetadata: true }
    expect:
${SURVIVES}
${NOT_TAMPERED}
`,
  },
  {
    name: "upload",
    summary: "POST each file to your upload endpoint and test what it returns",
    next: "start your service, then: provenancepath fixtures fixtures && provenancepath test",
    body: `${HEADER}
# Sends each test file to a running service, so it needs network access. Point
# it at a local or staging copy of your service, never at production.
allowNetwork: true

# Test files signed by a throwaway test CA. Make them with: provenancepath fixtures fixtures
inputs:
  - fixtures: ./fixtures
    formats: [jpeg, png, webp, avif]
${TRUST}
pipelines:
  - name: upload
    steps:
      - name: upload
        use: http
        with:
          # CHANGE: your upload endpoint. The response body must be the processed file.
          url: "http://127.0.0.1:3000/upload"
          # CHANGE: the form field your endpoint reads; remove it to send the raw bytes.
          field: file
          # headers: { authorization: "Bearer <test token>" }
    expect:
${SURVIVES}
${AI_LABEL}
`,
  },
  {
    name: "image-url",
    summary: "an image service that fetches by URL (Next.js Image, imgproxy, Thumbor, a CDN)",
    next: "start your service, then: provenancepath fixtures fixtures && provenancepath test",
    body: `${HEADER}
# The service fetches each test file from a short-lived server that
# ProvenancePath starts on 127.0.0.1, then returns its resized or converted
# copy. So the service has to run on this machine, outside a container, and
# be allowed to fetch from 127.0.0.1: Next.js Image, for one, needs
# images.remotePatterns (and dangerouslyAllowLocalIP in recent versions) in
# next.config for that. examples/nextjs-image and examples/thumbor are set up.
allowNetwork: true

# Test files signed by a throwaway test CA. Make them with: provenancepath fixtures fixtures
inputs:
  - fixtures: ./fixtures
    formats: [jpeg, png, webp, avif]
${TRUST}
pipelines:
  - name: resize-by-url
    steps:
      - name: image-service
        use: http
        with:
          # CHANGE: your service's URL. {input_url} is the test file's address, URL-encoded.
          # Next.js Image: http://127.0.0.1:3000/_next/image?url={input_url}&w=256&q=75
          # Thumbor:       http://127.0.0.1:8888/unsafe/256x0/{input_url}
          url: "http://127.0.0.1:3000/_next/image?url={input_url}&w=256&q=75"
          method: GET
          serveInput: true
          # What a browser asks for. Services often pick the output format from it.
          headers: { accept: "image/avif,image/webp,image/*,*/*;q=0.8" }
    expect:
${SURVIVES}
${AI_LABEL}
`,
  },
  {
    name: "command",
    summary: "your own script or command-line tool, run on each file",
    next: "provenancepath fixtures fixtures && provenancepath test",
    body: `${HEADER}
# Test files signed by a throwaway test CA. Make them with: provenancepath fixtures fixtures
inputs:
  - fixtures: ./fixtures
    formats: [jpeg, png, webp]
  # Or your own files (paths or globs, relative to this config):
  # - files: ["./samples/*.jpg"]
${TRUST}
pipelines:
  - name: my-step
    steps:
      - name: process
        use: command
        with:
          # CHANGE: your command. {input} and {output} are temp file paths; no shell is used.
          # It must write the processed file to {output}. This placeholder just copies it.
          run: [node, -e, "require('fs').copyFileSync(process.argv[1], process.argv[2])", "{input}", "{output}"]
          # outputExt: webp    # when your command changes the format
    expect:
${SURVIVES}
${NOT_TAMPERED}
`,
  },
  {
    name: "video",
    summary: "transcode with FFmpeg and package for HLS streaming",
    next: "provenancepath fixtures fixtures --formats mp4,mov && provenancepath test (needs ffmpeg on PATH)",
    body: `${HEADER}
# Needs ffmpeg on PATH. Test videos signed by a throwaway test CA.
# Make them with: provenancepath fixtures fixtures --formats mp4,mov
inputs:
  - fixtures: ./fixtures
    formats: [mp4, mov]
${TRUST}
pipelines:
  - name: transcode
    steps:
      - name: h264
        use: command
        with:
          # CHANGE: your transcode. {input} and {output} are temp file paths; no shell is used.
          run: [ffmpeg, -nostdin, -loglevel, error, -y, -i, "{input}", -c:v, libx264, -c:a, aac, "{output}"]
          outputExt: mp4
          timeoutMs: 120000
    expect:
${SURVIVES}
${AI_LABEL}
  - name: stream
    steps:
      # HLS with fMP4 segments; the stream is checked as the player reads it.
      # For DASH use packager: mp4box-dash, or packager: command for your own packager.
      - name: hls
        use: package
        with: { packager: ffmpeg-hls, segmentSeconds: 2 }
    expect:
${SURVIVES}
`,
  },
];

export const DEFAULT_TEMPLATE = "sharp";

export function template(name: string): Template | undefined {
  return TEMPLATES.find((t) => t.name === name);
}
