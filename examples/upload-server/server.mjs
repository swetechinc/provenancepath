// A typical image upload endpoint, to test with ProvenancePath.
// POST multipart/form-data with the image in the "file" field.
//   /upload/original     stores the upload untouched
//   /upload/resize       resizes to 1024 px wide with sharp defaults
//   /upload/keep-meta    resizes with sharp's keepMetadata()
// Each returns the stored image, which is what later readers would get.
import http from "node:http";
import sharp from "sharp";

const port = Number(process.env.PORT ?? 3124);

const handlers = {
  "/upload/original": async (bytes) => ({ bytes, type: undefined }),
  "/upload/resize": async (bytes) => ({ bytes: await sharp(bytes).resize({ width: 1024, withoutEnlargement: true }).toBuffer() }),
  "/upload/keep-meta": async (bytes) => ({
    bytes: await sharp(bytes).resize({ width: 1024, withoutEnlargement: true }).keepMetadata().toBuffer(),
  }),
};

http
  .createServer(async (req, res) => {
    const handler = handlers[req.url ?? ""];
    if (!handler || req.method !== "POST") return void res.writeHead(404).end();
    try {
      const chunks = [];
      for await (const c of req) chunks.push(c);
      const form = await new Request("http://local/", { method: "POST", headers: req.headers, body: Buffer.concat(chunks) }).formData();
      const file = form.get("file");
      if (!(file instanceof Blob)) return void res.writeHead(400).end("no file field");
      const input = Buffer.from(await file.arrayBuffer());
      const { bytes } = await handler(input);
      const meta = await sharp(bytes).metadata();
      res.writeHead(200, { "content-type": `image/${meta.format === "heif" ? "avif" : meta.format}` }).end(bytes);
    } catch (err) {
      res.writeHead(500).end(String(err));
    }
  })
  .listen(port, "127.0.0.1", () => console.log(`upload server on http://127.0.0.1:${port}`));
