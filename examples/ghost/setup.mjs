// Prepares a fresh, local-only Ghost for the test: creates the owner account
// (throwaway credentials), signs in, and creates a custom integration. Prints
// the integration's Admin API key on stdout, for upload.mjs:
//
//   export GHOST_ADMIN_API_KEY=$(node setup.mjs)
//
// Node 22 built-ins only. Run it once against an empty Ghost.
const base = process.env.GHOST_URL ?? "http://127.0.0.1:2368";
const api = `${base}/ghost/api/admin`;
const email = process.env.GHOST_EMAIL ?? "owner@example.com";
const password = process.env.GHOST_PASSWORD ?? "Kx7mQ2vLp9wRt4zH";
const headers = { "Content-Type": "application/json", Origin: base, "Accept-Version": "v6.0" };

async function call(path, init = {}) {
  const res = await fetch(`${api}${path}`, { ...init, headers: { ...headers, ...init.headers } });
  const text = await res.text();
  if (!res.ok) throw new Error(`${init.method ?? "GET"} ${path}: HTTP ${res.status} ${text.slice(0, 300)}`);
  return { res, body: res.headers.get("content-type")?.includes("json") ? JSON.parse(text) : {} };
}

const { body: status } = await call("/authentication/setup/");
if (!status.setup?.[0]?.status) {
  await call("/authentication/setup/", {
    method: "POST",
    body: JSON.stringify({ setup: [{ name: "ProvenancePath Test", email, password, blogTitle: "ProvenancePath test" }] }),
  });
}

const { res: session } = await call("/session/", { method: "POST", body: JSON.stringify({ username: email, password }) });
const cookie = session.headers.getSetCookie().map((c) => c.split(";")[0]).join("; ");

const { body } = await call("/integrations/?include=api_keys", {
  method: "POST",
  headers: { Cookie: cookie },
  body: JSON.stringify({ integrations: [{ name: `provenancepath-${Date.now()}` }] }),
});
const admin = body.integrations[0].api_keys.find((k) => k.type === "admin");
// Ghost 6 returns the full "id:secret" key in `secret`; older versions only the secret.
process.stdout.write(`${admin.secret.includes(":") ? admin.secret : `${admin.id}:${admin.secret}`}\n`);
