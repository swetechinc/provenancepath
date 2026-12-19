/** The components rendered on the server: text, ARIA, SSR safety, styles. */
import { readFile } from "node:fs/promises";
import { join } from "node:path";
import { createElement as h } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { CredentialBadge, CredentialMedia, CredentialPanel, type CredentialSummary } from "../src/index.js";

const base = { version: 1 as const, actions: [], history: [], ingredients: [], warnings: [] };
const verified: CredentialSummary = {
  ...base,
  state: "verified",
  signerTrust: "trusted",
  format: "jpeg",
  title: "photo.jpg",
  signer: { name: "Example News", issuer: "Example CA" },
  issued: "2026-02-10T19:19:37+00:00",
  app: "Example Camera/1.0",
  ai: { kind: "ai-generated", sourceTypes: ["trainedAlgorithmicMedia", "algorithmicallyEnhanced"], basis: "ingredient", latestDeclares: ["algorithmicallyEnhanced"], confirmed: true },
  actions: [{ action: "c2pa.transcoded", softwareAgent: "Example Encoder" }],
  history: [
    { depth: 0, title: "photo.jpg", signer: "Example News", actions: [{ action: "c2pa.transcoded" }] },
    { depth: 1, relationship: "parentOf", title: "original.png", signer: "Example Model", time: "2026-02-09T08:00:00Z", actions: [{ action: "c2pa.created", sourceType: "trainedAlgorithmicMedia" }] },
  ],
  ingredients: [{ title: "original.png", relationship: "parentOf", hasCredential: true }],
  warnings: ["Its timestamp comes from an authority that is not on the trust list."],
};
const none: CredentialSummary = { ...base, state: "none" };
const changed: CredentialSummary = { ...base, state: "changed", signer: { name: "Example News" }, ai: { kind: "captured", sourceTypes: ["digitalCapture"], basis: "active", confirmed: false, beforeChange: true } };

const textOf = (html: string) => html.replace(/<[^>]+>/g, " ").replace(/&quot;/g, '"').replace(/&#x27;/g, "'").replace(/&amp;/g, "&").replace(/\s+/g, " ");

describe("CredentialBadge on the server", () => {
  it("renders a real button that controls a hidden panel", () => {
    // Rendered and imported with no DOM at all: nothing touches window at import or render.
    expect(typeof window).toBe("undefined");
    const html = renderToStaticMarkup(h(CredentialBadge, { summary: verified }));
    const button = /<button[^>]*class="ppb-badge"[^>]*>/.exec(html)![0];
    expect(button).toMatch(/type="button"/);
    expect(button).toMatch(/aria-expanded="false"/);
    expect(button).toMatch(/aria-label="Content Credentials"/);
    const controls = /aria-controls="([^"]+)"/.exec(button)![1]!;
    const panel = new RegExp(`<div[^>]*id="${controls.replace(/[^\w-]/g, "\\$&")}"[^>]*>`).exec(html)![0];
    expect(panel).toMatch(/role="group"/);
    expect(panel).toMatch(/hidden=""/);
    expect(panel).toMatch(/tabindex="-1"/);
    const labelledby = /aria-labelledby="([^"]+)"/.exec(panel)![1]!;
    expect(html).toContain(`id="${labelledby}"`);
    // The icon is drawn here and hidden from assistive technology.
    expect(html).toMatch(/<svg class="ppb-icon"[^>]*aria-hidden="true"/);
    expect(html).not.toMatch(/<img|https?:\/\/(?!www\.w3\.org)/);
    // No inline style attributes, so a strict Content Security Policy needs no exception.
    expect(renderToStaticMarkup(h(CredentialBadge, { summary: verified, defaultOpen: true }))).not.toMatch(/ style=/);
  });

  it("opens by default when asked, and names each state on the button", () => {
    const open = renderToStaticMarkup(h(CredentialBadge, { summary: verified, defaultOpen: true }));
    expect(open).toMatch(/aria-expanded="true"/);
    expect(open).not.toMatch(/hidden=""/);
    const changedHtml = renderToStaticMarkup(h(CredentialBadge, { summary: changed }));
    expect(changedHtml).toMatch(/aria-label="Content Credentials: changed after signing"/);
    expect(textOf(changedHtml)).toMatch(/Content Credentials changed after signing/);
    expect(changedHtml).toMatch(/data-state="changed"/);
    const noneHtml = renderToStaticMarkup(h(CredentialBadge, { summary: none }));
    expect(noneHtml).toMatch(/aria-label="No Content Credentials"/);
    expect(textOf(noneHtml)).toMatch(/No Content Credentials found\. This doesn't say how it was made\./);
    expect(renderToStaticMarkup(h(CredentialBadge, { summary: none, hideWhenNone: true }))).toBe("");
  });

  it("gives two badges on one page different ids", () => {
    const html = renderToStaticMarkup(h("div", null, h(CredentialBadge, { summary: verified }), h(CredentialBadge, { summary: none })));
    const ids = [...html.matchAll(/ id="([^"]+)"/g)].map((m) => m[1]);
    expect(new Set(ids).size).toBe(ids.length);
  });
});

describe("CredentialPanel", () => {
  it("shows state, AI disclosure, signer, app, date, actions, ingredients, history and warnings", () => {
    const text = textOf(renderToStaticMarkup(h(CredentialPanel, { summary: verified })));
    expect(text).toMatch(/Content Credentials/);
    expect(text).toMatch(/Signed, and the signer is on the trust list/);
    expect(text).toMatch(/How it was made Made with AI ?: Generated by AI; Enhanced by software/);
    expect(text).toMatch(/earlier version of the file \(an ingredient\)\. The latest change declares only "Enhanced by software"/);
    expect(text).toMatch(/Signed by Example News/);
    expect(text).toMatch(/Certificate from Example CA/);
    expect(text).toMatch(/Signed on, as the signer states 2026-02-10 19:19 UTC/);
    expect(text).toMatch(/Made with Example Camera\/1\.0/);
    expect(text).toMatch(/What was done Re-encoded with Example Encoder/);
    expect(text).toMatch(/Made from original\.png \(earlier version, with its own Content Credentials\)/);
    expect(text).toMatch(/History Earlier version: original\.png · signed by Example Model · 2026-02-09 08:00 UTC Created/);
    expect(text).toMatch(/Notes Its timestamp comes from an authority that is not on the trust list\./);
    expect(text).not.toMatch(/Close/);
  });

  it("uses the heading level and date format it is given", () => {
    const html = renderToStaticMarkup(h(CredentialPanel, { summary: verified, headingLevel: 2, formatDate: (iso: string) => `on ${iso.slice(0, 4)}` }));
    expect(html).toMatch(/<h2[^>]*class="ppb-title"/);
    expect(html).toMatch(/<h3[^>]*>How it was made<\/h3>/);
    expect(html).toMatch(/<time dateTime="2026-02-10T19:19:37\+00:00">on 2026<\/time>/i);
  });

  it("shows no signer facts or AI section for a file with no credential", () => {
    const text = textOf(renderToStaticMarkup(h(CredentialPanel, { summary: none })));
    expect(text.trim()).toBe("Content Credentials No Content Credentials found No Content Credentials found. This doesn't say how it was made. Many sites and apps remove credentials when they resize or re-save a file.");
  });

  it("marks what a changed file's credential declared as no longer reliable", () => {
    const text = textOf(renderToStaticMarkup(h(CredentialPanel, { summary: changed })));
    expect(text).toMatch(/Changed after signing/);
    expect(text).toMatch(/harmless rewrite/);
    expect(text).toMatch(/Captured ?: Captured with a digital camera or recorder This is what the credential declared before the file changed\. It can't be relied on for this copy\./);
  });

  it("escapes text from the file", () => {
    const html = renderToStaticMarkup(h(CredentialPanel, { summary: { ...verified, signer: { name: '<img src=x onerror="alert(1)">' } } }));
    expect(html).not.toMatch(/<img/);
    expect(html).toMatch(/&lt;img src=x/);
  });
});

describe("CredentialMedia", () => {
  it("wraps an image, video or audio with the badge", () => {
    expect(renderToStaticMarkup(h(CredentialMedia, { summary: verified, src: "/a.jpg", alt: "A cat" }))).toMatch(/<figure class="ppb-media" data-kind="image"><img src="\/a\.jpg" alt="A cat"\/><div class="ppb ppb-media-badge"/);
    expect(renderToStaticMarkup(h(CredentialMedia, { summary: verified, src: "/a.mp4", kind: "video" }))).toMatch(/<video src="\/a\.mp4" controls="">/);
    expect(renderToStaticMarkup(h(CredentialMedia, { summary: none, src: "/a.mp3", kind: "audio" }))).toMatch(/data-kind="audio"><audio src="\/a\.mp3" controls="">/);
    expect(renderToStaticMarkup(h(CredentialMedia, { summary: none }, h("canvas")))).toMatch(/<figure[^>]*><canvas><\/canvas>/);
  });
});

describe("styles.css", () => {
  const luminance = (hex: string) => {
    const [r, g, b] = [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16) / 255).map((c) => (c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4));
    return 0.2126 * r! + 0.7152 * g! + 0.0722 * b!;
  };
  const contrast = (a: string, b: string) => {
    const [x, y] = [luminance(a), luminance(b)].sort((p, q) => q - p);
    return (x! + 0.05) / (y! + 0.05);
  };

  it("keeps every default text color at 4.5:1 or more on the background, and fetches nothing", async () => {
    const css = await readFile(join(import.meta.dirname, "..", "styles.css"), "utf8");
    const defaults = Object.fromEntries([...css.matchAll(/var\((--ppb-[a-z-]+), (#[0-9a-f]{6})\)/g)].map((m) => [m[1], m[2]]));
    const bg = defaults["--ppb-bg"]!;
    expect(bg).toBe("#ffffff");
    for (const name of ["--ppb-fg", "--ppb-muted", "--ppb-focus", "--ppb-verified", "--ppb-untrusted", "--ppb-changed", "--ppb-expired", "--ppb-none", "--ppb-unchecked"]) {
      expect(defaults[name], name).toBeDefined();
      expect(contrast(defaults[name]!, bg), name).toBeGreaterThanOrEqual(4.5);
    }
    expect(css).toMatch(/@media \(prefers-reduced-motion: no-preference\)/);
    expect(css).not.toMatch(/url\(|@import|@font-face/);
  });
});
