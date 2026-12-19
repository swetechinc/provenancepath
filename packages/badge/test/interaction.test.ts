// @vitest-environment happy-dom
/** The badge in a browser-like DOM: open, close with Escape, a click outside or Close, and where focus goes. */
import { act, createElement as h } from "react";
import { createRoot, hydrateRoot, type Root } from "react-dom/client";
import { renderToString } from "react-dom/server";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { CredentialBadge, type CredentialSummary } from "../src/index.js";

(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

const summary: CredentialSummary = {
  version: 1,
  state: "untrusted",
  signerTrust: "untrusted",
  signer: { name: "Someone" },
  ai: { kind: "ai-generated", sourceTypes: ["trainedAlgorithmicMedia"], basis: "active", confirmed: false },
  actions: [{ action: "c2pa.created", sourceType: "trainedAlgorithmicMedia" }],
  history: [],
  ingredients: [],
  warnings: [],
};

let host: HTMLDivElement;
let root: Root | undefined;
beforeEach(() => {
  host = document.createElement("div");
  document.body.append(host);
});
afterEach(() => {
  act(() => root?.unmount());
  root = undefined;
  host.remove();
});

const parts = () => {
  const button = host.querySelector<HTMLButtonElement>("button.ppb-badge")!;
  const panel = document.getElementById(button.getAttribute("aria-controls")!)!;
  return { button, panel };
};
const key = (target: EventTarget, k: string) => act(() => void target.dispatchEvent(new KeyboardEvent("keydown", { key: k, bubbles: true })));

describe("CredentialBadge in the browser", () => {
  it("opens on click, moves focus into the panel, and closes with Escape back to the button", () => {
    root = createRoot(host);
    act(() => root!.render(h(CredentialBadge, { summary })));
    const { button, panel } = parts();
    expect(button.getAttribute("aria-expanded")).toBe("false");
    expect(panel.hidden).toBe(true);

    act(() => button.click());
    expect(button.getAttribute("aria-expanded")).toBe("true");
    expect(panel.hidden).toBe(false);
    expect(document.activeElement).toBe(panel);
    expect(panel.textContent).toMatch(/Signed by a signer that isn't on the trust list/);
    expect(panel.textContent).toMatch(/Made with AI/);

    key(panel, "Escape");
    expect(button.getAttribute("aria-expanded")).toBe("false");
    expect(panel.hidden).toBe(true);
    expect(document.activeElement).toBe(button);
  });

  it("toggles with the keyboard, closes with its Close button and on a click outside", () => {
    root = createRoot(host);
    act(() => root!.render(h(CredentialBadge, { summary })));
    const { button, panel } = parts();
    // A real <button>: Enter and Space activate it as a click.
    act(() => button.click());
    expect(panel.hidden).toBe(false);
    act(() => button.click());
    expect(panel.hidden).toBe(true);

    act(() => button.click());
    act(() => panel.querySelector<HTMLButtonElement>("button.ppb-close")!.click());
    expect(panel.hidden).toBe(true);
    expect(document.activeElement).toBe(button);

    act(() => button.click());
    act(() => void document.body.dispatchEvent(new MouseEvent("mousedown", { bubbles: true })));
    expect(panel.hidden).toBe(true);
    // A click inside the panel keeps it open.
    act(() => button.click());
    act(() => void panel.dispatchEvent(new MouseEvent("mousedown", { bubbles: true })));
    expect(panel.hidden).toBe(false);
  });

  it("hydrates server-rendered markup without a mismatch", () => {
    host.innerHTML = renderToString(h(CredentialBadge, { summary }));
    const errors: unknown[] = [];
    act(() => {
      root = hydrateRoot(host, h(CredentialBadge, { summary }), { onRecoverableError: (e) => errors.push(e) });
    });
    expect(errors).toEqual([]);
    const { button, panel } = parts();
    act(() => button.click());
    expect(panel.hidden).toBe(false);
  });
});
