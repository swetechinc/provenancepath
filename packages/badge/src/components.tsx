import { useCallback, useEffect, useId, useRef, useState, type ReactNode, type Ref } from "react";
import type { CredentialState, CredentialSummary, SummaryStep } from "./summary.js";
import { actionLabel, describe, describeAi, formatDate as defaultFormatDate, relationshipLabel } from "./summary.js";

type Level = 2 | 3 | 4 | 5 | 6;
type HeadingTag = "h2" | "h3" | "h4" | "h5" | "h6";
const tag = (level: number): HeadingTag => `h${Math.min(6, Math.max(2, level))}` as HeadingTag;
const cx = (...names: Array<string | undefined | false>) => names.filter(Boolean).join(" ");

/**
 * A neutral, generic mark drawn here (a circle with a check, an "i" or an
 * "!"). It is deliberately not the C2PA "CR" Content Credentials icon, which
 * has its own usage rules.
 */
export function CredentialIcon({ state, size = 16 }: { state: CredentialState; size?: number }) {
  const mark =
    state === "verified" ? (
      <path d="M7.5 12.5l3 3 6-6.5" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" />
    ) : state === "changed" || state === "expired" ? (
      <>
        <path d="M12 7v6" stroke="currentColor" strokeWidth="2" strokeLinecap="round" />
        <circle cx="12" cy="16.75" r="1.25" fill="currentColor" />
      </>
    ) : state === "none" ? (
      <path d="M8 12h8" stroke="currentColor" strokeWidth="2" strokeLinecap="round" />
    ) : (
      <>
        <circle cx="12" cy="7.75" r="1.25" fill="currentColor" />
        <path d="M12 11v6" stroke="currentColor" strokeWidth="2" strokeLinecap="round" />
      </>
    );
  return (
    <svg className="ppb-icon" width={size} height={size} viewBox="0 0 24 24" aria-hidden="true" focusable="false">
      <circle cx="12" cy="12" r="10" fill="none" stroke="currentColor" strokeWidth="2" />
      {mark}
    </svg>
  );
}

export interface CredentialPanelProps {
  summary: CredentialSummary;
  /** The panel's id, for a button's aria-controls. */
  id?: string;
  /** The level of the panel's heading (default 3); its sections use the next level. */
  headingLevel?: Level;
  /** How dates read. The default is the same on server and client: 2026-02-10 19:19 UTC. */
  formatDate?: (iso: string) => string;
  /** When given, the panel shows a Close button that calls it. */
  onClose?: () => void;
  hidden?: boolean;
  className?: string;
  /** A ref to the panel element (a prop rather than ref, so it works the same on React 18 and 19). */
  panelRef?: Ref<HTMLDivElement>;
}

function Step({ step, formatDate }: { step: SummaryStep; formatDate: (iso: string) => string }) {
  const facts = [
    step.signer ? `signed by ${step.signer}` : step.missing ? "credential not in this file" : undefined,
    step.app ? `made with ${step.app}` : undefined,
  ].filter(Boolean);
  return (
    <li className="ppb-step" data-depth={Math.min(step.depth, 5)}>
      <span className="ppb-step-rel">{relationshipLabel(step.relationship)}:</span> {step.title ?? "untitled"}
      {facts.length ? <> · {facts.join(" · ")}</> : null}
      {step.time ? (
        <>
          {" "}
          · <time dateTime={step.time}>{formatDate(step.time)}</time>
        </>
      ) : null}
      {step.actions.length ? <div className="ppb-step-actions">{step.actions.map((a) => actionLabel(a.action)).join(", ")}</div> : null}
    </li>
  );
}

/** The details of a Content Credential: its state, how the content was made, who signed it, its history and any warnings. */
export function CredentialPanel({ summary, id, headingLevel = 3, formatDate = defaultFormatDate, onClose, hidden, className, panelRef }: CredentialPanelProps) {
  const base = useId();
  const headingId = `${base}-title`;
  const text = describe(summary);
  const ai = describeAi(summary);
  const H = tag(headingLevel);
  const H2 = tag(headingLevel + 1);
  const hasCredential = summary.state !== "none" && summary.state !== "unchecked";
  const earlier = summary.history.slice(1);
  const facts: Array<[string, ReactNode]> = [];
  if (hasCredential) {
    if (summary.signer?.name) facts.push(["Signed by", summary.signer.name]);
    if (summary.signer?.issuer) facts.push(["Certificate from", summary.signer.issuer]);
    if (summary.issued) facts.push([summary.timestamp === "trusted" ? "Signed on" : "Signed on, as the signer states", <time dateTime={summary.issued}>{formatDate(summary.issued)}</time>]);
    if (summary.app) facts.push(["Made with", summary.app]);
    if (summary.title) facts.push(["Title", summary.title]);
  }
  return (
    <div
      ref={panelRef}
      id={id}
      className={cx("ppb-panel", className)}
      data-state={summary.state}
      role="group"
      aria-labelledby={headingId}
      tabIndex={-1}
      hidden={hidden}
    >
      <div className="ppb-head">
        <H id={headingId} className="ppb-title">
          Content Credentials
        </H>
        {onClose ? (
          <button type="button" className="ppb-close" onClick={onClose}>
            Close
          </button>
        ) : null}
      </div>
      <p className="ppb-status">
        <CredentialIcon state={summary.state} size={20} />
        <strong>{text.headline}</strong>
      </p>
      <p className="ppb-detail">{text.detail}</p>
      {ai ? (
        <section className="ppb-section ppb-ai" aria-labelledby={`${base}-ai`}>
          <H2 id={`${base}-ai`}>How it was made</H2>
          <p>
            <strong>{ai.label}</strong>
            {ai.detail && ai.detail !== ai.label ? <>: {ai.detail}</> : null}
          </p>
          {ai.notes.map((n) => (
            <p key={n} className="ppb-note">
              {n}
            </p>
          ))}
        </section>
      ) : null}
      {facts.length ? (
        <dl className="ppb-facts">
          {facts.map(([k, v]) => (
            <div key={k}>
              <dt>{k}</dt>
              <dd>{v}</dd>
            </div>
          ))}
        </dl>
      ) : null}
      {hasCredential && summary.actions.length ? (
        <section className="ppb-section" aria-labelledby={`${base}-actions`}>
          <H2 id={`${base}-actions`}>What was done</H2>
          <ul>
            {summary.actions.map((a, i) => (
              <li key={i}>
                {actionLabel(a.action)}
                {a.softwareAgent ? ` with ${a.softwareAgent}` : ""}
              </li>
            ))}
          </ul>
        </section>
      ) : null}
      {hasCredential && summary.ingredients.length ? (
        <section className="ppb-section" aria-labelledby={`${base}-ingredients`}>
          <H2 id={`${base}-ingredients`}>Made from</H2>
          <ul>
            {summary.ingredients.map((g, i) => (
              <li key={i}>
                {g.title ?? "untitled"} ({relationshipLabel(g.relationship).toLowerCase()}, {g.hasCredential ? "with its own Content Credentials" : "without Content Credentials"})
              </li>
            ))}
          </ul>
        </section>
      ) : null}
      {hasCredential && earlier.length ? (
        <section className="ppb-section" aria-labelledby={`${base}-history`}>
          <H2 id={`${base}-history`}>History</H2>
          <ol className="ppb-history">
            {earlier.map((s, i) => (
              <Step key={i} step={s} formatDate={formatDate} />
            ))}
          </ol>
        </section>
      ) : null}
      {summary.warnings.length ? (
        <section className="ppb-section ppb-warnings" aria-labelledby={`${base}-warnings`}>
          <H2 id={`${base}-warnings`}>Notes</H2>
          <ul>
            {summary.warnings.map((w, i) => (
              <li key={i}>{w}</li>
            ))}
          </ul>
        </section>
      ) : null}
    </div>
  );
}

export interface CredentialBadgeProps {
  summary: CredentialSummary;
  /** Render nothing for a file with no credential (default false: the badge says "No Content Credentials"). */
  hideWhenNone?: boolean;
  /** Start with the panel open. */
  defaultOpen?: boolean;
  headingLevel?: Level;
  formatDate?: (iso: string) => string;
  className?: string;
}

/**
 * A small pill that says what the file's Content Credential shows, and opens
 * the details panel. A real button with aria-expanded and aria-controls; Escape
 * or a click outside closes the panel, and focus moves into the panel on open
 * and back to the button on close.
 */
export function CredentialBadge({ summary, hideWhenNone = false, defaultOpen = false, headingLevel, formatDate, className }: CredentialBadgeProps) {
  const [open, setOpen] = useState(defaultOpen);
  const panelId = `${useId()}-panel`;
  const root = useRef<HTMLDivElement>(null);
  const button = useRef<HTMLButtonElement>(null);
  const panel = useRef<HTMLDivElement>(null);
  const focusPanel = useRef(false);

  const close = useCallback((refocus: boolean) => {
    setOpen(false);
    if (refocus) button.current?.focus();
  }, []);

  useEffect(() => {
    if (!open) return;
    if (focusPanel.current) {
      focusPanel.current = false;
      panel.current?.focus();
    }
    const doc = root.current?.ownerDocument;
    if (!doc) return;
    const inside = (n: unknown) => !!root.current && n instanceof Node && root.current.contains(n);
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") close(inside(doc.activeElement));
    };
    const onDown = (e: Event) => {
      if (!inside(e.target)) close(false);
    };
    doc.addEventListener("keydown", onKey);
    doc.addEventListener("mousedown", onDown);
    doc.addEventListener("touchstart", onDown);
    return () => {
      doc.removeEventListener("keydown", onKey);
      doc.removeEventListener("mousedown", onDown);
      doc.removeEventListener("touchstart", onDown);
    };
  }, [open, close]);

  if (hideWhenNone && summary.state === "none") return null;
  const text = describe(summary);
  return (
    <div ref={root} className={cx("ppb", className)} data-state={summary.state}>
      <button
        ref={button}
        type="button"
        className="ppb-badge"
        aria-label={text.label}
        aria-expanded={open}
        aria-controls={panelId}
        onClick={() => {
          focusPanel.current = !open;
          setOpen(!open);
        }}
      >
        <span className="ppb-badge-label">
          <CredentialIcon state={summary.state} />
          <span className="ppb-badge-text">{summary.state === "none" ? "No Content Credentials" : "Content Credentials"}</span>
        </span>
        {text.badge ? <span className="ppb-badge-state">{text.badge}</span> : null}
      </button>
      <CredentialPanel
        id={panelId}
        summary={summary}
        hidden={!open}
        onClose={() => close(true)}
        panelRef={panel}
        {...(headingLevel ? { headingLevel } : {})}
        {...(formatDate ? { formatDate } : {})}
      />
    </div>
  );
}

export interface CredentialMediaProps {
  summary: CredentialSummary;
  /** The media to show. Ignored when children are given. */
  src?: string;
  alt?: string;
  /** What src is (default image). */
  kind?: "image" | "video" | "audio";
  /** Your own media element, instead of src. */
  children?: ReactNode;
  className?: string;
  /** Props for the badge. */
  badge?: Omit<CredentialBadgeProps, "summary">;
}

/** Media with the badge over its corner (below it, for audio). */
export function CredentialMedia({ summary, src, alt = "", kind = "image", children, className, badge }: CredentialMediaProps) {
  const media = children ?? (kind === "video" ? <video src={src} controls /> : kind === "audio" ? <audio src={src} controls /> : <img src={src} alt={alt} />);
  return (
    <figure className={cx("ppb-media", className)} data-kind={kind}>
      {media}
      <CredentialBadge summary={summary} {...badge} className={cx("ppb-media-badge", badge?.className)} />
    </figure>
  );
}
