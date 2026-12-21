import { useEffect, useRef, useState } from "react";

import { CREDITS, DESCRIPTION, LINKS, NAME_NOTE, REPORT_EMAIL, STANDARDS } from "../about";
import { desktop } from "../engine/client";
import { useStore } from "../store";
import { AppIcon } from "./Logo";
import { useModal } from "./useModal";

type Tab = "about" | "standards" | "credits";
const TABS: { id: Tab; label: string }[] = [
  { id: "about", label: "About" },
  { id: "standards", label: "Standards" },
  { id: "credits", label: "Credits" },
];

/** Help → About: what the program is, what runs where, the standards it is measured against, and who made what. */
export function AboutDialog() {
  const open = useStore((s) => s.aboutOpen);
  const [electron, setElectron] = useState<string | null>(null);
  const [tab, setTab] = useState<Tab>("about");
  const ref = useRef<HTMLDivElement>(null);
  useModal(ref, open);

  useEffect(() => {
    if (open && desktop) desktop.info().then((i) => setElectron(i.electron)).catch(() => setElectron(null));
    if (open) setTab("about");
  }, [open]);

  useEffect(() => {
    if (!open) return;
    const key = (e: KeyboardEvent) => e.key === "Escape" && useStore.getState().set("aboutOpen", false);
    window.addEventListener("keydown", key);
    return () => window.removeEventListener("keydown", key);
  }, [open]);

  if (!open) return null;
  const close = () => useStore.getState().set("aboutOpen", false);
  const link = (href: string, text: string) => (
    <a href={href} target="_blank" rel="noreferrer">
      {text}
    </a>
  );
  return (
    <div className="modal-veil" onMouseDown={close}>
      <div ref={ref} className="modal about" role="dialog" aria-modal="true" aria-label="About Terrako" onMouseDown={(e) => e.stopPropagation()}>
        <AppIcon size={72} />
        <h2 className="about-name">
          Terrako
        </h2>
        <div className="about-version mono">Version {__APP_VERSION__} · Early release</div>
        <div className="about-tabs" role="tablist">
          {TABS.map((t) => (
            <button key={t.id} role="tab" aria-selected={tab === t.id} className={`about-tab${tab === t.id ? " on" : ""}`} onClick={() => setTab(t.id)}>
              {t.label}
            </button>
          ))}
        </div>
        {tab === "about" && (
          <div className="about-pane">
            <p className="about-text">{DESCRIPTION}</p>
            <p className="about-text muted small">{NAME_NOTE}</p>
            <dl className="about-kv">
              <dt>Engine</dt>
              <dd>{desktop ? "native (Rust)" : "WebAssembly in this browser"}</dd>
              {electron && (
                <>
                  <dt>Electron</dt>
                  <dd className="mono">{electron}</dd>
                </>
              )}
              <dt>Network</dt>
              <dd>none by default, no telemetry. Only when you ask: Help → Check for updates (GitHub) and the AI assistant (the server you set)</dd>
              <dt>Licence</dt>
              <dd>Apache-2.0</dd>
              <dt>Documentation</dt>
              <dd>
                {link(LINKS.docs, "docs")} · {link(LINKS.architecture, "architecture")} · {link(LINKS.verification, "how it is verified")}
              </dd>
              <dt>Reports</dt>
              <dd>
                Vulnerabilities, corrections, fake copies: <span className="mono">{REPORT_EMAIL}</span> ({link(LINKS.security, "policy and PGP key")}). Bugs: {link(LINKS.issues, "GitHub issues")}. No usage data is collected, so there is nothing else to send.
              </dd>
              <dt>Privacy</dt>
              <dd>
                {link(LINKS.privacy, "what is stored and what is not")} · {link(LINKS.verify, "verify a download")}
              </dd>
              <dt>Project</dt>
              <dd>
                {link(LINKS.repo, "github.com/Altumptic/Terrako")} · {link(LINKS.changelog, "changes")} · {link(LINKS.roadmap, "roadmap")}
              </dd>
            </dl>
          </div>
        )}
        {tab === "standards" && (
          <div className="about-pane">
            <p className="muted small">A self-assessment, not a certification. Details: {link(LINKS.standards, "STANDARDS.md")}, {link(LINKS.psb, "PSB.md")} and the {link(LINKS.altumptic, "Altumptic standard")}.</p>
            <ul className="about-list">
              {STANDARDS.map((s) => (
                <li key={s.name}>
                  <div>
                    <strong>{s.name}</strong> <span className="about-badge">{s.status}</span>
                  </div>
                  <div className="muted small">{s.note}</div>
                </li>
              ))}
            </ul>
          </div>
        )}
        {tab === "credits" && (
          <div className="about-pane">
            <ul className="about-list">
              {CREDITS.map((c) => (
                <li key={c.name}>
                  <div>
                    <strong>{c.name}</strong> <span className="about-badge">{c.licence}</span>
                  </div>
                  <div className="muted small">{c.what}</div>
                </li>
              ))}
            </ul>
          </div>
        )}
        <div className="modal-actions">
          <span className="muted small">Esc to close</span>
          <button className="btn sm primary" onClick={close}>
            OK
          </button>
        </div>
      </div>
    </div>
  );
}
