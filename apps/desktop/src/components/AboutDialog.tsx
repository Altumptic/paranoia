import { useEffect, useRef, useState } from "react";

import { CREDITS, DESCRIPTION, LINKS, NAME_NOTE, REPORT_EMAIL, STANDARDS } from "../about";
import { desktop } from "../engine/client";
import { useT, type Key } from "../i18n";
import { useStore } from "../store";
import { AppIcon } from "./Logo";
import { useModal } from "./useModal";

type Tab = "about" | "standards" | "credits";
const TABS: { id: Tab; label: Key }[] = [
  { id: "about", label: "about.tab.about" },
  { id: "standards", label: "about.tab.standards" },
  { id: "credits", label: "about.tab.credits" },
];

/** Help → About: what the program is, what runs where, the standards it is measured against, and who made what. */
export function AboutDialog() {
  const t = useT();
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
      <div ref={ref} className="modal about" role="dialog" aria-modal="true" aria-label={t("m.about")} onMouseDown={(e) => e.stopPropagation()}>
        <AppIcon size={72} />
        <h2 className="about-name">
          Terrako
        </h2>
        <div className="about-version mono">{t("about.version", { version: __APP_VERSION__ })} · {t("about.early")}</div>
        <div className="about-tabs" role="tablist" aria-label={t("about.tabs")}>
          {TABS.map((tb) => (
            <button key={tb.id} role="tab" aria-selected={tab === tb.id} className={`about-tab${tab === tb.id ? " on" : ""}`} onClick={() => setTab(tb.id)}>
              {t(tb.label)}
            </button>
          ))}
        </div>
        {tab === "about" && (
          <div className="about-pane">
            <p className="about-text">{t(DESCRIPTION)}</p>
            <p className="about-text muted small">{t(NAME_NOTE)}</p>
            <dl className="about-kv">
              <dt>{t("about.engine")}</dt>
              <dd>{desktop ? t("about.engine.native") : t("about.engine.wasm")}</dd>
              {electron && (
                <>
                  <dt>
                    <code>Electron</code>
                  </dt>
                  <dd className="mono">{electron}</dd>
                </>
              )}
              <dt>{t("about.network")}</dt>
              <dd>{t("about.network.text")}</dd>
              <dt>{t("about.licence")}</dt>
              <dd>Apache-2.0</dd>
              <dt>{t("about.docs")}</dt>
              <dd>
                {link(LINKS.docs, t("about.link.docs"))} · {link(LINKS.architecture, t("about.link.architecture"))} · {link(LINKS.verification, t("about.link.verification"))}
              </dd>
              <dt>{t("about.reports")}</dt>
              <dd>
                {t("about.reports.text1")} <span className="mono">{REPORT_EMAIL}</span> ({link(LINKS.security, t("about.link.policy"))}). {t("about.reports.text2")} {link(LINKS.issues, "GitHub Issues")}. {t("about.reports.text3")}
              </dd>
              <dt>{t("about.privacy")}</dt>
              <dd>
                {link(LINKS.privacy, t("about.link.privacy"))} · {link(LINKS.verify, t("about.link.verify"))}
              </dd>
              <dt>{t("about.project")}</dt>
              <dd>
                {link(LINKS.repo, "github.com/Altumptic/Terrako")} · {link(LINKS.changelog, t("about.link.changes"))} · {link(LINKS.roadmap, t("about.link.roadmap"))}
              </dd>
            </dl>
          </div>
        )}
        {tab === "standards" && (
          <div className="about-pane">
            <p className="muted small">{t("about.standards.note")} {link(LINKS.standards, "STANDARDS.md")}, {link(LINKS.psb, "PSB.md")}, {link(LINKS.altumptic, t("about.link.altumptic"))}.</p>
            <ul className="about-list">
              {STANDARDS.map((s) => (
                <li key={s.note}>
                  <div>
                    <strong>{t(s.name)}</strong> <span className="about-badge">{t(s.status)}</span>
                  </div>
                  <div className="muted small">{t(s.note)}</div>
                </li>
              ))}
            </ul>
          </div>
        )}
        {tab === "credits" && (
          <div className="about-pane">
            <ul className="about-list">
              {CREDITS.map((c) => (
                <li key={c.what}>
                  <div>
                    <strong>{t(c.name)}</strong> <span className="about-badge">{c.licence}</span>
                  </div>
                  <div className="muted small">{t(c.what)}</div>
                </li>
              ))}
            </ul>
          </div>
        )}
        <div className="modal-actions">
          <span className="muted small">{t("about.escClose")}</span>
          <button className="btn sm primary" onClick={close}>
            {t("common.ok")}
          </button>
        </div>
      </div>
    </div>
  );
}
