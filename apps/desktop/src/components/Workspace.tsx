import { ArrowLeft, ArrowRight, Search } from "lucide-react";
import { useRef } from "react";

import { useT, type Key } from "../i18n";
import { withKeys } from "../shortcuts";
import { archLabel, fmtAddr, formatLabel, useStore, type CenterTab } from "../store";
import { useFacts, type Facts } from "../useFacts";
import { Console } from "./Console";
import { DebugPanel } from "./DebugPanel";
import { Inspector } from "./Inspector";
import { AppIcon } from "./Logo";
import { SettingsMenu } from "./MenuBar";
import { NavBand } from "./NavBand";
import { useAboutSentence } from "./overview/AboutHeading";
import { Sidebar } from "./Sidebar";
import { CallsView } from "./views/CallsView";
import { DisassemblyView } from "./views/DisassemblyView";
import { GraphView } from "./views/GraphView";
import { HexView } from "./views/HexView";
import { OverviewView } from "./views/OverviewView";
import { PseudocodeView } from "./views/PseudocodeView";

const TABS: { id: CenterTab; label: Key; key: string }[] = [
  { id: "overview", label: "tab.about", key: "1" },
  { id: "disasm", label: "tab.code", key: "2" },
  { id: "graph", label: "tab.graph", key: "3" },
  { id: "pseudo", label: "tab.pseudo", key: "4" },
  { id: "calls", label: "tab.calls", key: "5" },
  { id: "hex", label: "tab.bytes", key: "6" },
];

export function Workspace() {
  const facts = useFacts();
  const sidebarOpen = useStore((s) => s.sidebarOpen);
  const inspectorOpen = useStore((s) => s.inspectorOpen);
  return (
    <div className="workspace">
      <Header facts={facts} />
      <div className={`shell ${sidebarOpen ? "" : "no-side"} ${inspectorOpen ? "" : "no-insp"}`}>
        {sidebarOpen && <Sidebar />}
        <Stage facts={facts} />
        {inspectorOpen && <Inspector facts={facts} />}
      </div>
      <DebugPanel />
      <Console />
    </div>
  );
}

function Header({ facts }: { facts: Facts }) {
  const t = useT();
  const info = useStore((s) => s.info)!;
  const tab = useStore((s) => s.centerTab);
  const historyIndex = useStore((s) => s.historyIndex);
  const historyLength = useStore((s) => s.history.length);
  const st = useStore.getState;

  const section = facts.addr?.section ?? null;
  const fnName = facts.fn?.name ?? facts.addr?.name ?? null;
  const secInfo = section ? info.sections.find((s) => s.name === section || `${s.segment},${s.name}` === section) : undefined;

  return (
    <header className="topbar">
      <div className="brand-slot">
        <button className="brand" onClick={() => st().set("centerTab", "overview")} title={t("header.home")} aria-label={t("header.home")}>
          <AppIcon size={28} className="brand-mark" />
          <span className="brand-name">{t("app.name")}</span>
        </button>
      </div>

      <div className="crumb-slot">
        <button className="icon-btn" disabled={historyIndex <= 0} onClick={st().back} title={withKeys(t("header.back"), "Alt+←")} aria-label={t("header.back")}>
          <ArrowLeft size={15} aria-hidden="true" />
        </button>
        <button className="icon-btn" disabled={historyIndex >= historyLength - 1} onClick={st().forward} title={withKeys(t("header.forward"), "Alt+→")} aria-label={t("header.forward")}>
          <ArrowRight size={15} aria-hidden="true" />
        </button>
        <nav aria-label={t("header.breadcrumbs")} className="crumbs-nav">
          <ol className="crumbs">
            <li>
              <button className="crumb" aria-current={tab === "overview" ? "location" : undefined} onClick={() => st().set("centerTab", "overview")}>
                {info.file_name}
              </button>
            </li>
            {tab !== "overview" && section && (
              <li>
                <span className="crumb-sep" aria-hidden="true">
                  /
                </span>
                <button
                  className="crumb mono-crumb"
                  disabled={!secInfo?.vaddr}
                  onClick={() => secInfo?.vaddr && st().goto(secInfo.vaddr, { tab: secInfo.perms.x ? "disasm" : "hex" })}
                >
                  {section}
                </button>
              </li>
            )}
            {tab !== "overview" && fnName && (
              <li>
                <span className="crumb-sep" aria-hidden="true">
                  /
                </span>
                <button className="crumb" aria-current="location" onClick={() => facts.fn && st().goto(facts.fn.address)}>
                  {fnName}
                </button>
              </li>
            )}
          </ol>
        </nav>
      </div>

      <div className="topbar-right">
        <button className="search-field" onClick={() => st().set("paletteOpen", true)} aria-label={t("header.search.label")} title={`${info.file_name} · ${formatLabel(info.format)} · ${archLabel(info.arch)}`}>
          <Search size={15} aria-hidden="true" />
          <span className="search-text">{t("header.search.placeholder")}</span>
          <span className="kbd">{t("header.search.hint")}</span>
        </button>
        <SettingsMenu />
      </div>
    </header>
  );
}

function Stage({ facts }: { facts: Facts }) {
  const t = useT();
  const info = useStore((s) => s.info)!;
  const tab = useStore((s) => s.centerTab);
  const cursor = useStore((s) => s.cursor);
  const list = useRef<HTMLDivElement>(null);
  const st = useStore.getState;

  // The calls tab is not one of the five main views: it appears while it is open, and stays reachable with 5 and from the menu.
  const tabs = TABS.filter((x) => x.id !== "calls" || tab === "calls");
  const { fn, addr } = facts;

  const onTabKey = (e: React.KeyboardEvent) => {
    const i = tabs.findIndex((x) => x.id === tab);
    let n = -1;
    if (e.key === "ArrowRight") n = (i + 1) % tabs.length;
    else if (e.key === "ArrowLeft") n = (i - 1 + tabs.length) % tabs.length;
    else if (e.key === "Home") n = 0;
    else if (e.key === "End") n = tabs.length - 1;
    if (n < 0) return;
    e.preventDefault();
    st().set("centerTab", tabs[n].id);
    requestAnimationFrame(() => list.current?.querySelector<HTMLElement>('[role="tab"][tabindex="0"]')?.focus());
  };

  const overview = tab === "overview";
  const aboutSentence = useAboutSentence();
  const title = overview ? info.file_name : (fn?.name ?? addr?.name ?? (cursor != null ? fmtAddr(cursor, info) : ""));
  let sub: string;
  if (overview) {
    sub = aboutSentence;
  } else if (fn) {
    const calls = fn.xrefs === 0 ? t("fn.calledBy.none") : t("fn.calledBy", { count: fn.xrefs });
    sub = t("fn.summary", { size: t("fn.size", { count: fn.size }), calls });
  } else {
    sub = addr?.executable ? t("fn.outside.code") : t("fn.outside.data");
  }

  const rename = () => {
    if (cursor == null) return;
    const va = fn ? fn.address : cursor;
    st().set("dialog", { kind: "rename", va, initial: (fn ? fn.name : addr?.name) ?? "" });
  };

  return (
    <main className="stage" aria-label={title}>
      <div className="stage-head">
        <div className="stage-titles">
          <h1 className="stage-title">{title}</h1>
          <p className="stage-sub">{sub}</p>
        </div>
        {!overview && (
          <button className="btn" onClick={rename} disabled={cursor == null} title={withKeys(t("fn.rename"), "N")}>
            {t("fn.rename")}
          </button>
        )}
      </div>

      <div className="tabbar">
        <div className="tabs" role="tablist" aria-label={t("tab.label")} ref={list} onKeyDown={onTabKey}>
          {tabs.map((x) => (
            <button
              key={x.id}
              id={`tab-${x.id}`}
              role="tab"
              aria-selected={tab === x.id}
              aria-controls="stage-panel"
              tabIndex={tab === x.id ? 0 : -1}
              className={`tab ${tab === x.id ? "active" : ""}`}
              onClick={() => st().set("centerTab", x.id)}
              title={withKeys(t(x.label), x.key)}
            >
              {t(x.label)}
            </button>
          ))}
        </div>
        {cursor != null && !overview && (
          <span className="tab-cursor mono" title={t("header.cursor")}>
            {fmtAddr(cursor, info)}
          </span>
        )}
      </div>

      <div className="view" id="stage-panel" role="tabpanel" aria-labelledby={`tab-${tab}`}>
        {tab === "overview" && <OverviewView heading={false} />}
        {tab === "disasm" && <DisassemblyView />}
        {tab === "graph" && <GraphView />}
        {tab === "pseudo" && <PseudocodeView />}
        {tab === "calls" && <CallsView />}
        {tab === "hex" && <HexView />}
      </div>
      {/* The address-space map belongs to the byte view; the other screens stay quiet. */}
      {tab === "hex" && <NavBand />}
    </main>
  );
}
