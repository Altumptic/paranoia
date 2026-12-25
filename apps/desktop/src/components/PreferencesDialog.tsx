import { useEffect, useRef, useState } from "react";

import { CODE_SIZES, DEFAULTS, effectiveHighContrast, readPrefs, SCALES, savePrefs, type DefaultTabPref, type Prefs, type PseudoModePref } from "../prefs";
import { DEFAULT_ANALYSIS, MIN_STRING_LENGTHS, readAnalysisOptions, saveAnalysisOptions, type AnalysisOptions } from "../analysisOptions";
import { desktop } from "../engine/client";
import { fmtAddr, useStore } from "../store";
import { useTheme, type ThemePref } from "../theme";
import { LANGS, useT, type Key } from "../i18n";
import { useModal } from "./useModal";

const THEMES: { id: ThemePref; label: Key }[] = [
  { id: "system", label: "dlg.prefs.theme.system" },
  { id: "light", label: "dlg.prefs.theme.light" },
  { id: "dark", label: "dlg.prefs.theme.dark" },
];

const START_TABS: { id: DefaultTabPref; label: Key }[] = [
  { id: "overview", label: "tab.about" },
  { id: "disasm", label: "tab.code" },
  { id: "pseudo", label: "tab.pseudo" },
];

const PSEUDO_MODES: { id: PseudoModePref; label: string }[] = [
  { id: "cssa", label: "C·SSA" },
  { id: "c", label: "C" },
  { id: "ssa", label: "SSA" },
];

/** Preferences: language, theme, high contrast, interface size, reduced motion and analysis options. Kept on this machine only. */
export function PreferencesDialog() {
  const t = useT();
  const open = useStore((s) => s.prefsOpen);
  const info = useStore((s) => s.info);
  const noreturn = useStore((s) => s.annotations.noreturn_functions) ?? [];
  const [theme, setTheme] = useTheme();
  const [prefs, setPrefs] = useState<Prefs>(readPrefs);
  const ref = useRef<HTMLDivElement>(null);
  const [analysis, setAnalysis] = useState<AnalysisOptions>(readAnalysisOptions);
  useModal(ref, open);

  useEffect(() => {
    if (!open) return;
    const key = (e: KeyboardEvent) => {
      if (e.key !== "Escape") return;
      useStore.getState().set("prefsOpen", false);
      void useStore.getState().applyAnalysisOptions();
    };
    window.addEventListener("keydown", key);
    return () => window.removeEventListener("keydown", key);
  }, [open]);

  if (!open) return null;
  // Analysis options take effect when the dialog closes, so that several changes cost one re-analysis.
  const close = () => {
    useStore.getState().set("prefsOpen", false);
    void useStore.getState().applyAnalysisOptions();
  };
  const tune = (o: AnalysisOptions) => {
    setAnalysis(o);
    saveAnalysisOptions(o);
  };
  const change = (p: Prefs) => {
    setPrefs(p);
    savePrefs(p);
  };
  /** Closes this dialog first: only one dialog is open at a time. */
  const openInstead = (dialog: "aiSettingsOpen" | "agentConnectOpen" | "ledgerOpen") => {
    close();
    useStore.getState().set(dialog, true);
  };
  return (
    <div className="modal-veil" onMouseDown={close}>
      <div ref={ref} className="modal prefs" role="dialog" aria-modal="true" aria-labelledby="prefs-title" onMouseDown={(e) => e.stopPropagation()}>
        <h2 className="modal-title" id="prefs-title">
          {t("dlg.prefs.title")}
        </h2>
        <h3 className="pref-section">{t("dlg.prefs.look")}</h3>
        <div className="pref-row">
          <label id="pref-lang">{t("pref.language")}</label>
          <div className="pref-seg" role="radiogroup" aria-labelledby="pref-lang">
            {LANGS.map((l) => (
              <button key={l} role="radio" aria-checked={prefs.lang === l} lang={l} className={`pref-seg-btn${prefs.lang === l ? " on" : ""}`} onClick={() => change({ ...prefs, lang: l })}>
                {t(l === "uk" ? "lang.uk" : "lang.en")}
              </button>
            ))}
          </div>
        </div>
        <div className="pref-row">
          <label id="pref-theme">
            {t("dlg.prefs.theme")} <span className="tech">{t("dlg.prefs.theme.tech")}</span>
          </label>
          <div className="pref-seg" role="radiogroup" aria-labelledby="pref-theme">
            {THEMES.map((th) => (
              <button key={th.id} role="radio" aria-checked={theme === th.id} className={`pref-seg-btn${theme === th.id ? " on" : ""}`} onClick={() => setTheme(th.id)}>
                {t(th.label)}
              </button>
            ))}
          </div>
        </div>
        <div className="pref-row">
          <label id="pref-size">{t("dlg.prefs.size")}</label>
          <div className="pref-seg" role="radiogroup" aria-labelledby="pref-size">
            {SCALES.map((s) => (
              <button key={s} role="radio" aria-checked={prefs.scale === s} className={`pref-seg-btn${prefs.scale === s ? " on" : ""}`} onClick={() => change({ ...prefs, scale: s })}>
                {Math.round(s * 100)}%
              </button>
            ))}
          </div>
        </div>
        <div className="pref-row">
          <label id="pref-code">
            {t("dlg.prefs.codeSize")} <span className="tech">{t("dlg.prefs.codeSize.tech")}</span>
          </label>
          <div className="pref-seg" role="radiogroup" aria-labelledby="pref-code">
            {CODE_SIZES.map((s) => (
              <button key={s} role="radio" aria-checked={prefs.codeSize === s} className={`pref-seg-btn${prefs.codeSize === s ? " on" : ""}`} onClick={() => change({ ...prefs, codeSize: s })}>
                {s}
              </button>
            ))}
          </div>
        </div>
        <div className="pref-row">
          <label htmlFor="pref-contrast">
            {t("dlg.prefs.contrast")} <span className="tech">{t("dlg.prefs.contrast.tech")}</span>
          </label>
          <input id="pref-contrast" type="checkbox" checked={effectiveHighContrast(prefs)} onChange={(e) => change({ ...prefs, highContrast: e.target.checked })} />
        </div>
        <div className="pref-row">
          <label htmlFor="pref-motion">
            {t("dlg.prefs.motion")} <span className="tech">{t("dlg.prefs.motion.tech")}</span>
          </label>
          <input id="pref-motion" type="checkbox" checked={prefs.reduceMotion} onChange={(e) => change({ ...prefs, reduceMotion: e.target.checked })} />
        </div>
        <div className="pref-row">
          <label id="pref-start">{t("dlg.prefs.startTab")}</label>
          <div className="pref-seg" role="radiogroup" aria-labelledby="pref-start">
            {START_TABS.map((m) => (
              <button key={m.id} role="radio" aria-checked={prefs.defaultTab === m.id} className={`pref-seg-btn${prefs.defaultTab === m.id ? " on" : ""}`} onClick={() => change({ ...prefs, defaultTab: m.id })}>
                {t(m.label)}
              </button>
            ))}
          </div>
        </div>
        <div className="pref-row">
          <label id="pref-pseudo">{t("dlg.prefs.pseudoMode")}</label>
          <div className="pref-seg" role="radiogroup" aria-labelledby="pref-pseudo">
            {PSEUDO_MODES.map((m) => (
              <button key={m.id} role="radio" aria-checked={prefs.defaultPseudoMode === m.id} className={`pref-seg-btn${prefs.defaultPseudoMode === m.id ? " on" : ""}`} onClick={() => change({ ...prefs, defaultPseudoMode: m.id })}>
                {m.label}
              </button>
            ))}
          </div>
        </div>
        <div className="pref-row">
          <label htmlFor="pref-bytes">{t("dlg.prefs.showBytes")}</label>
          <input id="pref-bytes" type="checkbox" checked={prefs.showBytesDefault} onChange={(e) => change({ ...prefs, showBytesDefault: e.target.checked })} />
        </div>
        <h3 className="pref-section">{t("dlg.prefs.analysis")}</h3>
        <div className="pref-row">
          <label htmlFor="pref-gapScan">{t("dlg.prefs.gapScan")}</label>
          <input id="pref-gapScan" type="checkbox" checked={analysis.gapScan} onChange={(e) => tune({ ...analysis, gapScan: e.target.checked })} />
        </div>
        <div className="pref-row">
          <label htmlFor="pref-librarySignatures">{t("dlg.prefs.libSig")}</label>
          <input id="pref-librarySignatures" type="checkbox" checked={analysis.librarySignatures} onChange={(e) => tune({ ...analysis, librarySignatures: e.target.checked })} />
        </div>
        <div className="pref-row">
          <label htmlFor="pref-ssaVariables">
            {t("dlg.prefs.ssaVars")} <span className="tech">{t("dlg.prefs.ssaVars.tech")}</span>
          </label>
          <input id="pref-ssaVariables" type="checkbox" checked={analysis.ssaVariables} onChange={(e) => tune({ ...analysis, ssaVariables: e.target.checked })} />
        </div>
        <div className="pref-row">
          <label htmlFor="pref-ssaFacts">
            {t("dlg.prefs.ssaFacts")} <span className="tech">{t("dlg.prefs.ssaFacts.tech")}</span>
          </label>
          <input id="pref-ssaFacts" type="checkbox" checked={analysis.ssaFacts} onChange={(e) => tune({ ...analysis, ssaFacts: e.target.checked })} />
        </div>
        <div className="pref-row">
          <label id="pref-strings">{t("dlg.prefs.minString")}</label>
          <div className="pref-seg" role="radiogroup" aria-labelledby="pref-strings">
            {MIN_STRING_LENGTHS.map((n) => (
              <button key={n} role="radio" aria-checked={analysis.minStringLength === n} className={`pref-seg-btn${analysis.minStringLength === n ? " on" : ""}`} onClick={() => tune({ ...analysis, minStringLength: n })}>
                {n}
              </button>
            ))}
          </div>
        </div>
        {info && noreturn.length > 0 && (
          <div className="pref-row">
            <span>{t("dlg.prefs.noreturn")}</span>
            <div className="pref-noreturn">
              {noreturn.map((va) => (
                <button key={va} type="button" className="btn sm" title={t("m.unmarkNoreturn")} onClick={() => void useStore.getState().setNoreturn(va, false)}>
                  <span className="mono">{fmtAddr(va, info)}</span> ×
                </button>
              ))}
            </div>
          </div>
        )}
        {desktop && (
          <>
            <h3 className="pref-section">{t("dlg.prefs.agents")}</h3>
            <div className="pref-buttons">
              <button type="button" className="btn sm" onClick={() => openInstead("aiSettingsOpen")}>
                {t("m.aiSettings")}
              </button>
              <button type="button" className="btn sm" onClick={() => openInstead("agentConnectOpen")}>
                {t("m.aiConnect")}
              </button>
              <button type="button" className="btn sm" onClick={() => openInstead("ledgerOpen")}>
                {t("m.aiLedger")}
              </button>
            </div>
          </>
        )}
        <p className="muted small">{t("dlg.prefs.note")}</p>
        <div className="modal-actions">
          <button className="btn sm" onClick={() => { change(DEFAULTS); tune(DEFAULT_ANALYSIS); }}>
            {t("dlg.prefs.reset")}
          </button>
          <button className="btn sm primary" onClick={close}>
            {t("dlg.done")}
          </button>
        </div>
      </div>
    </div>
  );
}
