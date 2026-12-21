import { useEffect, useRef, useState } from "react";

import { CODE_SIZES, DEFAULTS, effectiveHighContrast, readPrefs, SCALES, savePrefs, type Prefs } from "../prefs";
import { DEFAULT_ANALYSIS, MIN_STRING_LENGTHS, readAnalysisOptions, saveAnalysisOptions, type AnalysisOptions } from "../analysisOptions";
import { useStore } from "../store";
import { useTheme, type ThemePref } from "../theme";
import { LANGS, useT, type Key } from "../i18n";
import { useModal } from "./useModal";

const THEMES: { id: ThemePref; label: Key }[] = [
  { id: "system", label: "dlg.prefs.theme.system" },
  { id: "light", label: "dlg.prefs.theme.light" },
  { id: "dark", label: "dlg.prefs.theme.dark" },
];

/** Preferences: language, theme, high contrast, interface size, reduced motion and analysis options. Kept on this machine only. */
export function PreferencesDialog() {
  const t = useT();
  const open = useStore((s) => s.prefsOpen);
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
