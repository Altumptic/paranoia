import { useEffect, useRef, useState } from "react";

import {
  CODE_SIZES,
  DEFAULTS,
  effectiveHighContrast,
  readPrefs,
  SCALES,
  savePrefs,
  type DefaultTabPref,
  type Prefs,
  type PseudoModePref,
} from "../prefs";
import { DEFAULT_ANALYSIS, MIN_STRING_LENGTHS, readAnalysisOptions, saveAnalysisOptions, type AnalysisOptions } from "../analysisOptions";
import { desktop, type AiSettings } from "../engine/client";
import { fmtAddr, useStore } from "../store";
import { useTheme, type ThemePref } from "../theme";
import { useModal } from "./useModal";

type PrefTab = "appearance" | "analysis" | "ai";

const THEMES: { id: ThemePref; label: string }[] = [
  { id: "system", label: "System" },
  { id: "light", label: "Light" },
  { id: "dark", label: "Dark" },
];

const DEFAULT_TABS: { id: DefaultTabPref; label: string }[] = [
  { id: "overview", label: "Overview & Triage" },
  { id: "disasm", label: "Disassembly" },
  { id: "pseudo", label: "Pseudocode" },
];

const PSEUDO_MODES: { id: PseudoModePref; label: string }[] = [
  { id: "cssa", label: "C·SSA" },
  { id: "c", label: "C" },
  { id: "ssa", label: "SSA" },
];

/** View → Preferences: Appearance, Analysis, and AI & Agents settings. Kept on this machine only. */
export function PreferencesDialog() {
  const open = useStore((s) => s.prefsOpen);
  const info = useStore((s) => s.info);
  const noreturn = useStore((s) => s.annotations.noreturn_functions);
  const noreturnList = noreturn ?? [];
  const [tab, setTab] = useState<PrefTab>("appearance");
  const [theme, setTheme] = useTheme();
  const [prefs, setPrefs] = useState<Prefs>(readPrefs);
  const [analysis, setAnalysis] = useState<AnalysisOptions>(readAnalysisOptions);
  const [aiStatus, setAiStatus] = useState<AiSettings | null>(null);
  const ref = useRef<HTMLDivElement>(null);
  useModal(ref, open);

  useEffect(() => {
    if (!open) return;
    if (desktop?.ai) {
      desktop.ai
        .get()
        .then(setAiStatus)
        .catch(() => setAiStatus(null));
    }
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
      <div
        ref={ref}
        className="modal prefs"
        role="dialog"
        aria-modal="true"
        aria-labelledby="prefs-title"
        onMouseDown={(e) => e.stopPropagation()}
      >
        <h2 className="modal-title" id="prefs-title">
          Preferences
        </h2>

        <div className="pref-tabs" role="tablist" aria-label="Settings sections">
          <button
            type="button"
            role="tab"
            aria-selected={tab === "appearance"}
            className={`pref-tab${tab === "appearance" ? " on" : ""}`}
            onClick={() => setTab("appearance")}
          >
            Appearance
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={tab === "analysis"}
            className={`pref-tab${tab === "analysis" ? " on" : ""}`}
            onClick={() => setTab("analysis")}
          >
            Analysis
          </button>
          {desktop && (
            <button
              type="button"
              role="tab"
              aria-selected={tab === "ai"}
              className={`pref-tab${tab === "ai" ? " on" : ""}`}
              onClick={() => setTab("ai")}
            >
              AI &amp; Agents
            </button>
          )}
        </div>

        {tab === "appearance" && (
          <>
            <div className="pref-row">
              <label id="pref-theme">Theme</label>
              <div className="pref-seg" role="radiogroup" aria-labelledby="pref-theme">
                {THEMES.map((t) => (
                  <button
                    key={t.id}
                    type="button"
                    role="radio"
                    aria-checked={theme === t.id}
                    className={`pref-seg-btn${theme === t.id ? " on" : ""}`}
                    onClick={() => setTheme(t.id)}
                  >
                    {t.label}
                  </button>
                ))}
              </div>
            </div>
            <div className="pref-row">
              <label htmlFor="pref-contrast">High contrast</label>
              <input
                id="pref-contrast"
                type="checkbox"
                checked={effectiveHighContrast(prefs)}
                onChange={(e) => change({ ...prefs, highContrast: e.target.checked })}
              />
            </div>
            <div className="pref-row">
              <label id="pref-size">Interface size</label>
              <div className="pref-seg" role="radiogroup" aria-labelledby="pref-size">
                {SCALES.map((s) => (
                  <button
                    key={s}
                    type="button"
                    role="radio"
                    aria-checked={prefs.scale === s}
                    className={`pref-seg-btn${prefs.scale === s ? " on" : ""}`}
                    onClick={() => change({ ...prefs, scale: s })}
                  >
                    {Math.round(s * 100)}%
                  </button>
                ))}
              </div>
            </div>
            <div className="pref-row">
              <label id="pref-code">Pseudocode text size</label>
              <div className="pref-seg" role="radiogroup" aria-labelledby="pref-code">
                {CODE_SIZES.map((s) => (
                  <button
                    key={s}
                    type="button"
                    role="radio"
                    aria-checked={prefs.codeSize === s}
                    className={`pref-seg-btn${prefs.codeSize === s ? " on" : ""}`}
                    onClick={() => change({ ...prefs, codeSize: s })}
                  >
                    {s}
                  </button>
                ))}
              </div>
            </div>
            <div className="pref-row">
              <label htmlFor="pref-motion">Reduce motion</label>
              <input
                id="pref-motion"
                type="checkbox"
                checked={prefs.reduceMotion}
                onChange={(e) => change({ ...prefs, reduceMotion: e.target.checked })}
              />
            </div>
            <div className="pref-row">
              <label id="pref-default-tab">Default opening view</label>
              <div className="pref-seg" role="radiogroup" aria-labelledby="pref-default-tab">
                {DEFAULT_TABS.map((t) => (
                  <button
                    key={t.id}
                    type="button"
                    role="radio"
                    aria-checked={prefs.defaultTab === t.id}
                    className={`pref-seg-btn${prefs.defaultTab === t.id ? " on" : ""}`}
                    onClick={() => change({ ...prefs, defaultTab: t.id })}
                  >
                    {t.label}
                  </button>
                ))}
              </div>
            </div>
            <div className="pref-row">
              <label htmlFor="pref-bytes">Show opcode bytes by default</label>
              <input
                id="pref-bytes"
                type="checkbox"
                checked={prefs.showBytesDefault}
                onChange={(e) => change({ ...prefs, showBytesDefault: e.target.checked })}
              />
            </div>
          </>
        )}

        {tab === "analysis" && (
          <>
            <div className="pref-row">
              <label htmlFor="pref-gapScan">Find unreferenced functions</label>
              <input
                id="pref-gapScan"
                type="checkbox"
                checked={analysis.gapScan}
                onChange={(e) => tune({ ...analysis, gapScan: e.target.checked })}
              />
            </div>
            <div className="pref-row">
              <label htmlFor="pref-librarySignatures">Name library functions</label>
              <input
                id="pref-librarySignatures"
                type="checkbox"
                checked={analysis.librarySignatures}
                onChange={(e) => tune({ ...analysis, librarySignatures: e.target.checked })}
              />
            </div>
            <div className="pref-row">
              <label htmlFor="pref-ssaVariables">Split pseudocode variables</label>
              <input
                id="pref-ssaVariables"
                type="checkbox"
                checked={analysis.ssaVariables}
                onChange={(e) => tune({ ...analysis, ssaVariables: e.target.checked })}
              />
            </div>
            <div className="pref-row">
              <label htmlFor="pref-ssaFacts">Hide dead assignments</label>
              <input
                id="pref-ssaFacts"
                type="checkbox"
                checked={analysis.ssaFacts}
                onChange={(e) => tune({ ...analysis, ssaFacts: e.target.checked })}
              />
            </div>
            <div className="pref-row">
              <label id="pref-strings">Shortest string</label>
              <div className="pref-seg" role="radiogroup" aria-labelledby="pref-strings">
                {MIN_STRING_LENGTHS.map((n) => (
                  <button
                    key={n}
                    type="button"
                    role="radio"
                    aria-checked={analysis.minStringLength === n}
                    className={`pref-seg-btn${analysis.minStringLength === n ? " on" : ""}`}
                    onClick={() => tune({ ...analysis, minStringLength: n })}
                  >
                    {n}
                  </button>
                ))}
              </div>
            </div>
            <div className="pref-row">
              <label id="pref-pseudo-mode">Default pseudocode view</label>
              <div className="pref-seg" role="radiogroup" aria-labelledby="pref-pseudo-mode">
                {PSEUDO_MODES.map((m) => (
                  <button
                    key={m.id}
                    type="button"
                    role="radio"
                    aria-checked={prefs.defaultPseudoMode === m.id}
                    className={`pref-seg-btn${prefs.defaultPseudoMode === m.id ? " on" : ""}`}
                    onClick={() => change({ ...prefs, defaultPseudoMode: m.id })}
                  >
                    {m.label}
                  </button>
                ))}
              </div>
            </div>
            {info && (
              <>
                <h3 className="pref-section">Non-returning functions (this file)</h3>
                {noreturnList.length === 0 ? (
                  <p className="muted small">None marked. Right-click a function in Disassembly to mark it non-returning.</p>
                ) : (
                  <ul className="pref-noreturn">
                    {noreturnList.map((va) => (
                      <li key={va}>
                        <span className="mono">{fmtAddr(va, info)}</span>
                        <button type="button" className="btn sm" onClick={() => void useStore.getState().setNoreturn(va, false)}>
                          Remove
                        </button>
                      </li>
                    ))}
                  </ul>
                )}
              </>
            )}
          </>
        )}

        {tab === "ai" && desktop && (
          <div className="pref-ai-pane">
            <div className="card pref-ai-card">
              <div className="card-title">Direct AI assistant</div>
              {aiStatus?.endpoint ? (
                <div className="small">
                  <div>
                    Endpoint: <span className="mono">{aiStatus.host}</span> ({aiStatus.local ? "local" : "remote"})
                  </div>
                  <div>
                    Model: <span className="mono">{aiStatus.model || "not chosen"}</span>
                  </div>
                  <div className="muted">
                    Redaction: strings {aiStatus.redactStrings ? "on" : "off"} · IPs {aiStatus.redactIps ? "on" : "off"}
                  </div>
                </div>
              ) : (
                <div className="muted small">Off — configure a local (Ollama, LM Studio, llama.cpp) or hosted model server.</div>
              )}
              <div className="pref-ai-actions">
                <button
                  type="button"
                  className="btn sm primary"
                  onClick={() => {
                    close();
                    useStore.getState().set("aiSettingsOpen", true);
                  }}
                >
                  Assistant settings…
                </button>
                <button
                  type="button"
                  className="btn sm"
                  onClick={() => {
                    close();
                    useStore.getState().set("ledgerOpen", true);
                  }}
                >
                  Disclosure ledger…
                </button>
              </div>
            </div>

            <div className="card pref-ai-card">
              <div className="card-title">External agents (REA &amp; MCP)</div>
              <p className="muted small">
                Generate safe-by-default configurations for REA (<code>paranoia query</code>) and MCP clients (Claude Code, Cursor, Gemini CLI, OpenCode,
                Codex).
              </p>
              <div className="pref-ai-actions">
                <button
                  type="button"
                  className="btn sm"
                  onClick={() => {
                    close();
                    useStore.getState().set("agentConnectOpen", true);
                  }}
                >
                  Connect REA / MCP…
                </button>
              </div>
            </div>
          </div>
        )}

        <p className="muted small">
          Saved on this computer only. High contrast starts on when the system asks for more contrast; Reset returns to that. Colours and typefaces otherwise
          follow the Paranoia brand.
        </p>
        <div className="modal-actions">
          <button
            type="button"
            className="btn sm"
            onClick={() => {
              change(DEFAULTS);
              tune(DEFAULT_ANALYSIS);
            }}
          >
            Reset
          </button>
          <button type="button" className="btn sm primary" onClick={close}>
            Done
          </button>
        </div>
      </div>
    </div>
  );
}
