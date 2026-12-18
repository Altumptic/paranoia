import { useEffect, useRef, useState } from "react";

import { CODE_SIZES, DEFAULTS, effectiveHighContrast, readPrefs, SCALES, savePrefs, type Prefs } from "../prefs";
import { useStore } from "../store";
import { useTheme, type ThemePref } from "../theme";
import { useModal } from "./useModal";

const THEMES: { id: ThemePref; label: string }[] = [
  { id: "system", label: "System" },
  { id: "light", label: "Light" },
  { id: "dark", label: "Dark" },
];

/** View → Preferences: theme, high contrast, interface size and reduced motion. Kept on this machine only. */
export function PreferencesDialog() {
  const open = useStore((s) => s.prefsOpen);
  const [theme, setTheme] = useTheme();
  const [prefs, setPrefs] = useState<Prefs>(readPrefs);
  const ref = useRef<HTMLDivElement>(null);
  useModal(ref, open);

  useEffect(() => {
    if (!open) return;
    const key = (e: KeyboardEvent) => e.key === "Escape" && useStore.getState().set("prefsOpen", false);
    window.addEventListener("keydown", key);
    return () => window.removeEventListener("keydown", key);
  }, [open]);

  if (!open) return null;
  const close = () => useStore.getState().set("prefsOpen", false);
  const change = (p: Prefs) => {
    setPrefs(p);
    savePrefs(p);
  };
  return (
    <div className="modal-veil" onMouseDown={close}>
      <div ref={ref} className="modal prefs" role="dialog" aria-modal="true" aria-labelledby="prefs-title" onMouseDown={(e) => e.stopPropagation()}>
        <h2 className="modal-title" id="prefs-title">
          Preferences
        </h2>
        <div className="pref-row">
          <label id="pref-theme">Theme</label>
          <div className="pref-seg" role="radiogroup" aria-labelledby="pref-theme">
            {THEMES.map((t) => (
              <button key={t.id} role="radio" aria-checked={theme === t.id} className={`pref-seg-btn${theme === t.id ? " on" : ""}`} onClick={() => setTheme(t.id)}>
                {t.label}
              </button>
            ))}
          </div>
        </div>
        <div className="pref-row">
          <label htmlFor="pref-contrast">High contrast</label>
          <input id="pref-contrast" type="checkbox" checked={effectiveHighContrast(prefs)} onChange={(e) => change({ ...prefs, highContrast: e.target.checked })} />
        </div>
        <div className="pref-row">
          <label id="pref-size">Interface size</label>
          <div className="pref-seg" role="radiogroup" aria-labelledby="pref-size">
            {SCALES.map((s) => (
              <button key={s} role="radio" aria-checked={prefs.scale === s} className={`pref-seg-btn${prefs.scale === s ? " on" : ""}`} onClick={() => change({ ...prefs, scale: s })}>
                {Math.round(s * 100)}%
              </button>
            ))}
          </div>
        </div>
        <div className="pref-row">
          <label id="pref-code">Pseudocode text size</label>
          <div className="pref-seg" role="radiogroup" aria-labelledby="pref-code">
            {CODE_SIZES.map((s) => (
              <button key={s} role="radio" aria-checked={prefs.codeSize === s} className={`pref-seg-btn${prefs.codeSize === s ? " on" : ""}`} onClick={() => change({ ...prefs, codeSize: s })}>
                {s}
              </button>
            ))}
          </div>
        </div>
        <div className="pref-row">
          <label htmlFor="pref-motion">Reduce motion</label>
          <input id="pref-motion" type="checkbox" checked={prefs.reduceMotion} onChange={(e) => change({ ...prefs, reduceMotion: e.target.checked })} />
        </div>
        <p className="muted small">Saved on this computer only. High contrast starts on when the system asks for more contrast; Reset returns to that. Colours and typefaces otherwise follow the Paranoia brand.</p>
        <div className="modal-actions">
          <button className="btn sm" onClick={() => change(DEFAULTS)}>
            Reset
          </button>
          <button className="btn sm primary" onClick={close}>
            Done
          </button>
        </div>
      </div>
    </div>
  );
}
