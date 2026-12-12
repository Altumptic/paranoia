/** Display preferences kept on this machine (localStorage): interface size, reduced motion and high contrast. The theme has its own store. */

import { syncTitleBar } from "./theme";

const KEY = "paranoia.prefs";

export interface Prefs {
  /** Interface zoom, 0.85 – 1.4. */
  scale: number;
  reduceMotion: boolean;
  /** Pseudocode text size in px, 11 – 20. */
  codeSize: number;
  /** High contrast: true/false when chosen here, null to follow the system (prefers-contrast: more). */
  highContrast: boolean | null;
}

export const DEFAULTS: Prefs = { scale: 1, reduceMotion: false, codeSize: 13, highContrast: null };
export const CODE_SIZES = [11, 12, 13, 14, 16, 18, 20] as const;
export const SCALES = [0.85, 1, 1.15, 1.3, 1.4] as const;

export function readPrefs(): Prefs {
  try {
    const v = JSON.parse(localStorage.getItem(KEY) ?? "{}") as Partial<Prefs>;
    const scale = typeof v.scale === "number" && v.scale >= 0.85 && v.scale <= 1.4 ? v.scale : DEFAULTS.scale;
    const codeSize = typeof v.codeSize === "number" && v.codeSize >= 11 && v.codeSize <= 20 ? v.codeSize : DEFAULTS.codeSize;
    const highContrast = typeof v.highContrast === "boolean" ? v.highContrast : null;
    return { scale, reduceMotion: v.reduceMotion === true, codeSize, highContrast };
  } catch {
    return DEFAULTS;
  }
}

const contrastMedia = typeof window !== "undefined" ? window.matchMedia("(prefers-contrast: more)") : null;

/** Whether high contrast is in effect: the saved choice, else the system setting. */
export function effectiveHighContrast(p: Prefs): boolean {
  return p.highContrast ?? contrastMedia?.matches ?? false;
}

export function applyPrefs(p: Prefs) {
  const root = document.documentElement;
  root.style.setProperty("zoom", String(p.scale));
  root.style.setProperty("--pseudo-size", `${p.codeSize}px`);
  if (effectiveHighContrast(p)) root.setAttribute("data-contrast", "high");
  else root.removeAttribute("data-contrast");
  syncTitleBar();
  if (p.reduceMotion) root.setAttribute("data-motion", "reduce");
  else root.removeAttribute("data-motion");
}

export function savePrefs(p: Prefs) {
  try {
    localStorage.setItem(KEY, JSON.stringify(p));
  } catch {
    /* storage unavailable: the choice lasts until the window closes */
  }
  applyPrefs(p);
}

export function initPrefs() {
  applyPrefs(readPrefs());
  contrastMedia?.addEventListener("change", () => applyPrefs(readPrefs()));
}
