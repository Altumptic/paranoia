/** Display preferences kept on this machine (localStorage): interface size and reduced motion. The theme has its own store. */

const KEY = "paranoia.prefs";

export interface Prefs {
  /** Interface zoom, 0.85 – 1.4. */
  scale: number;
  reduceMotion: boolean;
}

export const DEFAULTS: Prefs = { scale: 1, reduceMotion: false };
export const SCALES = [0.85, 1, 1.15, 1.3, 1.4] as const;

export function readPrefs(): Prefs {
  try {
    const v = JSON.parse(localStorage.getItem(KEY) ?? "{}") as Partial<Prefs>;
    const scale = typeof v.scale === "number" && v.scale >= 0.85 && v.scale <= 1.4 ? v.scale : DEFAULTS.scale;
    return { scale, reduceMotion: v.reduceMotion === true };
  } catch {
    return DEFAULTS;
  }
}

export function applyPrefs(p: Prefs) {
  const root = document.documentElement;
  root.style.setProperty("zoom", String(p.scale));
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
}
