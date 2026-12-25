/**
 * The interface language. Ukrainian is primary, English is the fallback and stays available in Preferences
 * (Мова / Language). Usage in a component:
 *
 *   const t = useT();
 *   <button>{t("fn.rename")}</button>
 *   t("fn.size", { count: 309 })   // plural form chosen by `count`
 *
 * Outside React use the module-level `t`. Keys are a compile-time union (`Key`), so a typo is a type error.
 * The language is kept in prefs (prefs.ts) and pushed here by `setLang`; consumers re-render through
 * useSyncExternalStore.
 */
import { useMemo, useSyncExternalStore } from "react";

import { en } from "./en";
import { pluralCategory, pluralFallback } from "./plural";
import { langFor } from "./system";
import { LANGS, type Entry, type Lang, type Params } from "./types";
import { uk, type Key } from "./uk";

export type { Key, Lang, Params };
export { LANGS, pluralCategory };

/** The language of the system, until the person chooses one in the preferences. */
export const DEFAULT_LANG: Lang = langFor(typeof navigator === "undefined" ? undefined : navigator.language);
const DICTS: Record<Lang, Record<string, Entry>> = { uk, en };

let current: Lang = DEFAULT_LANG;
const listeners = new Set<() => void>();

export function isLang(v: unknown): v is Lang {
  return v === "uk" || v === "en";
}

export function getLang(): Lang {
  return current;
}

/** Switches the language, marks <html lang> for the browser and screen readers and re-renders every useT() consumer. */
export function setLang(lang: Lang) {
  if (typeof document !== "undefined") document.documentElement.lang = lang;
  if (lang === current) return;
  current = lang;
  listeners.forEach((l) => l());
}

function subscribe(l: () => void) {
  listeners.add(l);
  return () => listeners.delete(l);
}

function pick(entry: Entry, lang: Lang, count: number | undefined): string {
  if (typeof entry === "string") return entry;
  const cat = pluralCategory(lang, count ?? 1);
  for (const c of pluralFallback(cat)) {
    const s = entry[c];
    if (s !== undefined) return s;
  }
  return entry.one;
}

function fill(text: string, params: Params | undefined): string {
  if (!params) return text;
  return text.replace(/\{(\w+)\}/g, (m, name: string) => (name in params ? String(params[name]) : m));
}

/** Translates `key` into `lang` (default: the current language), falling back to English, then to the key itself. */
export function translate(lang: Lang, key: Key, params?: Params): string {
  const entry = DICTS[lang][key] ?? DICTS.en[key];
  if (entry === undefined) return key;
  const count = typeof params?.count === "number" ? params.count : undefined;
  return fill(pick(entry, DICTS[lang][key] !== undefined ? lang : "en", count), params);
}

export function t(key: Key, params?: Params): string {
  return translate(current, key, params);
}

export type TFunction = typeof t;

/** React hook: returns `t` bound to the current language and re-renders the component when the language changes. */
export function useT(): TFunction {
  const lang = useSyncExternalStore(subscribe, getLang, getLang);
  // A new function per language, so that useMemo/useEffect lists that depend on `t` refresh too.
  return useMemo(() => (key: Key, params?: Params) => translate(lang, key, params), [lang]);
}

/** The current language as reactive state. */
export function useLang(): Lang {
  return useSyncExternalStore(subscribe, getLang, getLang);
}
