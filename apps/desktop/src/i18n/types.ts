/** A dictionary entry: plain text or plural forms. `{name}` is replaced by a parameter; `{count}` selects the plural form. */
export interface PluralForms {
  one: string;
  few?: string;
  many?: string;
  other?: string;
}
export type Entry = string | PluralForms;
export type Lang = "uk" | "en";
export const LANGS: readonly Lang[] = ["uk", "en"];
export type Params = Record<string, string | number>;
