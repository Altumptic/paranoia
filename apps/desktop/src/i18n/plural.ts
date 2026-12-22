/** CLDR plural categories as far as the interface needs them. Ukrainian: one / few / many; English: one / other. */
export type PluralCategory = "one" | "few" | "many" | "other";

/** The plural category of `n` in `lang` ("uk" or "en"). Non-integers are "other" (uk) so that "1,5 байта" style text stays correct. */
export function pluralCategory(lang: "uk" | "en", n: number): PluralCategory {
  if (lang === "en") return n === 1 ? "one" : "other";
  if (!Number.isInteger(n)) return "other";
  const a = Math.abs(n);
  const m10 = a % 10;
  const m100 = a % 100;
  if (m10 === 1 && m100 !== 11) return "one";
  if (m10 >= 2 && m10 <= 4 && (m100 < 12 || m100 > 14)) return "few";
  return "many";
}

/** Order in which a missing form falls back: the wanted one, then the commonest ones. */
export function pluralFallback(cat: PluralCategory): PluralCategory[] {
  return [cat, "other", "many", "one"];
}
