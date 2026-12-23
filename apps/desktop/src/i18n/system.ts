import type { Lang } from "./types";

/** The interface language for a system language tag ("uk-UA", "en-GB", …) until the person chooses one. */
export function langFor(tag: string | undefined): Lang {
  return tag?.toLowerCase().split("-")[0] === "uk" ? "uk" : "en";
}
