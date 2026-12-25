/** Pure rules for marking and commenting functions. No imports, so scripts/annotate.test.mjs runs this file as is. */

/**
 * The address "Mark as non-returning" applies to. On a `call` it is the called function (null for a call
 * without a direct target: the analysis cannot use a mark there); anywhere else it is the start of the
 * function that contains the line. The analysis only matches marks against function and call-target addresses.
 */
export function noreturnTarget(ins: { flow: string; target: number | null } | null, functionStart: number | null): number | null {
  if (ins?.flow === "call") return ins.target;
  return functionStart;
}

/**
 * The comment after saving an assistant answer: an existing comment is kept and the answer added after
 * it, in full, on one line. Null when there is nothing new to save.
 */
export function withAnswer(existing: string | undefined, answer: string): string | null {
  const add = answer.replace(/\s+/g, " ").trim();
  if (!add) return null;
  const old = (existing ?? "").trim();
  if (!old) return add;
  return old.includes(add) ? null : `${old} | ${add}`;
}
