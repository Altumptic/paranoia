/**
 * The report the assistant's file triage sends, and the parts of the engine's packer reasons.
 * Only type imports, so scripts/annotate.test.mjs runs this file as is.
 */
import type { TriageReport } from "./engine/types";

export type PackerReason =
  | { id: "packerSection" | "wx"; name: string }
  | { id: "highEntropy" | "elevatedEntropy"; name: string; value: string }
  | { id: "fileEntropy"; value: string; imports: string }
  | { id: "noImports" };

/** Reads back a reason written by crates/paranoia-core/src/triage.rs; null for one it does not know. */
export function packerReason(text: string): PackerReason | null {
  let m: RegExpExecArray | null;
  if ((m = /^Known packer section `([\s\S]*)`$/.exec(text))) return { id: "packerSection", name: m[1] };
  if ((m = /^Executable section `([\s\S]*)` has (high|elevated) entropy \(([\d.]+)\)$/.exec(text))) return { id: m[2] === "high" ? "highEntropy" : "elevatedEntropy", name: m[1], value: m[3] };
  if ((m = /^Section `([\s\S]*)` is writable and executable \(W\+X\)$/.exec(text))) return { id: "wx", name: m[1] };
  if ((m = /^Whole-file entropy is ([\d.]+) with only (\d+) imports$/.exec(text))) return { id: "fileEntropy", value: m[1], imports: m[2] };
  if (text === "No imports and elevated code entropy") return { id: "noImports" };
  return null;
}

/** One line, bounded: names that come from the file must not add lines of their own to the report. */
// eslint-disable-next-line no-control-regex
const line = (s: string, max = 200) => s.replace(/[\x00-\x1f\x7f\u2028\u2029]+/g, " ").slice(0, max);
/** Free text from the file is quoted and escaped: that is how the redactor finds it. */
const quoted = (s: string, max = 200) => JSON.stringify(s.slice(0, max));

/** A packer reason for the model, with the section name (chosen by the file's author) quoted. */
function reasonLine(text: string): string {
  const m = /^([^`]*)`([\s\S]*)`([^`]*)$/.exec(text);
  return m ? `${m[1]}${quoted(m[2])}${line(m[3])}` : line(text);
}

export function triageText(file: { name: string; format: string; arch: string; bits: number }, rep: TriageReport): string {
  const tc = rep.toolchain;
  const lines: string[] = [
    `File: ${line(file.name)} (${file.format}, ${file.arch}, ${file.bits}-bit)`,
    `Toolchain: ${line(tc.language)} (${line(tc.compiler ?? "unknown")}${tc.version ? " " + quoted(tc.version, 80) : ""}, confidence ${tc.confidence})`,
    ...(tc.module ? [`Module: ${quoted(tc.module)}`] : []),
    `Packer verdict: ${rep.packer.level} — ${rep.packer.summary} (max exec entropy ${rep.packer.max_exec_entropy.toFixed(2)})`,
    ...rep.packer.reasons.map((r) => `  - ${reasonLine(r)}`),
    `Functions: ${rep.functions.total} total (${rep.functions.user} user, ${rep.functions.library} library, ${rep.functions.thunks} thunks, ${rep.functions.named} named)`,
  ];
  if (rep.capabilities.length > 0) {
    lines.push("", "Capabilities:");
    for (const c of rep.capabilities) lines.push(`  [${c.severity}] ${c.category}: ${c.matches.map((m) => `${line(m.name)} (${m.callers}x)`).join(", ")}`);
  }
  if (rep.top_strings.length > 0) {
    lines.push("", "Top strings:");
    for (const st of rep.top_strings.slice(0, 15)) lines.push(`  ${st.xrefs}x${st.tags.length ? ` [${st.tags.join(",")}]` : ""} ${JSON.stringify(st.value)}`);
  }
  if (rep.top_functions.length > 0) {
    lines.push("", "Top user functions:");
    for (const fn of rep.top_functions.slice(0, 15)) {
      lines.push(`  0x${fn.address.toString(16)} ${line(fn.name)} (${fn.instructions} insn, ${fn.xrefs} xrefs)${fn.capabilities.length ? ` | ${fn.capabilities.join(", ")}` : ""}`);
    }
  }
  return lines.join("\n");
}
