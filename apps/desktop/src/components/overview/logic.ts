/**
 * Pure logic of the "Про файл" screen: everything here is derived from the engine's own data (headers,
 * mitigations, sections, hashes, entropy map, function list). Nothing is guessed: when the engine does not
 * report something, the helper returns null or an empty list and the view shows nothing or a neutral text.
 * No imports except types, so scripts/overview.test.mjs can run this file as is.
 */
import type { BinaryInfo, FunctionSummary, Mitigation, Perms, Section } from "../../engine/types";

/* ---------------------------------------------------------------- numbers */

export interface SizeUnits {
  b: string;
  kb: string;
  mb: string;
}

/** 95,3 КБ style size. `locale` decides the decimal separator. */
export function formatSize(n: number, units: SizeUnits, locale: string): string {
  const f = (v: number, d: number) => v.toLocaleString(locale, { minimumFractionDigits: d, maximumFractionDigits: d });
  if (n < 1024) return `${f(n, 0)} ${units.b}`;
  if (n < 1024 * 1024) return `${f(n / 1024, 1)} ${units.kb}`;
  return `${f(n / 1024 / 1024, 1)} ${units.mb}`;
}

/* ---------------------------------------------------------------- functions */

/** Automatic names given by the engine to functions nobody named (same rule as explain.ts; this file must stay import-free). */
export const isAutoName = (name: string) => /^sub_[0-9a-f]+$/i.test(name);

export interface FunctionCounts {
  total: number;
  named: number;
  library: number;
}

export function functionCounts(functions: readonly FunctionSummary[]): FunctionCounts {
  let named = 0;
  let library = 0;
  for (const f of functions) {
    if (!isAutoName(f.name)) named++;
    if (f.library || f.is_import_thunk) library++;
  }
  return { total: functions.length, named, library };
}

/* ---------------------------------------------------------------- what the program is */

export type KindNoun = "program" | "library" | "dotnetProgram" | "dotnetLibrary" | "object" | "core" | "file";
export type OsName = "windows" | "linux" | "macos";

/** Maps the engine's (English) kind string to a plain noun; unknown kinds become the neutral "file". */
export function kindNoun(kind: string): KindNoun {
  const k = kind.toLowerCase();
  if (k.includes(".net")) return k.includes("dll") ? "dotnetLibrary" : "dotnetProgram";
  if (k.includes("dynamic-link") || k.includes("shared object") || k.includes("dynamic library")) return "library";
  if (k.includes("core dump")) return "core";
  if (k.includes("relocatable") || k.includes("object file")) return "object";
  if (k.includes("executable") || k.includes("bundle")) return "program";
  return "file";
}

export function osOf(format: string): OsName | null {
  return format === "pe" ? "windows" : format === "elf" ? "linux" : format === "macho" ? "macos" : null;
}

export interface ProgramFacts {
  noun: KindNoun;
  os: OsName | null;
  bits: number;
  arch: string;
  /** Entropy of the whole file is in the "looks compressed or encrypted" range. */
  packedLooking: boolean;
}

export function programFacts(info: Pick<BinaryInfo, "kind" | "format" | "bits" | "arch" | "entropy">, archName: string): ProgramFacts {
  return { noun: kindNoun(info.kind), os: osOf(info.format), bits: info.bits, arch: archName, packedLooking: info.entropy >= 7.2 };
}

/* ---------------------------------------------------------------- protections */

export type ProtectionId =
  | "pie" | "nx" | "relro" | "relroPartial" | "canary" | "fortify" | "aslr" | "highEntropyVa" | "cfg" | "safeseh"
  | "forceIntegrity" | "appContainer" | "signature" | "arc" | "unknown";

export interface Protection {
  id: ProtectionId;
  /** Technical name, shown as secondary grey text. */
  tech: string;
  enabled: boolean;
  /** Engine's own name of the mitigation, used as the plain text when the id is unknown. */
  rawName: string;
}

/** Entries of `mitigations` that describe the file rather than a protection. */
const NOT_PROTECTIONS = new Set(["Stripped", "Encrypted"]);

const KNOWN: Record<string, { id: ProtectionId; tech: string }> = {
  "PIE": { id: "pie", tech: "PIE" },
  "NX": { id: "nx", tech: "NX" },
  "NX stack": { id: "nx", tech: "NX stack" },
  "NX heap": { id: "nx", tech: "NX heap" },
  "DEP / NX": { id: "nx", tech: "DEP" },
  "RELRO": { id: "relro", tech: "RELRO" },
  "Stack canary": { id: "canary", tech: "canary" },
  "FORTIFY_SOURCE": { id: "fortify", tech: "FORTIFY" },
  "ASLR": { id: "aslr", tech: "ASLR" },
  "High-entropy VA": { id: "highEntropyVa", tech: "High-entropy ASLR" },
  "Control Flow Guard": { id: "cfg", tech: "CFG" },
  "SafeSEH / No SEH": { id: "safeseh", tech: "SafeSEH" },
  "Force integrity": { id: "forceIntegrity", tech: "Force integrity" },
  "AppContainer": { id: "appContainer", tech: "AppContainer" },
  "Authenticode": { id: "signature", tech: "Authenticode" },
  "Code signature": { id: "signature", tech: "Code signature" },
  "ARC": { id: "arc", tech: "ARC" },
};

/** The protections the engine reports, in its order. Missing ones stay in the list with enabled = false. */
export function protections(mitigations: readonly Mitigation[]): Protection[] {
  const out: Protection[] = [];
  for (const m of mitigations) {
    if (NOT_PROTECTIONS.has(m.name)) continue;
    const k = KNOWN[m.name];
    let id: ProtectionId = k?.id ?? "unknown";
    // The engine's detail tells Full from Partial RELRO; only a partial one gets its own wording.
    if (id === "relro" && m.enabled && /partial/i.test(m.detail)) id = "relroPartial";
    out.push({ id, tech: k?.tech ?? m.name, enabled: m.enabled, rawName: m.name });
  }
  return out;
}

export function protectionCount(list: readonly Protection[]): { have: number; total: number } {
  return { have: list.filter((p) => p.enabled).length, total: list.length };
}

/* ---------------------------------------------------------------- sections */

export type SectionKind =
  | "code" | "rodata" | "data" | "bss" | "imports" | "exports" | "reloc" | "resources" | "tls" | "unwind" | "got"
  | "symbols" | "dynamic" | "interp" | "comment" | "initArrays" | "debug" | "plt";

const SECTION_KIND: Record<string, SectionKind> = {
  ".text": "code", ".code": "code", ".init": "code", ".fini": "code", "code": "code",
  ".plt": "plt", ".plt.got": "plt", ".plt.sec": "plt", ".stubs": "plt",
  ".rodata": "rodata", ".rdata": "rodata", ".const": "rodata", ".cstring": "rodata", ".data.rel.ro": "rodata",
  ".data": "data", "data": "data",
  ".bss": "bss", "bss": "bss",
  ".idata": "imports",
  ".edata": "exports",
  ".reloc": "reloc",
  ".rsrc": "resources",
  ".tls": "tls", ".tdata": "tls", ".tbss": "tls",
  ".pdata": "unwind", ".xdata": "unwind", ".eh_frame": "unwind", ".eh_frame_hdr": "unwind", ".gcc_except_table": "unwind",
  ".got": "got", ".got.plt": "got",
  ".symtab": "symbols", ".strtab": "symbols", ".dynsym": "symbols", ".dynstr": "symbols", ".shstrtab": "symbols",
  ".dynamic": "dynamic",
  ".interp": "interp",
  ".comment": "comment",
  ".init_array": "initArrays", ".fini_array": "initArrays", ".ctors": "initArrays", ".dtors": "initArrays",
};

/** Plain-language kind of a section by its well-known name (Mach-O "__text" style names are normalised), or null. */
export function sectionKind(name: string): SectionKind | null {
  const n = name.toLowerCase().replace(/^__/, ".");
  if (SECTION_KIND[n]) return SECTION_KIND[n];
  if (n.startsWith(".debug") || n.startsWith(".zdebug")) return "debug";
  if (n.startsWith(".rela.") || n.startsWith(".rel.")) return "reloc";
  return null;
}

/** When the name is unknown the description comes from the real permissions instead. */
export type SectionFallback = "exec" | "writable" | "readonly";
export function sectionFallback(p: Perms): SectionFallback {
  return p.x ? "exec" : p.w ? "writable" : "readonly";
}

export interface SectionRow {
  name: string;
  size: number;
  kind: SectionKind | null;
  fallback: SectionFallback;
  perms: Perms;
  vaddr: number;
  offset: number;
  rawSize: number;
  index: number;
}

/** The `limit` largest sections that occupy memory, back in address order, plus how many were left out. */
export function mainSections(sections: readonly Section[], limit = 8): { rows: SectionRow[]; hidden: number } {
  const all: SectionRow[] = sections
    .map((s, index) => ({
      name: s.name,
      size: s.vsize > 0 ? s.vsize : s.raw_size,
      kind: sectionKind(s.name),
      fallback: sectionFallback(s.perms),
      perms: s.perms,
      vaddr: s.vaddr,
      offset: s.offset,
      rawSize: s.raw_size,
      index,
    }))
    .filter((r) => r.size > 0 && r.vaddr !== 0);
  const top = [...all].sort((a, b) => b.size - a.size || a.index - b.index).slice(0, limit);
  top.sort((a, b) => a.vaddr - b.vaddr || a.index - b.index);
  return { rows: top, hidden: all.length - top.length };
}

export function accessWords(p: Perms): ("r" | "w" | "x")[] {
  const out: ("r" | "w" | "x")[] = [];
  if (p.r) out.push("r");
  if (p.w) out.push("w");
  if (p.x) out.push("x");
  return out;
}

/** The section that holds `addr` in memory, if any (used to tint the matching part of the entropy chart). */
export function sectionAt(sections: readonly Section[], addr: number | null): Section | null {
  if (addr == null) return null;
  return sections.find((s) => s.raw_size > 0 && s.vsize > 0 && addr >= s.vaddr && addr < s.vaddr + s.vsize) ?? null;
}

/* ---------------------------------------------------------------- entropy chart */

/** Averages the engine's entropy map into at most `n` bars (never more bars than samples). */
export function entropyBars(map: readonly number[], n = 64): number[] {
  if (map.length === 0) return [];
  const bars = Math.min(n, map.length);
  const out: number[] = [];
  for (let i = 0; i < bars; i++) {
    const a = Math.floor((i * map.length) / bars);
    const b = Math.max(a + 1, Math.floor(((i + 1) * map.length) / bars));
    let sum = 0;
    for (let j = a; j < b; j++) sum += map[j];
    out.push(sum / (b - a));
  }
  return out;
}

/** The bars [from, to) that cover a file range; null if the range is empty or the file is empty. */
export function barRange(offset: number, length: number, fileSize: number, bars: number): [number, number] | null {
  if (length <= 0 || fileSize <= 0 || bars <= 0) return null;
  const from = Math.min(bars - 1, Math.floor((offset / fileSize) * bars));
  const to = Math.min(bars, Math.max(from + 1, Math.ceil(((offset + length) / fileSize) * bars)));
  return [from, to];
}

/** Entropy at or above this (of 8) is drawn in the accent colour, below it in grey. */
export const ENTROPY_HIGH = 4;
/** What the engine's summary calls "looks compressed or encrypted". */
export const ENTROPY_PACKED = 7.2;

/* ---------------------------------------------------------------- fingerprint and start hints */

export function shortHash(h: string): string {
  return h.length > 16 ? `${h.slice(0, 8)}…${h.slice(-5)}` : h;
}

export interface FingerprintRow {
  id: "sha256" | "md5";
  value: string;
  short: string;
}

/** SHA-256 and MD5 are computed by the engine while loading the file; nothing is computed here. */
export function fingerprint(h: { sha256: string; md5: string }): FingerprintRow[] {
  const rows: FingerprintRow[] = [];
  if (h.sha256) rows.push({ id: "sha256", value: h.sha256, short: shortHash(h.sha256) });
  if (h.md5) rows.push({ id: "md5", value: h.md5, short: shortHash(h.md5) });
  return rows;
}

export interface StartFacts {
  /** Address of a function really called "main", else null. */
  mainAddr: number | null;
  /** Entry point of the file, if it has one. */
  entry: number | null;
  unnamed: number;
  strings: number | null;
}

/** The facts the "З чого почати" panel (the shell's Inspector) builds its three hints from. */
export function startFacts(info: Pick<BinaryInfo, "entry">, functions: readonly FunctionSummary[], strings: number | null): StartFacts {
  const main = functions.find((f) => f.name === "main" || f.name === "_main" || f.name === "wmain" || f.name === "WinMain");
  return {
    mainAddr: main ? main.address : null,
    entry: info.entry ? info.entry : null,
    unnamed: functions.filter((f) => isAutoName(f.name)).length,
    strings,
  };
}
