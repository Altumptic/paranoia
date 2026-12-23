import { create } from "zustand";

import { readAnalysisOptions } from "./analysisOptions";
import { readPrefs } from "./prefs";
import type { DebugSnapshot } from "./debug";
import { desktop, getBackend, Session, type OpenSource, type PluginInfo, type RecentFile } from "./engine/client";
import { memory, type DiffReport } from "./engine/memory";
import { pickFile } from "./files";
import { t } from "./i18n";
import { runScript } from "./scripting";
import type { AnalysisStats, Annotations, BinaryInfo, FunctionSummary, InsnPatch, Instruction, SearchKind, TriageReport } from "./engine/types";

export type SidebarTab = "functions" | "names" | "imports" | "exports" | "strings" | "sections" | "symbols" | "classes" | "types" | "bookmarks";
export type CenterTab = "overview" | "disasm" | "graph" | "pseudo" | "calls" | "hex";

export interface Toast {
  id: number;
  kind: "info" | "error" | "success";
  text: string;
}

interface State {
  session: Session | null;
  info: BinaryInfo | null;
  stats: AnalysisStats | null;
  triage: TriageReport | null;
  functions: FunctionSummary[];
  /** Path on disk (desktop only), used for "recent files". */
  path: string | null;

  loading: { name: string; phase: string } | null;
  recent: RecentFile[];

  cursor: number | null;
  history: number[];
  historyIndex: number;

  sidebarTab: SidebarTab;
  centerTab: CenterTab;
  sidebarOpen: boolean;
  inspectorOpen: boolean;
  paletteOpen: boolean;
  showBytes: boolean;
  /** Bumped after edits so views refetch. */
  revision: number;
  toasts: Toast[];
  dialog: null | { kind: "rename" | "comment" | "bookmark" | "struct" | "enum" | "vartype" | "varname" | "proto" | "region" | "gdb" | "assemble"; va: number; initial: string; value?: number; ins?: Instruction; varName?: string };
  annotations: Annotations;
  search: SearchKind | null;
  menuOpen: boolean;
  aboutOpen: boolean;
  prefsOpen: boolean;
  shortcutsOpen: boolean;
  /** Help → Check for updates (desktop app only). */
  updateOpen: boolean;
  aiSettingsOpen: boolean;
  /** Assistant → Connect REA / MCP dialog. */
  agentConnectOpen: boolean;
  /** Assistant → Disclosure ledger dialog. */
  ledgerOpen: boolean;
  /** Analysis → Function memory dialog. */
  memoryOpen: boolean;
  /** Analysis → Compare with another file: the second file and the match report. */
  compare: null | { other: Session; name: string; report: DiffReport };
  assistant: null | {
    title: string;
    /** The first question as the model got it (English), for follow-ups. */
    asked: string;
    fn: string;
    va: number | null;
    state: "busy" | "done" | "error";
    text: string;
    name: { name: string; reason: string } | null;
    host: string;
    local: boolean;
    /** The conversation after the first answer: follow-up questions and answers. */
    chat?: { role: "user" | "assistant"; content: string }[];
    /** A follow-up is waiting for its answer. */
    asking?: boolean;
  };
  /** Assistant → Name many functions…: suggestions for functions that still have automatic names. */
  batchName: null | BatchName;
  plugins: { dir: string; list: PluginInfo[]; errors: { id: string; error: string }[] };
  /** Token text highlighted across views (IDA's yellow highlight). */
  highlight: string | null;
  /** Address whose cross references are shown in the X dialog. */
  xrefsFor: number | null;
  contextMenu: null | { x: number; y: number; va: number; ins: Instruction | null };
  consoleOpen: boolean;
  debugOpen: boolean;
  debug: DebugSnapshot | null;
  /** Breakpoints as static VAs (kept across debug sessions). */
  breakpoints: Set<number>;
  log: { t: number; kind: "info" | "error" | "out"; text: string }[];
  undoDepth: [number, number];

  /** A file the engine could not read as PE, ELF or Mach-O: asks the user for its CPU and base address. */
  rawOpen: null | { path: string; name: string };
  open(src: OpenSource): Promise<void>;
  /** Opens the prototype dialog for the function containing `va` (IDA's `Y` on a function). */
  editPrototype(va: number): Promise<void>;
  /** File → Open firmware or raw image…: pick a file and ask for its CPU and base. */
  openRaw(): Promise<void>;
  close(): Promise<void>;
  loadRecent(): Promise<void>;
  goto(va: number, opts?: { tab?: CenterTab; record?: boolean }): void;
  setCursor(va: number): void;
  back(): void;
  forward(): void;
  rename(va: number, name: string): Promise<void>;
  comment(va: number, text: string): Promise<void>;
  makeFunction(va: number): Promise<void>;
  bookmark(va: number, text: string | null): Promise<void>;
  reanalyze(): Promise<void>;
  applyAnalysisOptions(): Promise<void>;
  patch(offset: number, hex: string): Promise<void>;
  revertPatches(): Promise<void>;
  exportIdc(): Promise<void>;
  /** File → Export function list (CSV). */
  exportFunctionsCsv(): Promise<void>;
  /** File → Export pseudocode of all functions (C text). */
  exportAllPseudocode(): Promise<void>;
  /** Apply a `.pat` signature file chosen by the user. */
  applySignatures(): Promise<void>;
  /** Save a `.pat` file for this binary's named functions. */
  makeSignatures(): Promise<void>;
  /** File → Load SVD file…: peripheral and register names for firmware. */
  loadSvd(): Promise<void>;
  loadPdb(src?: { path: string } | { bytes: ArrayBuffer }): Promise<void>;
  savePatched(): Promise<void>;
  item(op: "undefine" | "code" | "data" | "string", va: number): Promise<void>;
  patchInsn(va: number, op: InsnPatch): Promise<void>;
  undo(): Promise<void>;
  redo(): Promise<void>;
  /** Refreshes derived state after an engine-side edit. */
  afterEdit(reanalyzed: boolean): Promise<void>;
  setNoreturn(va: number, noreturn: boolean): Promise<void>;
  askAssistant(task: "explain" | "name" | "suspicious" | "triage"): Promise<void>;
  /** Saves a concise summary from the assistant as a comment on the function. */
  applyAssistantComment(va: number, text: string): Promise<void>;
  /** A follow-up question about the function in the assistant dialog. */
  askFollowUp(question: string): Promise<void>;
  openBatchName(): Promise<void>;
  runBatchName(count: number): Promise<void>;
  cancelBatchName(): void;
  applyBatchName(): Promise<void>;
  /** Opens a second file and matches its functions against the open one. */
  compareWith(): Promise<void>;
  closeCompare(): Promise<void>;
  loadPlugins(): Promise<void>;
  runPlugin(id: string, commandId: string): Promise<void>;
  /** Runs the plugins' hooks for an event (trusted plugins only; never nested). */
  runPluginHooks(event: "open" | "rename", data: Record<string, unknown>): Promise<void>;
  print(text: string, kind?: "info" | "error" | "out"): void;
  set<K extends keyof State>(key: K, value: State[K]): void;
  toast(text: string, kind?: Toast["kind"]): void;
}

/** One function in a batch of name suggestions. */
export interface BatchItem {
  va: number;
  name: string;
  suggestion: string;
  reason: string;
  picked: boolean;
  status: "waiting" | "busy" | "done" | "skipped" | "error";
  note?: string;
  /** Beyond the number asked for. */
  notAsked?: boolean;
}

export interface BatchName {
  phase: "setup" | "running" | "review";
  /** How many of the candidates to ask about. */
  count: number;
  items: BatchItem[];
  host: string;
  local: boolean;
  cancelled: boolean;
}

let toastSeq = 0;
/** A hook is running: events it causes are not delivered again, so a plugin cannot trigger itself. */
let hookBusy = false;
/** Consecutive failures per plugin; a hook that fails three times is switched off for the session. */
const hookFails = new Map<string, number>();
/** The plugin list has been read at least once (a file given on the command line opens before the first read finishes). */
let pluginsRead = false;

export const useStore = create<State>((set, get) => ({
  session: null,
  info: null,
  stats: null,
  triage: null,
  functions: [],
  path: null,
  loading: null,
  recent: [],
  cursor: null,
  history: [],
  historyIndex: -1,
  sidebarTab: "functions",
  centerTab: "overview",
  sidebarOpen: true,
  inspectorOpen: true,
  paletteOpen: false,
  showBytes: false,
  revision: 0,
  toasts: [],
  dialog: null,
  annotations: { names: {}, comments: {} },
  search: null,
  menuOpen: false,
  aboutOpen: false,
  prefsOpen: false,
  shortcutsOpen: false,
  updateOpen: false,
  aiSettingsOpen: false,
  agentConnectOpen: false,
  ledgerOpen: false,
  memoryOpen: false,
  compare: null,
  rawOpen: null,
  assistant: null,
  batchName: null,
  plugins: { dir: "", list: [], errors: [] },
  highlight: null,
  xrefsFor: null,
  contextMenu: null,
  consoleOpen: false,
  debugOpen: false,
  debug: null,
  breakpoints: new Set<number>(),
  log: [],
  undoDepth: [0, 0],

  async open(src) {
    const name = src.kind === "bytes" ? src.name : (src.path.split(/[\\/]/).pop() ?? src.path);
    set({ loading: { name, phase: t("loading.parsing") } });
    const prev = get().session;
    try {
      const session = await Session.open(src);
      set({ loading: { name, phase: t("loading.functions") } });
      const info = await session.info();
      const backend = getBackend();
      const saved = await backend.loadAnnotations(info.hashes.sha256).catch(() => null);
      if (saved) await session.setAnnotations(saved);
      const [stats, functions, annotations, triage] = await Promise.all([
        session.stats(),
        session.functions(),
        session.annotations(),
        session.triage().catch(() => null),
      ]);
      if (prev) prev.close().catch(() => {});
      const path = src.kind === "path" ? src.path : null;
      const start = info.entry || functions[0]?.address || null;
      const prefs = readPrefs();
      set({
        session,
        info,
        stats,
        triage,
        functions,
        annotations,
        path,
        loading: null,
        cursor: start,
        history: start != null ? [start] : [],
        historyIndex: start != null ? 0 : -1,
        centerTab: prefs.defaultTab,
        showBytes: prefs.showBytesDefault,
        revision: get().revision + 1,
      });
      get().print(
        t(stats.millis ? "print.openedMs" : "print.opened", { file: info.file_name, format: info.format.toUpperCase(), arch: info.arch, functions: stats.functions, instructions: stats.instructions, strings: stats.strings, ms: stats.millis ?? 0 }),
        "info",
      );
      set({ undoDepth: await session.history() });
      if (path && info.format === "pe") {
        const pdb = await session.findPdb(path).catch(() => null);
        if (pdb) await get().loadPdb({ path: pdb });
      }
      await backend.addRecent({
        name: info.file_name,
        path,
        sha256: info.hashes.sha256,
        format: info.format,
        arch: info.arch,
        size: info.file_size,
        openedAt: Date.now(),
      });
      get().loadRecent();
      void get().runPluginHooks("open", { file: info.file_name, sha256: info.hashes.sha256, format: info.format, arch: info.arch });
    } catch (e) {
      set({ loading: null });
      const message = e instanceof Error ? e.message : String(e);
      // A header-less file (firmware, Intel HEX, S-record) is not an error: ask what it is.
      if (src.kind === "path" && !src.raw && /give its architecture|say which CPU/.test(message)) {
        set({ rawOpen: { path: src.path, name } });
        return;
      }
      get().toast(t("toast.openFail", { name, message }), "error");
    }
  },

  async editPrototype(va) {
    const { session, functions, annotations } = get();
    const f = functions.filter((x) => x.address <= va).sort((a, b) => b.address - a.address)[0];
    if (!session || !f || va >= f.address + Math.max(f.size, 1)) {
      get().toast(t("toast.cursorInFn"), "error");
      return;
    }
    let initial = annotations.protos?.[String(f.address)] ?? "";
    if (!initial) {
      // Start from the current signature, without the generated parameter names.
      const sig = (await session.pseudocode(f.address).catch(() => null))?.lines[0]?.tokens.map((t) => t.t).join("") ?? "";
      initial = sig.replace(/\s+a\d+(?=[,)])/g, "").replace(/\s+/g, " ").trim();
    }
    set({ dialog: { kind: "proto", va: f.address, initial } });
  },

  async openRaw() {
    const src = await pickFile();
    if (!src) return;
    if (src.kind !== "path") {
      get().toast(t("toast.rawDesktop"), "error");
      return;
    }
    set({ rawOpen: { path: src.path, name: src.path.split(/[\\/]/).pop() ?? src.path } });
  },

  async close() {
    await get().closeCompare();
    const s = get().session;
    set({ session: null, info: null, stats: null, triage: null, functions: [], cursor: null, history: [], historyIndex: -1, path: null, debug: null, debugOpen: false, breakpoints: new Set() });
    await s?.close().catch(() => {});
    get().loadRecent();
  },

  async loadRecent() {
    set({ recent: await getBackend().recent().catch(() => []) });
  },

  goto(va, opts) {
    const { history, historyIndex, centerTab } = get();
    const record = opts?.record ?? true;
    let tab = opts?.tab ?? centerTab;
    if (tab === "overview") tab = "disasm";
    // Data (import slots, strings, globals) is shown as bytes rather than bogus instructions.
    if (!opts?.tab && (tab === "graph" || tab === "pseudo" || tab === "calls") && !isCode(get().info, va)) tab = "disasm";
    if (record && history[historyIndex] !== va) {
      const h = history.slice(0, historyIndex + 1);
      h.push(va);
      if (h.length > 200) h.shift();
      set({ history: h, historyIndex: h.length - 1 });
    }
    set({ cursor: va, centerTab: tab });
  },

  setCursor(va) {
    // Moving the caret inside a view updates the current history slot instead of adding one.
    const { history, historyIndex } = get();
    if (historyIndex >= 0) {
      const h = history.slice();
      h[historyIndex] = va;
      set({ history: h });
    }
    set({ cursor: va });
  },

  back() {
    const { history, historyIndex } = get();
    if (historyIndex > 0) set({ historyIndex: historyIndex - 1, cursor: history[historyIndex - 1] });
  },

  forward() {
    const { history, historyIndex } = get();
    if (historyIndex < history.length - 1) set({ historyIndex: historyIndex + 1, cursor: history[historyIndex + 1] });
  },

  async rename(va, name) {
    const { session, info } = get();
    if (!session || !info) return;
    await session.rename(va, name);
    await get().afterEdit(false);
    set({ functions: await session.functions() });
    void get().runPluginHooks("rename", { address: va, new_name: name });
  },

  async comment(va, text) {
    const { session, info } = get();
    if (!session || !info) return;
    await session.setComment(va, text);
    await get().afterEdit(false);
  },

  async item(op, va) {
    const { session, info } = get();
    if (!session || !info) return;
    try {
      let reanalyzed = false;
      if (op === "undefine") reanalyzed = await session.undefine(va);
      else if (op === "code") await session.makeCode(va);
      else if (op === "string") await session.makeString(va);
      else get().toast(t("toast.defined", { what: await session.cycleData(va) }), "info");
      await get().afterEdit(reanalyzed);
    } catch (e) {
      get().toast(e instanceof Error ? e.message : String(e), "error");
    }
  },

  async patchInsn(va, op) {
    const { session } = get();
    if (!session) return;
    try {
      await session.patchInstruction(va, op);
      await get().afterEdit(false);
      get().toast(t(op === "nop" ? "toast.patch.nop" : op === "invert" ? "toast.patch.invert" : "toast.patch.uncond"), "success");
    } catch (e) {
      get().toast(e instanceof Error ? e.message : String(e), "error");
    }
  },

  async undo() {
    const { session } = get();
    if (!session) return;
    const r = await session.undo();
    if (r == null) return get().toast(t("toast.nothingUndo"));
    await get().afterEdit(r);
    get().toast(t("toast.undone"), "info");
  },

  async redo() {
    const { session } = get();
    if (!session) return;
    const r = await session.redo();
    if (r == null) return get().toast(t("toast.nothingRedo"));
    await get().afterEdit(r);
    get().toast(t("toast.redone"), "info");
  },

  async afterEdit(reanalyzed) {
    const { session, info } = get();
    if (!session || !info) return;
    const [annotations, undoDepth] = await Promise.all([persist(session, info), session.history()]);
    const extra = reanalyzed
      ? {
          functions: await session.functions(),
          stats: await session.stats(),
          triage: await session.triage().catch(() => null),
        }
      : {};
    set({ annotations, undoDepth, revision: get().revision + 1, ...extra });
  },

  async setNoreturn(va, noreturn) {
    const { session } = get();
    if (!session) return;
    try {
      const changed = await session.setNoreturn(va, noreturn);
      await get().afterEdit(changed);
      get().toast(t(noreturn ? "toast.noreturnOn" : "toast.noreturnOff"), "info");
    } catch (e) {
      get().toast(e instanceof Error ? e.message : String(e), "error");
    }
  },

  async askFollowUp(question) {
    const { session, info, assistant: a } = get();
    const q = question.trim();
    if (!desktop || !session || !a || a.va == null || a.state !== "done" || !q || a.asking) return;
    const clean = (e: unknown) => (e instanceof Error ? e.message : String(e)).replace(/^Error invoking remote method '[^']+': (Error: )?/, "");
    // The conversation so far: the first answer stands for the question that produced it.
    const seed = a.chat ?? [
      { role: "user" as const, content: a.asked },
      { role: "assistant" as const, content: a.name ? `${a.name.name}: ${a.name.reason}` : a.text },
    ];
    const show = (chat: NonNullable<NonNullable<State["assistant"]>["chat"]>, asking: boolean) => {
      const cur = get().assistant;
      if (cur && cur.va === a.va) set({ assistant: { ...cur, chat, asking } });
    };
    show([...seed, { role: "user", content: q }], true);
    try {
      const s = await desktop.ai.get();
      const pc = await session.pseudocode(a.va);
      if (!pc || pc.lines.length === 0) throw new Error(t("dlg.ai.noPseudo"));
      const code = pc.lines.map((l) => "  ".repeat(l.indent) + l.tokens.map((t) => t.t).join("")).join("\n");
      const strings = s.redactStrings || s.redactIps ? (await session.strings()).map((x) => x.value) : undefined;
      const r = await desktop.ai.ask({
        task: "chat",
        name: a.fn,
        address: `0x${a.va.toString(16)}`,
        arch: info?.arch ?? "unknown",
        format: info?.format ?? "unknown",
        code,
        question: q,
        history: seed,
        ...(strings ? { strings } : {}),
        redactStrings: s.redactStrings,
        redactIps: s.redactIps,
      });
      show([...seed, { role: "user", content: q }, { role: "assistant", content: r.text }], false);
    } catch (e) {
      const msg = clean(e);
      show([...seed, { role: "user", content: q }, { role: "assistant", content: /^Cancelled$/i.test(msg) ? t("dlg.ai.cancelled") : t("dlg.ai.error", { message: msg }) }], false);
    }
  },

  async openBatchName() {
    const { session, functions } = get();
    if (!desktop || !session) return;
    const s = await desktop.ai.get();
    if (!s.endpoint) {
      get().toast(t("toast.aiOff"), "info");
      set({ aiSettingsOpen: true });
      return;
    }
    // Functions that still carry an automatic name, the most referenced first: they teach the most about the rest.
    const candidates = functions
      .filter((f) => /^(sub|fun|func|fn)_[0-9a-f]+$/i.test(f.name) && !f.library && !f.is_import_thunk && f.instructions >= 6)
      .sort((a, b) => b.xrefs - a.xrefs || b.instructions - a.instructions)
      .slice(0, 100);
    if (candidates.length === 0) {
      get().toast(t("toast.noNameCandidates"), "info");
      return;
    }
    set({
      batchName: {
        phase: "setup",
        count: Math.min(20, candidates.length),
        items: candidates.map((f) => ({ va: f.address, name: f.name, suggestion: "", reason: "", picked: true, status: "waiting" as const })),
        host: s.host,
        local: s.local,
        cancelled: false,
      },
    });
  },

  async runBatchName(count) {
    const { session, info, batchName: b } = get();
    if (!desktop || !session || !b || b.phase === "running") return;
    const total = Math.max(1, Math.min(count, b.items.length, 100));
    const id = `b${Date.now().toString(36)}${Math.random().toString(36).slice(2, 8)}`;
    const patch = (i: number, p: Partial<BatchItem>) => {
      const cur = get().batchName;
      if (!cur) return;
      set({ batchName: { ...cur, items: cur.items.map((it, k) => (k === i ? { ...it, ...p } : it)) } });
    };
    set({ batchName: { ...b, phase: "running", count: total, cancelled: false, items: b.items.map((it, i) => ({ ...it, status: i < total ? ("waiting" as const) : ("skipped" as const), note: i < total ? undefined : t("dlg.batch.notAsked"), notAsked: i >= total, picked: false })) } });
    try {
      const s = await desktop.ai.get();
      const strings = s.redactStrings || s.redactIps ? (await session.strings()).map((x) => x.value) : undefined;
      for (let i = 0; i < total; i++) {
        if (get().batchName?.cancelled || !get().batchName) break;
        const it = get().batchName!.items[i];
        patch(i, { status: "busy" });
        try {
          const pc = await session.pseudocode(it.va);
          if (!pc || pc.lines.length === 0) {
            patch(i, { status: "skipped", note: t("dlg.batch.noPseudo") });
            continue;
          }
          const code = pc.lines.map((l) => "  ".repeat(l.indent) + l.tokens.map((t) => t.t).join("")).join("\n");
          const r = await desktop.ai.ask({
            task: "name",
            name: it.name,
            address: `0x${it.va.toString(16)}`,
            arch: info?.arch ?? "unknown",
            format: info?.format ?? "unknown",
            code,
            batch: { id, total },
            ...(strings ? { strings } : {}),
            redactStrings: s.redactStrings,
            redactIps: s.redactIps,
          });
          patch(i, r.name ? { status: "done", suggestion: r.name.name, reason: r.name.reason, picked: true } : { status: "error", note: t("dlg.batch.noName") });
        } catch (e) {
          const msg = (e instanceof Error ? e.message : String(e)).replace(/^Error invoking remote method '[^']+': (Error: )?/, "");
          patch(i, { status: "error", note: msg });
          if (/^Cancelled$/i.test(msg) || /used up|ledger|Set an endpoint|No model/.test(msg)) break;
        }
      }
    } finally {
      const cur = get().batchName;
      if (cur) set({ batchName: { ...cur, phase: "review", items: cur.items.map((it) => (it.status === "busy" || it.status === "waiting" ? { ...it, status: "skipped" as const, note: t("dlg.batch.cancelled") } : it)) } });
    }
  },

  cancelBatchName() {
    const b = get().batchName;
    if (b?.phase === "running") {
      set({ batchName: { ...b, cancelled: true } });
      desktop?.ai.cancel().catch(() => {});
    } else {
      set({ batchName: null });
    }
  },

  async applyBatchName() {
    const { session, batchName: b } = get();
    if (!session || !b) return;
    const items = b.items.filter((it) => it.picked && it.status === "done" && /^[A-Za-z_.$@?][\w.$@?:<>~-]*$/.test(it.suggestion)).map((it) => ({ va: it.va, text: it.suggestion }));
    if (items.length === 0) {
      get().toast(t("toast.nothingSelected"), "info");
      return;
    }
    const { memory } = await import("./engine/memory");
    const n = await memory.renameMany(session, items);
    set({ batchName: null });
    await get().afterEdit(false);
    set({ functions: await session.functions() });
    get().toast(t("toast.renamed", { count: n }), "success");
  },

  async compareWith() {
    const { session } = get();
    if (!session || !desktop) return;
    const src = await pickFile();
    if (!src) return;
    const name = src.kind === "bytes" ? src.name : (src.path.split(/[\\/]/).pop() ?? src.path);
    set({ loading: { name, phase: t("loading.second") } });
    let other: Session | null = null;
    try {
      other = await Session.open(src);
      const info = await other.info();
      // Its names from the workspace, so they can be carried over.
      const saved = await getBackend().loadAnnotations(info.hashes.sha256).catch(() => null);
      if (saved) await other.setAnnotations(saved);
      await other.stats();
      set({ loading: { name, phase: t("loading.matching") } });
      const report = await memory.diff(session, other);
      await get().closeCompare();
      set({ loading: null, compare: { other, name: info.file_name, report } });
    } catch (e) {
      set({ loading: null });
      other?.close().catch(() => {});
      get().toast(t("toast.compareFail", { message: e instanceof Error ? e.message : String(e) }), "error");
    }
  },

  async closeCompare() {
    const c = get().compare;
    if (!c) return;
    set({ compare: null });
    await c.other.close().catch(() => {});
  },

  async askAssistant(task) {
    const { session, cursor, info, triage } = get();
    if (!desktop || !session) return;
    const asked = { explain: "Explain function", name: "Suggest a name", suspicious: "Flag suspicious behaviour", triage: "Triage binary" }[task];
    const title = t(({ explain: "m.aiExplain", name: "m.aiName", suspicious: "m.aiSuspicious", triage: "m.aiTriage" } as const)[task]);
    if (task === "triage") {
      try {
        const s = await desktop.ai.get();
        if (!s.endpoint) {
          get().toast(t("toast.aiOff"), "info");
          set({ aiSettingsOpen: true });
          return;
        }
        const rep = triage ?? (await session.triage());
        set({ assistant: { title, asked, fn: info?.file_name ?? "binary", va: null, state: "busy", text: "", name: null, host: s.host, local: s.local } });
        const tc = rep.toolchain;
        // Text that comes from the file is quoted and escaped: that is how the redactor finds it.
        const lines: string[] = [
          `File: ${info?.file_name ?? "?"} (${info?.format ?? "?"}, ${info?.arch ?? "?"}, ${info?.bits ?? 0}-bit)`,
          `Toolchain: ${tc.language} (${tc.compiler ?? "unknown"}${tc.version ? " " + tc.version : ""}, confidence ${tc.confidence})`,
          ...(tc.module ? [`Module: ${JSON.stringify(tc.module)}`] : []),
          `Packer verdict: ${rep.packer.level} — ${rep.packer.summary} (max exec entropy ${rep.packer.max_exec_entropy.toFixed(2)})`,
          ...rep.packer.reasons.map((r) => `  - ${r}`),
          `Functions: ${rep.functions.total} total (${rep.functions.user} user, ${rep.functions.library} library, ${rep.functions.thunks} thunks, ${rep.functions.named} named)`,
        ];
        if (rep.capabilities.length > 0) {
          lines.push("", "Capabilities:");
          for (const c of rep.capabilities) {
            lines.push(`  [${c.severity}] ${c.category}: ${c.matches.map((m) => `${m.name} (${m.callers}x)`).join(", ")}`);
          }
        }
        if (rep.top_strings.length > 0) {
          lines.push("", "Top strings:");
          for (const st of rep.top_strings.slice(0, 15)) {
            const tags = st.tags.length ? ` [${st.tags.join(",")}]` : "";
            lines.push(`  ${st.xrefs}x${tags} ${JSON.stringify(st.value)}`);
          }
        }
        if (rep.top_functions.length > 0) {
          lines.push("", "Top user functions:");
          for (const fn of rep.top_functions.slice(0, 15)) {
            const caps = fn.capabilities.length ? ` | ${fn.capabilities.join(", ")}` : "";
            lines.push(`  0x${fn.address.toString(16)} ${fn.name} (${fn.instructions} insn, ${fn.xrefs} xrefs)${caps}`);
          }
        }
        const strings = s.redactStrings || s.redactIps ? (await session.strings()).map((x) => x.value) : undefined;
        const r = await desktop.ai.ask({
          task: "triage",
          name: info?.file_name ?? "binary",
          address: info?.entry ? `0x${info.entry.toString(16)}` : "0x0",
          arch: info?.arch ?? "unknown",
          format: info?.format ?? "unknown",
          code: lines.join("\n"),
          ...(strings ? { strings } : {}),
          redactStrings: s.redactStrings,
          redactIps: s.redactIps,
        });
        if (get().assistant?.title !== title) return;
        set({ assistant: { title, asked, fn: info?.file_name ?? "binary", va: null, state: "done", text: r.text, name: null, host: r.host, local: r.local } });
      } catch (e) {
        const msg = (e instanceof Error ? e.message : String(e)).replace(/^Error invoking remote method '[^']+': (Error: )?/, "");
        if (/^Cancelled$/i.test(msg)) return set({ assistant: null });
        set({ assistant: { title, asked, fn: "", va: null, state: "error", text: msg, name: null, host: "", local: true } });
      }
      return;
    }
    if (cursor == null) return;
    try {
      const f = await session.functionAt(cursor);
      if (!f) return get().toast(t("toast.cursorInFn"), "error");
      const s = await desktop.ai.get();
      if (!s.endpoint) {
        get().toast(t("toast.aiOff"), "info");
        set({ aiSettingsOpen: true });
        return;
      }
      set({ assistant: { title, asked, fn: f.name, va: f.address, state: "busy", text: "", name: null, host: s.host, local: s.local } });
      const pc = await session.pseudocode(f.address);
      if (!pc || pc.lines.length === 0) throw new Error(t("dlg.ai.noPseudo"));
      const code = pc.lines.map((l) => "  ".repeat(l.indent) + l.tokens.map((t) => t.t).join("")).join("\n");
      // Redaction needs the file's strings: they give literals their numbering and the engine's
      // auto names (`aHelloWorld`), the same way `paranoia mcp` does it.
      const strings = s.redactStrings || s.redactIps ? (await session.strings()).map((x) => x.value) : undefined;
      const r = await desktop.ai.ask({
        task,
        name: f.name,
        address: `0x${f.address.toString(16)}`,
        arch: info?.arch ?? "unknown",
        format: info?.format ?? "unknown",
        code,
        ...(strings ? { strings } : {}),
        redactStrings: s.redactStrings,
        redactIps: s.redactIps,
      });
      if (get().assistant?.va !== f.address) return; // closed or replaced while waiting
      set({ assistant: { title, asked, fn: f.name, va: f.address, state: "done", text: r.text, name: r.name, host: r.host, local: r.local } });
    } catch (e) {
      const msg = (e instanceof Error ? e.message : String(e)).replace(/^Error invoking remote method '[^']+': (Error: )?/, "");
      if (/^Cancelled$/i.test(msg)) return set({ assistant: null });
      set({ assistant: { title, asked, fn: "", va: null, state: "error", text: msg, name: null, host: "", local: true } });
    }
  },

  async applyAssistantComment(va, text) {
    const clean = text.replace(/\s+/g, " ").trim().slice(0, 300);
    if (!clean) return;
    await get().comment(va, clean);
    get().toast(t("toast.aiComment"), "success");
  },

  async loadPlugins() {
    if (!desktop) return;
    try {
      const r = await desktop.plugins.list();
      pluginsRead = true;
      set({ plugins: { dir: r.dir, list: r.plugins, errors: r.errors } });
    } catch (e) {
      get().toast(e instanceof Error ? e.message : String(e), "error");
    }
  },

  async runPlugin(id, commandId) {
    const { session, plugins } = get();
    const p = plugins.list.find((x) => x.id === id);
    const title = p?.commands.find((c) => c.id === commandId)?.title ?? commandId;
    if (!desktop || !session) return;
    try {
      // The native dialog (first run of this version) and the fresh read of the script happen in the main process.
      const r = await desktop.plugins.run(id, commandId);
      set({ consoleOpen: true });
      get().print(`› ${r.name}: ${title}`, "info");
      const t0 = performance.now();
      if (r.language === "py") {
        await desktop.python.run(r.code, session.handle, get().cursor ?? 0);
        return;
      }
      const out = await runScript(r.code, (...a: unknown[]) => get().print(a.map((v) => (typeof v === "string" ? v : JSON.stringify(v))).join(" ")));
      if (out !== undefined) get().print(typeof out === "string" ? out : JSON.stringify(out));
      get().print(t("print.done", { ms: Math.round(performance.now() - t0) }), "info");
    } catch (e) {
      const msg = e instanceof Error ? e.message : String(e);
      if (!/cancelled/i.test(msg)) get().print(`${title}: ${msg}`, "error");
      get().toast(msg, /cancelled/i.test(msg) ? undefined : "error");
    }
  },

  async runPluginHooks(event, data) {
    const { session } = get();
    if (!desktop || !session || hookBusy) return;
    if (!pluginsRead) await get().loadPlugins();
    const list = get().plugins.list.filter((p) => p.trusted && p.hooks?.some((h) => h.event === event) && (hookFails.get(p.id) ?? 0) < 3);
    if (list.length === 0) return;
    hookBusy = true;
    try {
      for (const p of list) {
        try {
          const r = await desktop.plugins.hook(p.id, event, data);
          get().print(t("print.hookOn", { name: r.name, event }), "info");
          if (r.language === "py") await desktop.python.run(r.code, session.handle, get().cursor ?? 0);
          else {
            const out = await runScript(r.code, (...a: unknown[]) => get().print(a.map((v) => (typeof v === "string" ? v : JSON.stringify(v))).join(" ")));
            if (out !== undefined) get().print(typeof out === "string" ? out : JSON.stringify(out));
          }
          hookFails.delete(p.id);
        } catch (e) {
          const n = (hookFails.get(p.id) ?? 0) + 1;
          hookFails.set(p.id, n);
          const msg = (e instanceof Error ? e.message : String(e)).replace(/^Error invoking remote method '[^']+': (Error: )?/, "");
          get().print(t(n >= 3 ? "print.hookFailOff" : "print.hookFail", { name: p.name, event, message: msg }), "error");
        }
      }
    } finally {
      hookBusy = false;
    }
  },

  print(text, kind = "out") {
    const log = get().log.concat({ t: Date.now(), kind, text });
    set({ log: log.length > 2000 ? log.slice(-2000) : log });
  },

  async makeFunction(va) {
    const { session, info } = get();
    if (!session || !info) return;
    try {
      await session.makeFunction(va);
      const [functions, stats] = await Promise.all([session.functions(), session.stats()]);
      set({ functions, stats, annotations: await persist(session, info), revision: get().revision + 1 });
      get().toast(t("toast.fnCreated", { address: hex(va) }), "success");
    } catch (e) {
      get().toast(e instanceof Error ? e.message : String(e), "error");
    }
  },

  async bookmark(va, text) {
    const { session, info } = get();
    if (!session || !info) return;
    await session.setBookmark(va, text);
    set({ annotations: await persist(session, info) });
  },

  async reanalyze() {
    const { session } = get();
    if (!session) return;
    set({ loading: { name: get().info?.file_name ?? "", phase: t("loading.reanalyze") } });
    const stats = await session.reanalyze();
    set({ stats, functions: await session.functions(), triage: await session.triage().catch(() => null), loading: null, revision: get().revision + 1 });
  },

  async applyAnalysisOptions() {
    const { session, info } = get();
    if (!session) return;
    set({ loading: { name: info?.file_name ?? "", phase: t("loading.options") } });
    try {
      const stats = await session.setAnalysisOptions(readAnalysisOptions());
      const [functions, triage] = await Promise.all([session.functions(), session.triage().catch(() => null)]);
      set({ stats, functions, triage, revision: get().revision + 1 });
    } catch (e) {
      get().toast(e instanceof Error ? e.message : String(e), "error");
    } finally {
      set({ loading: null });
    }
  },

  async patch(offset, hexBytes) {
    const { session, info } = get();
    if (!session || !info) return;
    try {
      await session.patch(offset, hexBytes);
      set({ annotations: await persist(session, info), revision: get().revision + 1 });
    } catch (e) {
      get().toast(e instanceof Error ? e.message : String(e), "error");
    }
  },

  async revertPatches() {
    const { session, info } = get();
    if (!session || !info) return;
    await session.revertPatches();
    set({ annotations: await persist(session, info), revision: get().revision + 1 });
    get().toast(t("toast.patchesReverted"), "success");
  },

  async loadPdb(src) {
    const { session } = get();
    if (!session) return;
    const { desktop } = await import("./engine/client");
    let source = src;
    if (!source) {
      if (desktop) {
        const p = await desktop.pdbDialog();
        if (!p) return;
        source = { path: p };
      } else {
        source = await new Promise<{ bytes: ArrayBuffer } | undefined>((resolve) => {
          const input = document.createElement("input");
          input.type = "file";
          input.accept = ".pdb";
          input.onchange = async () => resolve(input.files?.[0] ? { bytes: await input.files[0].arrayBuffer() } : undefined);
          input.click();
        });
        if (!source) return;
      }
    }
    const run = (force: boolean) => ("path" in source! ? session.loadPdbPath(source.path, force) : session.loadPdbBytes(source!.bytes, force));
    set({ loading: { name: get().info?.file_name ?? "", phase: t("loading.pdb") } });
    try {
      let r;
      try {
        r = await run(false);
      } catch (e) {
        const msg = e instanceof Error ? e.message : String(e);
        set({ loading: null });
        if (!/does not match/.test(msg) || !window.confirm(`${msg}\n\nLoad it anyway?`)) throw e;
        set({ loading: { name: get().info?.file_name ?? "", phase: t("loading.pdb") } });
        r = await run(true);
      }
      const [functions, stats] = await Promise.all([session.functions(), session.stats()]);
      set({ functions, stats, loading: null, revision: get().revision + 1 });
      const text = `PDB ${r.guid}: ${r.names} names, ${r.functions} functions, ${r.types} types${r.matched ? "" : " (GUID mismatch)"}`;
      get().print(text, "info");
      get().toast(r.types ? t("toast.symbolsLoadedTypes", { names: r.names, types: r.types }) : t("toast.symbolsLoaded", { names: r.names }), "success");
    } catch (e) {
      set({ loading: null });
      get().toast(e instanceof Error ? e.message : String(e), "error");
    }
  },

  async loadSvd() {
    const { session } = get();
    if (!session) return;
    const { desktop } = await import("./engine/client");
    try {
      let r;
      if (desktop) {
        const p = await desktop.svdDialog();
        if (!p) return;
        r = await session.loadSvdPath(p);
      } else {
        const file = await new Promise<File | undefined>((resolve) => {
          const input = document.createElement("input");
          input.type = "file";
          input.accept = ".svd,.xml";
          input.onchange = () => resolve(input.files?.[0]);
          input.click();
        });
        if (!file) return;
        r = await session.loadSvdBytes(await file.arrayBuffer());
      }
      set({ revision: get().revision + 1 });
      get().print(t("print.svd", { device: r.device, peripherals: r.peripherals, registers: r.registers }), "info");
      get().toast(t("toast.svdLoaded", { peripherals: r.peripherals, registers: r.registers }), "success");
    } catch (e) {
      get().toast(e instanceof Error ? e.message.replace(/^Error invoking remote method '[^']+': (Error: )?/, "") : String(e), "error");
    }
  },

  async applySignatures() {
    const { session } = get();
    if (!session) return;
    const file = await new Promise<File | undefined>((resolve) => {
      const input = document.createElement("input");
      input.type = "file";
      input.accept = ".sig,.pat,.txt";
      input.onchange = () => resolve(input.files?.[0]);
      input.click();
    });
    if (!file) return;
    try {
      const r = /\.sig$/i.test(file.name) ? await session.applySig(await file.arrayBuffer()) : await session.applyPat(await file.text());
      await get().afterEdit(false);
      get().print(
        t("print.sigs", {
          library: r.library ? ` (${r.library})` : "",
          matched: r.matched,
          total: r.signatures,
          names: r.names.length ? " — " + r.names.slice(0, 12).map((n) => n[1]).join(", ") + (r.names.length > 12 ? ", …" : "") : "",
        }),
        "info",
      );
      get().toast(r.matched ? t("toast.sigRecognised", { count: r.matched }) : t("toast.sigNone"), r.matched ? "success" : "info");
    } catch (e) {
      get().toast(e instanceof Error ? e.message : String(e), "error");
    }
  },

  async makeSignatures() {
    const { session, info } = get();
    if (!session || !info) return;
    const text = await session.makePat(false);
    const count = text.split("\n").filter((l) => l && l !== "---").length;
    if (!count) {
      get().toast(t("toast.noSigSource"), "info");
      return;
    }
    await saveText(`${info.file_name}.pat`, text, [{ name: "FLAIR pattern file", extensions: ["pat"] }]);
  },

  async exportIdc() {
    const { session, info } = get();
    if (!session || !info) return;
    const text = await session.exportIdc();
    const name = `${info.file_name}.idc`;
    await saveText(name, text, [{ name: "IDC script", extensions: ["idc"] }]);
  },

  async exportFunctionsCsv() {
    const { info, functions } = get();
    if (!info || functions.length === 0) return;
    const cell = (v: string | number | boolean) => {
      const s = String(v);
      // a leading = + - @ would make a spreadsheet read a name as a formula
      const safe = s !== "" && ("=+-@" + String.fromCharCode(9, 13)).includes(s.charAt(0)) ? `'${s}` : s;
      return safe.includes(",") || safe.includes('"') || safe.includes(String.fromCharCode(10)) || safe.includes(String.fromCharCode(13))
        ? `"${safe.split('"').join('""')}"`
        : safe;
    };
    const rows = [["address", "name", "size", "blocks", "instructions", "calls", "xrefs", "source", "import_thunk"]];
    for (const f of functions) {
      rows.push([`0x${f.address.toString(16)}`, f.name, f.size, f.blocks, f.instructions, f.calls, f.xrefs, f.source, f.is_import_thunk].map(cell));
    }
    await saveText(`${info.file_name}.functions.csv`, rows.map((r) => r.join(",")).join(LF) + LF, [{ name: "CSV", extensions: ["csv"] }]);
  },

  async exportAllPseudocode() {
    const { session, info, functions } = get();
    if (!session || !info) return;
    const todo = functions.filter((f) => !f.is_import_thunk && f.size > 0);
    if (todo.length === 0) return;
    get().toast(t("toast.pseudoWriting", { count: todo.length }), "info");
    const parts = [`// Pseudocode of ${info.file_name}, written by Terrako ${__APP_VERSION__}.`, "// Lifted pseudocode: verify against the listing.", ""];
    let failed = 0;
    for (let i = 0; i < todo.length; i++) {
      try {
        const code = await session.pseudocode(todo[i].address);
        if (code && code.lines.length > 0) {
          parts.push(`// 0x${todo[i].address.toString(16)}`);
          parts.push(code.lines.map((l) => "    ".repeat(l.indent) + l.tokens.map((t) => t.t).join("")).join(LF), "");
        }
      } catch {
        failed++;
      }
      // let the interface breathe on large files
      if (i % 25 === 24) await new Promise((r) => setTimeout(r, 0));
    }
    if (failed > 0) parts.push(`// ${failed} function(s) could not be decompiled.`);
    await saveText(`${info.file_name}.pseudocode.c`, parts.join(LF) + LF, [{ name: "C source", extensions: ["c", "txt"] }]);
  },

  async savePatched() {
    const { session, info } = get();
    if (!session || !info) return;
    const { desktop } = await import("./engine/client");
    const dot = info.file_name.lastIndexOf(".");
    const name = dot > 0 ? `${info.file_name.slice(0, dot)}.patched${info.file_name.slice(dot)}` : `${info.file_name}.patched`;
    if (desktop) {
      const path = await desktop.saveDialog(name, [{ name: "All files", extensions: ["*"] }]);
      if (!path) return;
      await session.exportPatched(path);
      get().toast(t("toast.saved", { path }), "success");
    } else {
      const bytes = await session.exportPatched(null);
      if (bytes) download(name, new Blob([bytes as BlobPart]));
    }
  },

  set(key, value) {
    set({ [key]: value } as Partial<State>);
  },

  toast(text, kind = "info") {
    const id = ++toastSeq;
    set({ toasts: [...get().toasts, { id, kind, text }] });
    setTimeout(() => set({ toasts: get().toasts.filter((t) => t.id !== id) }), kind === "error" ? 7000 : 3500);
  },
}));

function isCode(info: BinaryInfo | null, va: number): boolean {
  if (!info) return true;
  const s = info.sections.filter((s) => s.vaddr && va >= s.vaddr && va < s.vaddr + Math.max(s.vsize, 1));
  return s.length === 0 ? true : s.some((x) => x.perms.x);
}

async function persist(session: Session, info: BinaryInfo): Promise<Annotations> {
  const a = await session.annotations();
  await getBackend().saveAnnotations(info.hashes.sha256, a);
  return a;
}

function download(name: string, blob: Blob) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

/** A line break, written without an escape sequence. */
const LF = String.fromCharCode(10);

async function saveText(name: string, text: string, filters: { name: string; extensions: string[] }[]) {
  const { desktop } = await import("./engine/client");
  if (desktop) {
    const path = await desktop.saveDialog(name, filters);
    if (!path) return;
    await desktop.writeText(path, text);
    useStore.getState().toast(t("toast.saved", { path }), "success");
  } else {
    download(name, new Blob([text], { type: "text/plain" }));
  }
}

// ------------------------------------------------------------------------------------------------
// Formatting helpers shared by views.

export function hex(v: number, pad = 0): string {
  return v.toString(16).toUpperCase().padStart(pad, "0");
}

export function addrWidth(info: BinaryInfo | null): number {
  return info && info.bits === 64 ? 12 : 8;
}

export function fmtAddr(v: number, info: BinaryInfo | null): string {
  return hex(v, addrWidth(info));
}

export function fmtSize(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / 1024 / 1024).toFixed(2)} MB`;
}

export function archLabel(a: string): string {
  return (
    { x86: "x86", x86_64: "x86-64", arm: "ARM", thumb: "ARM (Thumb-2)", arm64: "AArch64", mips: "MIPS", powerpc: "PowerPC", riscv: "RISC-V" } as Record<
      string,
      string
    >
  )[a] ?? a;
}

export function formatLabel(f: string): string {
  return ({ pe: "PE", elf: "ELF", macho: "Mach-O" } as Record<string, string>)[f] ?? f;
}

export function parseAddress(s: string): number | null {
  const t = s.trim().replace(/^0x/i, "").replace(/h$/i, "").replace(/[`_]/g, "");
  if (!/^[0-9a-f]+$/i.test(t) || t.length > 13) return null;
  return parseInt(t, 16);
}
