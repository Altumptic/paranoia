// Engine client. Two interchangeable backends speak the same method/args
// protocol defined in crates/paranoia-core/src/api.rs:
//  * Native: the `paranoia-engine` process driven by the desktop shell, workspace store in redb.
//  * WASM: the same engine compiled to WebAssembly in a Web Worker (browser build).

import { isDefaultAnalysis, readAnalysisOptions, type AnalysisOptions } from "../analysisOptions";
import type { AddressInfo, AnalysisStats, Annotations, BinaryInfo, CallGraph, Callee, CppClass, Frame, FunctionGraph, FunctionSummary, Hit, InsnPatch, Instruction, ItemKind, NameEntry, PdbReport, Pseudocode, SearchHit, SearchKind, SigReport, StringEntry, StructDef, Symbol, TriageReport, TypeHit, TypeLibrary, Xref } from "./types";
import type { WorkerRequest, WorkerResponse } from "./wasm.worker";

type DistributiveOmit<T, K extends keyof T> = T extends unknown ? Omit<T, K> : never;

/** What the user says about a firmware or raw image, which has no header to say it. */
export interface RawOpen {
  /** x86, x86-64, arm, thumb, arm64, mips, mips64, ppc, ppc64, riscv32, riscv64 */
  arch: string;
  base?: number;
  entry?: number;
  big_endian?: boolean;
}

/** What `raw_guess` suggests for a header-less file. */
export interface RawGuess {
  /** The `--arch` name (`thumb`, `arm64`, `x86-64`, …), when the code or the vector table gave one. */
  arch_name: string | null;
  big_endian: boolean;
  base: number | null;
  cortex_m: boolean;
  notes: string[];
  /** "Intel HEX" or "S-record" when the file carries its own addresses. */
  container: string | null;
}

export type OpenSource = { kind: "bytes"; name: string; bytes: ArrayBuffer } | { kind: "path"; path: string; raw?: RawOpen };

export interface RecentFile {
  name: string;
  path: string | null;
  sha256: string;
  format: string;
  arch: string;
  size: number;
  openedAt: number;
}

export interface Backend {
  readonly kind: "native" | "wasm";
  open(src: OpenSource): Promise<number>;
  call<T>(handle: number, method: string, args?: unknown): Promise<T>;
  close(handle: number): Promise<void>;
  loadAnnotations(sha256: string): Promise<Annotations | null>;
  saveAnnotations(sha256: string, a: Annotations): Promise<void>;
  recent(): Promise<RecentFile[]>;
  addRecent(r: RecentFile): Promise<void>;
  removeRecent(sha256: string): Promise<void>;
  /** Engine-level request (desktop only). */
  raw(req: Record<string, unknown>): Promise<unknown>;
}

// ------------------------------------------------------------------------------------------------

class WasmBackend implements Backend {
  readonly kind = "wasm" as const;
  private worker = new Worker(new URL("./wasm.worker.ts", import.meta.url), { type: "module" });
  private seq = 0;
  private pending = new Map<number, { resolve: (v: unknown) => void; reject: (e: Error) => void }>();

  constructor() {
    this.worker.onmessage = (e: MessageEvent<WorkerResponse>) => {
      const p = this.pending.get(e.data.id);
      if (!p) return;
      this.pending.delete(e.data.id);
      if (e.data.ok) p.resolve(e.data.value);
      else p.reject(new Error(e.data.error));
    };
  }

  private send<T>(req: DistributiveOmit<WorkerRequest, "id">, transfer: Transferable[] = []): Promise<T> {
    const id = ++this.seq;
    return new Promise<T>((resolve, reject) => {
      this.pending.set(id, { resolve: resolve as (v: unknown) => void, reject });
      this.worker.postMessage({ ...req, id }, transfer);
    });
  }

  open(src: OpenSource): Promise<number> {
    if (src.kind !== "bytes") throw new Error("The browser build can only open uploaded files.");
    return this.send({ op: "open", name: src.name, bytes: src.bytes }, [src.bytes]);
  }

  call<T>(handle: number, method: string, args?: unknown): Promise<T> {
    return this.send<T>({ op: "call", handle, method, args });
  }

  async close(handle: number): Promise<void> {
    await this.send({ op: "close", handle });
  }

  raw(): Promise<unknown> {
    return Promise.reject(new Error("not available in the browser build"));
  }

  // Browser persistence is best-effort: storage can be unavailable (private mode, quotas).
  async loadAnnotations(sha: string): Promise<Annotations | null> {
    try {
      const raw = localStorage.getItem(`paranoia.ann.${sha}`);
      return raw ? (JSON.parse(raw) as Annotations) : null;
    } catch {
      return null;
    }
  }

  async saveAnnotations(sha: string, a: Annotations): Promise<void> {
    try {
      localStorage.setItem(`paranoia.ann.${sha}`, JSON.stringify(a));
    } catch {
      /* storage unavailable */
    }
  }

  async recent(): Promise<RecentFile[]> {
    try {
      return JSON.parse(localStorage.getItem("paranoia.recent") ?? "[]") as RecentFile[];
    } catch {
      return [];
    }
  }

  async addRecent(r: RecentFile): Promise<void> {
    const list = (await this.recent()).filter((x) => x.sha256 !== r.sha256);
    list.unshift(r);
    try {
      localStorage.setItem("paranoia.recent", JSON.stringify(list.slice(0, 20)));
    } catch {
      /* storage unavailable */
    }
  }

  async removeRecent(sha: string): Promise<void> {
    const list = (await this.recent()).filter((x) => x.sha256 !== sha);
    try {
      localStorage.setItem("paranoia.recent", JSON.stringify(list));
    } catch {
      /* storage unavailable */
    }
  }
}

// ------------------------------------------------------------------------------------------------

/** Bridge exposed by electron/preload.cjs. */
export interface AiSettings {
  endpoint: string;
  model: string;
  hasKey: boolean;
  local: boolean;
  host: string;
  /** Replace the file's strings (and names derived from them) with placeholders before sending. */
  redactStrings: boolean;
  /** Replace constants that look like IP addresses with `<ip#N>` placeholders before sending. */
  redactIps: boolean;
  /** Whether the OS can encrypt the API key for storage. */
  encryption: boolean;
}

export interface AiAnswer {
  text: string;
  name: { name: string; reason: string } | null;
  host: string;
  local: boolean;
  /** Placeholders actually substituted in the request. */
  redactions: { strings: number; ips: number };
}

export interface PluginInfo {
  id: string;
  name: string;
  version: string;
  description: string;
  language: "js" | "py";
  entry: string;
  commands: { id: string; title: string; run: string | null; /** Hotkey, e.g. "Ctrl+Alt+H". */ key?: string | null }[];
  /** Scripts run when something happens (`open`, `rename`); only for a version you chose to always run. */
  hooks?: { event: "open" | "rename"; run: string | null }[];
  hash: string;
  trusted: boolean;
}

export interface SvdReport {
  device: string;
  peripherals: number;
  registers: number;
  /** Addresses that got a name they did not have. */
  names: number;
}

export interface UpdateResult {
  /** This app's version and the latest release's. */
  current: string;
  version: string;
  tag: string;
  /** The release page on github.com. */
  url: string;
  published: string | null;
  /** "newer": a newer release exists; "current": this is the latest; "ahead": this build is newer than the latest release. */
  status: "newer" | "current" | "ahead";
  checkedAt: string;
}

export interface LedgerEntry {
  line: number;
  event: string;
  time: number;
  host: string;
  local: boolean;
  task: string;
  model: string;
  redactions: { strings: number; ips: number };
  responseChars: number;
  hash: string;
}

export interface LedgerReport {
  ok: boolean;
  brokenAt: number | null;
  error: string | null;
  errorCode?: "json" | "object" | "chain" | null;
  summary: {
    total: number;
    requests: number;
    answers: number;
    local: number;
    remote: number;
    redactedStrings: number;
    redactedIps: number;
  };
  entries: LedgerEntry[];
}

export interface AgentStatus {
  paranoiaPath: string;
  paranoiaFound: boolean;
  reaPath: string | null;
  reaFound: boolean;
  dataDir: string;
  workspacePath: string;
  memoryPath: string;
  ledgerPath: string;
}

export interface DesktopBridge {
  engine(req: Record<string, unknown>): Promise<unknown>;
  openDialog(): Promise<string | null>;
  pdbDialog(): Promise<string | null>;
  /** Native picker for a CMSIS-SVD file; the chosen path may then be passed to `load_svd`. */
  svdDialog(): Promise<string | null>;
  info(): Promise<{ version: string; engine: string; electron: string; platform: string; /** `process.arch` of the shell: x64, arm64, … */ arch: string }>;
  /** One request to GitHub's public release list, only when the user asks. Never downloads anything. */
  checkForUpdates(): Promise<UpdateResult>;
  /** `process.platform` of the shell, available before the first paint. */
  platform: string;
  reveal(path: string): Promise<void>;
  saveDialog(defaultName: string, filters: { name: string; extensions: string[] }[]): Promise<string | null>;
  writeText(path: string, text: string): Promise<void>;
  setTitleBar(color: string, symbolColor: string): void;
  pathForFile(file: File): string | null;
  onOpenPath(cb: (path: string) => void): () => void;
  onEngineRestarted(cb: (reason: string) => void): () => void;
  ai: {
    get(): Promise<AiSettings>;
    /** `key`: undefined keeps the stored key, "" clears it. A remote host asks the user in a native dialog. */
    set(s: { endpoint: string; model: string; key?: string; redactStrings?: boolean; redactIps?: boolean }): Promise<AiSettings>;
    ask(req: {
      task: "explain" | "name" | "suspicious" | "chat" | "triage" | "triageChat";
      /** Interface language, for the native confirmation dialog. */
      lang?: "uk" | "en";
      /** `chat` and `triageChat` only: the question, and the earlier turns (user, assistant, user, …). */
      question?: string;
      history?: { role: "user" | "assistant"; content: string }[];
      /** Naming many functions: the main process confirms the whole batch for a remote host and enforces `total`. */
      batch?: { id: string; total: number };
      name: string;
      address: string;
      arch: string;
      format: string;
      code: string;
      /** The file's strings, so literals and string-derived names can be numbered like `paranoia mcp`. */
      strings?: string[];
      redactStrings?: boolean;
      redactIps?: boolean;
    }): Promise<AiAnswer>;
    cancel(): Promise<void>;
    /** Model ids the saved endpoint offers. */
    models(): Promise<string[]>;
    /** A fixed one-line prompt to the saved endpoint and model; sends no code. */
    test(): Promise<{ text: string; millis: number; host: string; local: boolean }>;
    /** Verifies and summarises assistant-ledger.jsonl. */
    ledger(): Promise<LedgerReport>;
    /** Deletes assistant-ledger.jsonl after a native confirmation dialog. */
    clearLedger(lang?: "uk" | "en"): Promise<boolean>;
  };
  agent: {
    /** Read-only check for `paranoia` CLI, `rea`, and local store paths. */
    status(): Promise<AgentStatus>;
  };
  plugins: {
    list(): Promise<{ dir: string; plugins: PluginInfo[]; errors: { id: string; error: string }[] }>;
    folder(): Promise<void>;
    /** Asks the user (native dialog) and returns the script to execute. */
    run(id: string, commandId: string): Promise<{ language: "js" | "py"; name: string; code: string }>;
    /** The script for an event hook, only for a trusted version of the plugin. */
    hook(id: string, event: "open" | "rename", data: Record<string, unknown>): Promise<{ language: "js" | "py"; name: string; code: string }>;
  };
  python: {
    status(): Promise<{ available: boolean; version?: string; exe?: string }>;
    run(code: string, handle: number, cursor: number): Promise<{ started: boolean; version: string }>;
    stop(): Promise<void>;
    on(cb: (event: "output" | "exit" | "goto" | "refresh", payload: unknown) => void): () => void;
  };
}

declare global {
  interface Window {
    paranoia?: DesktopBridge;
  }
}

/** Native engine process (desktop app). */
class DesktopBackend implements Backend {
  readonly kind = "native" as const;
  constructor(private bridge: DesktopBridge) {}

  private req<T>(r: Record<string, unknown>): Promise<T> {
    return this.bridge.engine(r) as Promise<T>;
  }

  raw(r: Record<string, unknown>): Promise<unknown> {
    return this.bridge.engine(r);
  }

  open(src: OpenSource): Promise<number> {
    if (src.kind !== "path") throw new Error("The desktop engine opens files by path.");
    return this.req<number>(src.raw ? { op: "open", path: src.path, args: { raw: src.raw } } : { op: "open", path: src.path });
  }

  call<T>(handle: number, method: string, args?: unknown): Promise<T> {
    return this.req<T>({ op: "call", handle, method, args: args ?? null });
  }

  async close(handle: number): Promise<void> {
    await this.req({ op: "close", handle });
  }

  private store<T>(method: string, args?: unknown): Promise<T> {
    return this.req<T>({ op: "store", method, args: args ?? null });
  }

  loadAnnotations(sha256: string): Promise<Annotations | null> {
    return this.store("annotations_get", { sha256 });
  }

  saveAnnotations(sha256: string, annotations: Annotations): Promise<void> {
    return this.store("annotations_set", { sha256, annotations });
  }

  recent(): Promise<RecentFile[]> {
    return this.store("recent_list");
  }

  addRecent(entry: RecentFile): Promise<void> {
    return this.store("recent_add", { entry });
  }

  removeRecent(sha256: string): Promise<void> {
    return this.store("recent_remove", { sha256 });
  }
}

export const desktop: DesktopBridge | null = typeof window !== "undefined" ? (window.paranoia ?? null) : null;
export const isDesktop = desktop != null;

let backend: Backend | null = null;
export function getBackend(): Backend {
  backend ??= desktop ? new DesktopBackend(desktop) : new WasmBackend();
  return backend;
}

// ------------------------------------------------------------------------------------------------

/** A typed handle on one open binary. */
export class Session {
  constructor(
    readonly backend: Backend,
    readonly handle: number,
  ) {}

  static async open(src: OpenSource): Promise<Session> {
    const b = getBackend();
    const session = new Session(b, await b.open(src));
    const options = readAnalysisOptions();
    if (!isDefaultAnalysis(options)) await session.setAnalysisOptions(options);
    return session;
  }

  private c<T>(method: string, args?: unknown) {
    return this.backend.call<T>(this.handle, method, args);
  }

  info = () => this.c<BinaryInfo>("info");
  triage = () => this.c<TriageReport>("triage");
  stats = () => this.c<AnalysisStats>("stats");
  functions = () => this.c<FunctionSummary[]>("functions");
  symbols = () => this.c<Symbol[]>("symbols");
  classes = () => this.c<CppClass[]>("classes");
  strings = () => this.c<StringEntry[]>("strings");
  disassemble = (va: number, count: number) => this.c<Instruction[]>("disassemble", { va, count });
  previousAnchor = (va: number) => this.c<number | null>("previousAnchor", { va });
  graph = (va: number) => this.c<FunctionGraph | null>("graph", { va });
  functionAt = (va: number) => this.c<FunctionSummary | null>("functionAt", { va });
  xrefs = (va: number) => this.c<Xref[]>("xrefs", { va });
  addressInfo = (va: number) => this.c<AddressInfo>("addressInfo", { va });
  search = (query: string, limit = 200) => this.c<SearchHit[]>("search", { query, limit });
  vaToOffset = (va: number) => this.c<number | null>("vaToOffset", { va });
  offsetToVa = (offset: number) => this.c<number | null>("offsetToVa", { offset });
  rename = (va: number, text: string) => this.c<null>("rename", { va, text });
  setComment = (va: number, text: string) => this.c<null>("setComment", { va, text });
  annotations = () => this.c<Annotations>("annotations");
  setAnnotations = (a: Annotations) => this.c<null>("setAnnotations", a);
  pseudocode = (va: number) => this.c<Pseudocode | null>("pseudocode", { va });
  /** The function in SSA form (phi nodes, constants, dead definitions), as lines like pseudocode. */
  ssa = (va: number) => this.c<Pseudocode | null>("ssa", { va });
  /** C-like text generated from the SSA form (an alternative to `pseudocode`). */
  pseudocodeFromSsa = (va: number) => this.c<Pseudocode | null>("pseudocodeFromSsa", { va });
  callees = (va: number) => this.c<Callee[]>("callees", { va });
  searchAdvanced = (kind: SearchKind, query: string) => this.c<Hit[]>("searchAdvanced", { kind, query });
  makeFunction = (va: number) => this.c<null>("makeFunction", { va });
  reanalyze = () => this.c<AnalysisStats>("reanalyze");
  /** Applies the options; the engine re-analyses only if one that matters to analysis changed. */
  setAnalysisOptions = (options: AnalysisOptions) => this.c<AnalysisStats>("setAnalysisOptions", options);
  patch = (offset: number, hex: string) => this.c<null>("patch", { offset, hex });
  revertPatches = () => this.c<null>("revertPatches");
  patchedOffsets = () => this.c<number[]>("patchedOffsets");
  exportIdc = () => this.c<string>("exportIdc");
  setBookmark = (va: number, text: string | null) => this.c<null>("setBookmark", { va, text });
  frame = (va: number) => this.c<Frame | null>("frame", { va });
  names = () => this.c<NameEntry[]>("names");
  callGraph = (va: number, up = 1, down = 2) => this.c<CallGraph | null>("callGraph", { va, up, down });
  setItem = (va: number, kind: ItemKind, count = 1) => this.c<null>("setItem", { va, kind, count });
  cycleData = (va: number) => this.c<ItemKind>("cycleData", { va });
  makeString = (va: number) => this.c<null>("makeString", { va });
  makeCode = (va: number) => this.c<null>("makeCode", { va });
  /** Returns true when analysis re-ran (function undefined). */
  undefine = (va: number) => this.c<boolean>("undefine", { va });
  patchInstruction = (va: number, op: InsnPatch) => this.c<null>("patchInstruction", { va, op });
  /** null when there is nothing to undo; otherwise whether analysis re-ran. */
  undo = () => this.c<boolean | null>("undo");
  redo = () => this.c<boolean | null>("redo");
  history = () => this.c<[number, number]>("history");
  types = () => this.c<TypeLibrary>("types");
  /** Assembles x86 / x64 text at `va`; with `apply` it overwrites the code there. Returns the bytes as hex. */
  assemble = (va: number, text: string, apply = false) => this.c<string>("assemble", { va, text, apply });
  /** Searches Local Types and debug-info (DWARF / PDB) types by name. */
  findTypes = (query: string, limit = 40) => this.c<TypeHit[]>("findTypes", { query, limit });
  structDef = (name: string) => this.c<StructDef | null>("structDef", { name });
  /** [structs, enums] recovered from debug info. */
  debugTypeCounts = () => this.c<[number, number]>("debugTypeCounts");
  setTypes = (text: string) => this.c<number>("setTypes", { text });
  applyStruct = (va: number, name: string, count = 1) => this.c<null>("applyStruct", { va, name, count });
  /** Names an address range (RAM, a flash bank, a peripheral block). `kind`: ram, flash, rom, peripheral or other. */
  setRegion = (name: string, start: number, size: number, kind: string) => this.c<null>("setRegion", { name, start, size, kind });
  removeRegion = (start: number) => this.c<null>("removeRegion", { start });
  /** Sets the prototype of the function at `va` from C text (`int __stdcall f(char *s, DWORD n)`); empty removes it. Rejects with the reason when the text is not a prototype. */
  setPrototype = (va: number, text: string) => this.c<null>("setPrototype", { va, text });
  /** Marks or unmarks the function at `va` as non-returning; re-analyzes when changed. */
  setNoreturn = (va: number, noreturn: boolean) => this.c<boolean>("setNoreturn", { va, noreturn });
  /** Types a pseudocode variable (IDA's `Y`): `va` is the function address, `ty` like `MY_STRUCT *` (empty resets). */
  setVarType = (va: number, variable: string, ty: string) => this.c<null>("setVarType", { va, var: variable, ty });
  /** Renames a pseudocode variable; `variable` is its generated name, an empty `name` restores it. */
  setVarName = (va: number, variable: string, name: string) => this.c<null>("setVarName", { va, var: variable, ty: name });
  /** Applies an IDA-format `.pat` signature file. */
  applyPat = (text: string) => this.c<SigReport>("applyPat", { text });
  /** IDA binary signatures (`.sig`). */
  applySig = (bytes: ArrayBuffer) => {
    const hex = Array.from(new Uint8Array(bytes), (b) => b.toString(16).padStart(2, "0")).join("");
    return this.c<SigReport>("applySig", { hex });
  };
  /** `.pat` text for the named functions (only runtime ones with `library`). */
  makePat = (library = false) => this.c<string>("makePat", { library });
  /** IDA's H / R / B / M; `n` is the number operand's index (null = all of them). */
  setOperandFormat = (va: number, kind: string, n: number | null, enumName?: string) =>
    this.c<null>("setOperandFormat", { va, kind, n, enum: enumName ?? null });
  /** Enums able to express `value`, with the symbolic text: [enum, text][]. */
  enumCandidates = (value: number, param?: string) => this.c<[string, string][]>("enumCandidates", { value, param: param ?? null });

  /** Desktop: a PDB next to the binary (or at its recorded path), if one exists. */
  async findPdb(binaryPath: string): Promise<string | null> {
    if (this.backend.kind !== "native") return null;
    return (await this.backend.raw({ op: "find_pdb", handle: this.handle, path: binaryPath })) as string | null;
  }

  /** Desktop: names for a microcontroller's peripherals and registers from an SVD file. */
  async loadSvdPath(path: string): Promise<SvdReport> {
    return (await this.backend.raw({ op: "load_svd", handle: this.handle, path })) as SvdReport;
  }

  async loadSvdBytes(bytes: ArrayBuffer): Promise<SvdReport> {
    const u8 = new Uint8Array(bytes);
    let hex = "";
    for (let i = 0; i < u8.length; i++) hex += u8[i].toString(16).padStart(2, "0");
    return this.c<SvdReport>("loadSvd", { hex });
  }

  async loadPdbPath(path: string, force = false): Promise<PdbReport> {
    return (await this.backend.raw({ op: "load_pdb", handle: this.handle, path, args: { force } })) as PdbReport;
  }

  async loadPdbBytes(bytes: ArrayBuffer, force = false): Promise<PdbReport> {
    const u8 = new Uint8Array(bytes);
    let hex = "";
    for (let i = 0; i < u8.length; i++) hex += u8[i].toString(16).padStart(2, "0");
    return this.c<PdbReport>("loadPdb", { hex, force });
  }

  /** Writes the (patched) file. Desktop: straight to disk; browser: returns the bytes. */
  async exportPatched(path: string | null): Promise<Uint8Array | null> {
    if (this.backend.kind === "native" && path) {
      await this.backend.raw({ op: "export_patched", handle: this.handle, path });
      return null;
    }
    const info = await this.info();
    const out = new Uint8Array(info.file_size);
    for (let off = 0; off < info.file_size; off += 1 << 20) out.set(await this.read(off, Math.min(1 << 20, info.file_size - off)), off);
    return out;
  }

  async read(offset: number, len: number): Promise<Uint8Array> {
    const hex = await this.c<string>("read", { offset, len });
    const out = new Uint8Array(hex.length / 2);
    for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.substr(i * 2, 2), 16);
    return out;
  }

  close = () => this.backend.close(this.handle);
}
