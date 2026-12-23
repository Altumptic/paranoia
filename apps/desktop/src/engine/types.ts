// Mirror of crates/paranoia-core/src/model.rs. Keep in sync with the Rust side.

export type Format = "pe" | "elf" | "macho" | "raw";
export type Arch = "x86" | "x86_64" | "arm" | "thumb" | "arm64" | "mips" | "powerpc" | "riscv" | "unknown";

export interface Perms {
  r: boolean;
  w: boolean;
  x: boolean;
}

export interface Section {
  name: string;
  segment: string | null;
  vaddr: number;
  vsize: number;
  offset: number;
  raw_size: number;
  perms: Perms;
  entropy: number;
  flags: number;
}

export interface Import {
  name: string;
  library: string;
  address: number;
  ordinal: number | null;
}

export interface Export {
  name: string;
  address: number;
  ordinal: number | null;
  forward: string | null;
}

export type SymbolKind = "function" | "object" | "section" | "file" | "other";

export interface Symbol {
  name: string;
  address: number;
  size: number;
  kind: SymbolKind;
  global: boolean;
}

export interface Hashes {
  md5: string;
  sha1: string;
  sha256: string;
  imphash: string | null;
}

export interface Mitigation {
  name: string;
  enabled: boolean;
  detail: string;
}

export interface KeyValue {
  key: string;
  value: string;
}

export interface ToolchainInfo {
  language: string;
  compiler: string | null;
  version: string | null;
  module: string | null;
  runtime_notes: string[];
  confidence: "high" | "medium" | "low" | string;
  evidence: string[];
}

export interface PackerVerdict {
  level: "clean" | "review" | "likely_packed" | string;
  summary: string;
  reasons: string[];
  max_exec_entropy: number;
}

export interface FunctionBreakdown {
  total: number;
  user: number;
  library: number;
  thunks: number;
  named: number;
}

export interface CapabilityMatch {
  name: string;
  library: string;
  address: number;
  callers: number;
}

export interface CapabilityCluster {
  category: string;
  severity: "high" | "medium" | "info" | string;
  matches: CapabilityMatch[];
}

export interface TriageString {
  address: number | null;
  offset: number;
  value: string;
  xrefs: number;
  tags: string[];
}

export interface TriageFunction {
  address: number;
  name: string;
  size: number;
  instructions: number;
  xrefs: number;
  capabilities: string[];
  callees: string[];
  strings: string[];
}

export interface TriageReport {
  toolchain: ToolchainInfo;
  packer: PackerVerdict;
  functions: FunctionBreakdown;
  capabilities: CapabilityCluster[];
  top_strings: TriageString[];
  top_functions: TriageFunction[];
}

export interface BinaryInfo {
  file_name: string;
  file_size: number;
  format: Format;
  arch: Arch;
  bits: number;
  endian: "little" | "big";
  kind: string;
  entry: number;
  image_base: number;
  entropy: number;
  entropy_map: number[];
  hashes: Hashes;
  sections: Section[];
  imports: Import[];
  exports: Export[];
  libraries: string[];
  symbol_count: number;
  mitigations: Mitigation[];
  headers: KeyValue[];
  warnings: string[];
  disassembly_supported: boolean;
  toolchain?: ToolchainInfo;
}

export type Flow = "none" | "call" | "jump" | "condjump" | "ret" | "interrupt";
export type TokenKind = "text" | "register" | "number" | "keyword" | "symbol" | "address" | "punct" | "prefix";

export interface Token {
  t: string;
  k: TokenKind;
}

export interface Instruction {
  address: number;
  size: number;
  bytes: string;
  mnemonic: string;
  operands: Token[];
  flow: Flow;
  target: number | null;
  comment: string | null;
  label: string | null;
  user_comment: string | null;
}

export type EdgeKind = "uncond" | "true" | "false" | "fall" | "case";

export interface Edge {
  to: number;
  kind: EdgeKind;
}

export type FunctionSource = "entry" | "export" | "symbol" | "exceptiontable" | "call" | "scan" | "user" | "vtable";

export interface FunctionSummary {
  address: number;
  name: string;
  size: number;
  blocks: number;
  instructions: number;
  calls: number;
  xrefs: number;
  source: FunctionSource;
  is_import_thunk: boolean;
  /** Recognised runtime-library function (signatures or PDB module). */
  library?: boolean;
}

export interface SigReport {
  signatures: number;
  matched: number;
  /** Library name from a `.sig` header (empty for `.pat`). */
  library?: string;
  names: [number, string][];
}

export interface GraphBlock {
  start: number;
  end: number;
  instructions: Instruction[];
  succs: Edge[];
}

export interface FunctionGraph {
  address: number;
  name: string;
  blocks: GraphBlock[];
}

export interface StringEntry {
  offset: number;
  address: number | null;
  section: string | null;
  encoding: "ascii" | "utf16";
  value: string;
  xrefs: number;
}

export interface Xref {
  from: number;
  to: number;
  kind: "call" | "jump" | "data";
  function: number | null;
  function_name: string | null;
  text?: string | null;
}

export interface AnalysisStats {
  functions: number;
  instructions: number;
  blocks: number;
  strings: number;
  xrefs: number;
  millis: number;
}

export interface AddressInfo {
  address: number;
  offset: number | null;
  section: string | null;
  name: string | null;
  function: number | null;
  function_name: string | null;
  executable: boolean;
  /** `file:line` from DWARF debug info. */
  source?: string;
  /** The named memory region the address is in (yours, or the Cortex-M map's). */
  region?: string;
  /** The register at this address, from an SVD file (or the Cortex-M core registers), with its bit fields. */
  register?: { name: string; address: number; bits: number; description: string; fields: { name: string; lsb: number; width: number; description: string }[] };
}

export interface SearchHit {
  kind: "address" | "function" | "import" | "export" | "string" | "name";
  label: string;
  detail: string;
  address: number;
}

export interface Annotations {
  names: Record<string, string>;
  comments: Record<string, string>;
  functions?: number[];
  bookmarks?: Record<string, string>;
  patches?: Record<string, number>;
  items?: Record<string, { kind: ItemKind; count: number }>;
  undefined?: number[];
  types?: TypeLibrary;
  /** Pseudocode variable types (IDA's `Y`): function address → variable → C type. */
  var_types?: Record<string, Record<string, string>>;
  /** Named memory regions set by the user. */
  regions?: { name: string; start: number; size: number; kind: string }[];
  /** Function prototypes set by the user: function address → C declaration. */
  protos?: Record<string, string>;
  /** Renamed pseudocode variables: function address → generated name → user name. */
  var_names?: Record<string, Record<string, string>>;
  /** Functions marked non-returning by the user. */
  noreturn_functions?: number[];
}

export type ItemKind = "byte" | "word" | "dword" | "qword" | "ascii" | "utf16" | "code" | "struct";
export type InsnPatch = "nop" | "invert" | "jmp";

export interface FrameVar {
  offset: number;
  name: string;
  size: number;
  reads: number;
  writes: number;
  first_use: number;
}

export interface Frame {
  address: number;
  base: string;
  local_size: number;
  saved: string[];
  vars: FrameVar[];
}

export interface NameEntry {
  address: number;
  name: string;
  kind: "function" | "import" | "export" | "label" | "data" | "string" | "user";
}

export interface CallNode {
  address: number;
  name: string;
  kind: "root" | "caller" | "callee" | "import";
  depth: number;
}

export interface CallGraph {
  root: number;
  nodes: CallNode[];
  edges: [number, number][];
}

export interface PseudoLine {
  address: number | null;
  indent: number;
  tokens: Token[];
}

export interface Pseudocode {
  address: number;
  name: string;
  lines: PseudoLine[];
  note: string | null;
}

export interface Callee {
  address: number;
  name: string;
  count: number;
  is_import: boolean;
}

export interface PdbReport {
  functions: number;
  names: number;
  /** Struct / union / enum definitions imported from the PDB's type stream. */
  types: number;
  guid: string;
  matched: boolean;
}

export interface StructField {
  name: string;
  ty: string;
  offset: number;
  elem_size: number;
  count: number;
  nested: string | null;
  pointer: boolean;
}

export interface StructDef {
  name: string;
  size: number;
  align: number;
  fields: StructField[];
}

export interface TypeLibrary {
  source: string;
  structs: Record<string, StructDef>;
  enums: Record<string, { name: string; members: [string, number][] }>;
}

/** A type-name match: Local Types ("user") layered over DWARF / PDB types ("debug"). */
export interface TypeHit {
  name: string;
  kind: "struct" | "enum";
  size: number;
  origin: "user" | "debug";
}

/** A polymorphic C++ class found from run-time type information or `vtable for` symbols. */
export interface CppClass {
  name: string;
  /** Address of its type descriptor or type_info object; 0 when it is known from a symbol only. */
  type_info: number;
  bases: string[];
  /** One table per base sub-object that has one; `offset` is where that sub-object starts. */
  vtables: { address: number; offset: number; methods: number[] }[];
}

export type SearchKind = "bytes" | "text" | "immediate";

export interface Hit {
  address: number | null;
  offset: number;
  function: string | null;
  preview: string;
}
