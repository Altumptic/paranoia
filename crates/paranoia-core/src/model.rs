//! Serializable data model shared by every Terrako front-end
//! (desktop app, CLI, WebAssembly build).

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Format {
    Pe,
    Elf,
    MachO,
    /// Firmware or a raw image: no header, the user gave the architecture and base.
    Raw,
}

impl Format {
    pub fn label(self) -> &'static str {
        match self {
            Format::Pe => "PE",
            Format::Elf => "ELF",
            Format::MachO => "Mach-O",
            Format::Raw => "Raw image",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Arch {
    X86,
    X86_64,
    Arm,
    /// 32-bit ARM whose code is Thumb-2.
    Thumb,
    Arm64,
    Mips,
    PowerPc,
    RiscV,
    Unknown,
}

impl Arch {
    pub fn label(self) -> &'static str {
        match self {
            Arch::X86 => "x86",
            Arch::X86_64 => "x86-64",
            Arch::Arm => "ARM",
            Arch::Thumb => "ARM (Thumb-2)",
            Arch::Arm64 => "AArch64",
            Arch::Mips => "MIPS",
            Arch::PowerPc => "PowerPC",
            Arch::RiscV => "RISC-V",
            Arch::Unknown => "unknown",
        }
    }

    /// Whether the disassembler can decode this architecture.
    pub fn disassembly_supported(self) -> bool {
        matches!(self, Arch::X86 | Arch::X86_64 | Arch::Arm | Arch::Thumb | Arch::Arm64 | Arch::Mips | Arch::RiscV | Arch::PowerPc)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Endian {
    Little,
    Big,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Perms {
    pub r: bool,
    pub w: bool,
    pub x: bool,
}

impl std::fmt::Display for Perms {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}{}{}", if self.r { 'r' } else { '-' }, if self.w { 'w' } else { '-' }, if self.x { 'x' } else { '-' })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Section {
    pub name: String,
    /// Owning segment (Mach-O) when applicable.
    pub segment: Option<String>,
    pub vaddr: u64,
    pub vsize: u64,
    pub offset: u64,
    pub raw_size: u64,
    pub perms: Perms,
    /// Shannon entropy of the raw bytes, 0.0 ..= 8.0.
    pub entropy: f64,
    pub flags: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Import {
    pub name: String,
    pub library: String,
    /// Address of the slot (IAT entry / GOT / lazy pointer) the code references.
    pub address: u64,
    pub ordinal: Option<u16>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Export {
    pub name: String,
    pub address: u64,
    pub ordinal: Option<u32>,
    /// `lib!symbol` when the export is forwarded elsewhere.
    pub forward: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SymbolKind {
    Function,
    Object,
    Section,
    File,
    Other,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Symbol {
    pub name: String,
    pub address: u64,
    pub size: u64,
    pub kind: SymbolKind,
    pub global: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Hashes {
    pub md5: String,
    pub sha1: String,
    pub sha256: String,
    /// PE import hash (Mandiant imphash) when applicable.
    pub imphash: Option<String>,
}

/// Exploit mitigations detected in the image, in `checksec` style.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Mitigation {
    pub name: String,
    pub enabled: bool,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeyValue {
    pub key: String,
    pub value: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ToolchainInfo {
    /// Primary detected language: "Rust", "Go", "Rattle", "C/C++", or "Unknown".
    pub language: String,
    /// Compiler / toolchain name if identified (e.g. "rustc", "gc (Go)", "rattle", "MSVC", "GCC", "Clang", "MinGW").
    pub compiler: Option<String>,
    /// Extracted toolchain version (e.g. "1.94.1", "go1.26.0").
    pub version: Option<String>,
    /// Primary module/crate path if recoverable (e.g. Go main module from `.go.buildinfo`).
    pub module: Option<String>,
    /// Notable runtime or layout notes for the analyst.
    pub runtime_notes: Vec<String>,
    /// Detection confidence: "high", "medium", or "low".
    pub confidence: String,
    /// Concrete binary evidence strings.
    pub evidence: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BinaryInfo {
    pub file_name: String,
    pub file_size: u64,
    pub format: Format,
    pub arch: Arch,
    pub bits: u8,
    pub endian: Endian,
    pub kind: String,
    pub entry: u64,
    pub image_base: u64,
    pub entropy: f64,
    /// Entropy of consecutive fixed-size chunks across the whole file (for the overview map).
    pub entropy_map: Vec<f32>,
    pub hashes: Hashes,
    pub sections: Vec<Section>,
    pub imports: Vec<Import>,
    pub exports: Vec<Export>,
    pub libraries: Vec<String>,
    pub symbol_count: usize,
    pub mitigations: Vec<Mitigation>,
    /// Format-specific header fields rendered as key/value pairs.
    pub headers: Vec<KeyValue>,
    pub warnings: Vec<String>,
    pub disassembly_supported: bool,
    #[serde(default)]
    pub toolchain: ToolchainInfo,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Flow {
    None,
    Call,
    Jump,
    CondJump,
    Ret,
    Interrupt,
}

/// Token classes used by the UI for syntax highlighting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TokenKind {
    Text,
    Register,
    Number,
    Keyword,
    Symbol,
    Address,
    Punct,
    Prefix,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Token {
    pub t: String,
    pub k: TokenKind,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Instruction {
    pub address: u64,
    pub size: u32,
    pub bytes: String,
    pub mnemonic: String,
    pub operands: Vec<Token>,
    pub flow: Flow,
    /// Direct branch / call target, or the address of a referenced memory operand.
    pub target: Option<u64>,
    /// Auto-generated annotation (string literal, import name, ...).
    pub comment: Option<String>,
    /// Function name or `loc_` label when this address starts a function / block.
    pub label: Option<String>,
    pub user_comment: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EdgeKind {
    Uncond,
    True,
    False,
    Fall,
    /// One target of a recovered jump table.
    Case,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Edge {
    pub to: u64,
    pub kind: EdgeKind,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BasicBlock {
    pub start: u64,
    pub end: u64,
    pub succs: Vec<Edge>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FunctionSource {
    Entry,
    Export,
    Symbol,
    ExceptionTable,
    Call,
    /// Found by scanning uncovered code for a prologue or a relocation target.
    Scan,
    User,
    /// A slot of a C++ virtual table (see `rtti`).
    VTable,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FunctionSummary {
    pub address: u64,
    pub name: String,
    pub size: u64,
    pub blocks: usize,
    pub instructions: usize,
    pub calls: usize,
    pub xrefs: usize,
    pub source: FunctionSource,
    pub is_import_thunk: bool,
    /// Recognised as a runtime-library function (signatures or PDB module).
    #[serde(default)]
    pub library: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GraphBlock {
    pub start: u64,
    pub end: u64,
    pub instructions: Vec<Instruction>,
    pub succs: Vec<Edge>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FunctionGraph {
    pub address: u64,
    pub name: String,
    pub blocks: Vec<GraphBlock>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum StringEncoding {
    Ascii,
    Utf16,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StringEntry {
    pub offset: u64,
    pub address: Option<u64>,
    pub section: Option<String>,
    pub encoding: StringEncoding,
    pub value: String,
    pub xrefs: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum XrefKind {
    Call,
    Jump,
    Data,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Xref {
    pub from: u64,
    pub to: u64,
    pub kind: XrefKind,
    /// Function containing `from`, if known.
    pub function: Option<u64>,
    pub function_name: Option<String>,
    /// The referencing instruction, rendered (for the xrefs dialog).
    #[serde(default)]
    pub text: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnalysisStats {
    pub functions: usize,
    pub instructions: usize,
    pub blocks: usize,
    pub strings: usize,
    pub xrefs: usize,
    pub millis: u64,
}

/// What lives at an address, used by "Go to" and hover tooltips.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AddressInfo {
    pub address: u64,
    pub offset: Option<u64>,
    pub section: Option<String>,
    pub name: Option<String>,
    pub function: Option<u64>,
    pub function_name: Option<String>,
    pub executable: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    /// The named memory region the address is in (yours, or the Cortex-M map's).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    /// The register at this address, from an SVD file, with its bit fields.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub register: Option<crate::svd::Register>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SearchHit {
    pub kind: String,
    pub label: String,
    pub detail: String,
    pub address: u64,
}

/// What auto-analysis and the decompiler do. The defaults are what every front-end uses unless the
/// user changes them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct AnalysisOptions {
    /// Look for functions nothing points at, in code the recursive descent did not reach.
    pub gap_scan: bool,
    /// Name runtime and library functions with the built-in signature packs.
    pub library_signatures: bool,
    /// Shortest run of printable characters listed as a string (2 to 64).
    pub min_string_length: u32,
    /// Split pseudocode variables by reaching definitions.
    pub ssa_variables: bool,
    /// Leave out assignments proved dead and note values proved constant.
    pub ssa_facts: bool,
}

impl Default for AnalysisOptions {
    fn default() -> Self {
        AnalysisOptions { gap_scan: true, library_signatures: true, min_string_length: 4, ssa_variables: true, ssa_facts: true }
    }
}

impl AnalysisOptions {
    pub(crate) fn clamped(mut self) -> Self {
        self.min_string_length = self.min_string_length.clamp(2, 64);
        self
    }

    pub(crate) fn changes_analysis(&self, other: &Self) -> bool {
        (self.gap_scan, self.library_signatures, self.min_string_length)
            != (other.gap_scan, other.library_signatures, other.min_string_length)
    }
}
