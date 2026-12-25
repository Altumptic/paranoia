//! # paranoia-core
//!
//! The analysis engine behind Terrako: loads PE, ELF and Mach-O images,
//! disassembles x86, x86-64 and AArch64, discovers functions and basic
//! blocks, and builds cross references. It has no I/O, no threads and no
//! C dependencies, so the same code runs in the desktop app, the CLI and
//! WebAssembly.
//!
//! ```no_run
//! let bytes = std::fs::read("sample.exe").unwrap();
//! let mut bin = paranoia_core::Binary::load("sample.exe", bytes).unwrap();
//! bin.analyze();
//! for f in bin.functions().iter().take(10) {
//!     println!("{:#x} {}", f.address, f.name);
//! }
//! ```

#![forbid(unsafe_code)]

mod analysis;
pub mod api;
pub mod archguess;
mod arm;
mod asm_x86;
#[cfg(test)]
mod compiled_diff;
#[cfg(test)]
mod compiled_float_diff;
mod cpp_view;
mod demangle;
pub mod disasm;
mod discover;
mod dwarf;
pub mod firmware;
mod flirt_sig;
mod frame;
mod items;
#[cfg(test)]
mod lifter_tests;
mod loader;
pub mod memory;
mod metrics;
mod mips;
pub mod model;
#[cfg(test)]
mod native_diff_x86;
mod nav;
mod operands;
mod pdbsym;
mod pdbtypes;
mod ppc;
mod protos;
mod pseudo;
mod pseudo_opt;
mod pseudo_ssa;
mod pseudo_structs;
mod pseudo_types;
#[cfg(test)]
mod qemu_diff;
#[cfg(test)]
mod qemu_diff_a64;
mod riscv;
mod rtti;
mod sigs;
mod ssa;
pub use sigs::SigReport;
mod strings;
pub mod svd;
mod switch;
mod switch_risc;
pub mod toolchain;
mod tools;
pub mod triage;
mod types;
mod user_proto;

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};

pub use demangle::demangle;
pub use frame::{Frame, FrameVar};
pub use items::{string_name, DataItem, ItemKind};
pub use loader::detect;
pub use model::*;
pub use nav::{CallGraph, CallNode, InsnPatch, NameEntry};
pub use pdbsym::PdbReport;
pub use pseudo::{PseudoLine, Pseudocode};
pub use rtti::{CppClass, VTable};
pub use tools::{parse_pattern, Callee, Hit, SearchKind};
pub use triage::{CapabilityCluster, CapabilityMatch, FunctionBreakdown, PackerVerdict, TriageFunction, TriageReport, TriageString};
pub use types::{EnumDef, Field, StructDef, TypeLibrary, TypeSource};

use analysis::{Analysis, CodeSource};
use disasm::{Disassembler, NameLookup};
use loader::{MapRange, Seed};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("unrecognized file format (expected PE, ELF or Mach-O; for firmware or a raw image, give its architecture)")]
    UnknownFormat,
    #[error("this is an {0} file: it has addresses but not the architecture, so say which CPU it is for")]
    NeedsRawOptions(&'static str),
    #[error("malformed {0} file: {1}")]
    Malformed(&'static str, String),
    #[error("address {0:#x} is not mapped")]
    Unmapped(u64),
}

/// What `Binary::load_svd` read.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SvdReport {
    pub device: String,
    pub peripherals: usize,
    pub registers: usize,
    /// Addresses that got a name they did not have.
    pub names: usize,
}

/// User-authored annotations, persisted per file hash by the front-ends.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Annotations {
    #[serde(default)]
    pub names: BTreeMap<u64, String>,
    #[serde(default)]
    pub comments: BTreeMap<u64, String>,
    /// Functions defined by hand (IDA's `P`).
    #[serde(default)]
    pub functions: BTreeSet<u64>,
    #[serde(default)]
    pub bookmarks: BTreeMap<u64, String>,
    /// Patched bytes by file offset.
    #[serde(default)]
    pub patches: BTreeMap<u64, u8>,
    /// Data definitions (IDA's D / A / C).
    #[serde(default)]
    pub items: BTreeMap<u64, DataItem>,
    /// Automatically found functions the user undefined (IDA's U).
    #[serde(default)]
    pub undefined: BTreeSet<u64>,
    /// Local types (structs / enums) declared by the user.
    #[serde(default)]
    pub types: TypeLibrary,
    /// Operand representation overrides (IDA's H / R / B / M), by instruction.
    #[serde(default)]
    pub operands: BTreeMap<u64, Vec<operands::OperandFormat>>,
    /// Library function names recognised by user-applied signature files.
    #[serde(default)]
    pub library: BTreeMap<u64, String>,
    /// Variable types set in pseudocode (IDA's `Y`), by function address then variable name.
    #[serde(default)]
    pub var_types: BTreeMap<u64, BTreeMap<String, String>>,
    /// Pseudocode variables renamed by the user (IDA's `N` on a local), by function address,
    /// then the generated name (`v3`, `a1`, `var_8`) → the user's name.
    #[serde(default)]
    pub var_names: BTreeMap<u64, BTreeMap<String, String>>,
    /// Function prototypes set by the user (`int __stdcall f(char *s, DWORD n)`), by function
    /// address: the pseudocode signature, parameter names and types follow them.
    #[serde(default)]
    pub protos: BTreeMap<u64, String>,
    /// Named address ranges (RAM, flash banks, peripheral blocks) set by the user.
    #[serde(default)]
    pub regions: Vec<MemoryRegion>,
    /// Functions marked non-returning by the user (stops fall-through after calls to them).
    #[serde(default)]
    pub noreturn_functions: BTreeSet<u64>,
}

/// A named range of addresses: `kind` is `ram`, `flash`, `rom`, `peripheral` or `other`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryRegion {
    pub name: String,
    pub start: u64,
    pub size: u64,
    pub kind: String,
}

#[derive(Default)]
struct SourceLines {
    files: Vec<String>,
    lines: Vec<(u64, u32, u32)>,
}

/// A loaded binary plus everything we learned about it.
pub struct Binary {
    file: Vec<u8>,
    slice: (usize, usize),
    info: BinaryInfo,
    ranges: Vec<MapRange>,
    symbols: Vec<Symbol>,
    seeds: Vec<Seed>,
    /// Address → source line from DWARF.
    source: SourceLines,
    /// Struct / union / enum definitions carried by DWARF, merged into the annotations
    /// once analysis starts (user-defined types with the same name win).
    debug_types: TypeLibrary,
    /// Function prototypes carried by DWARF, by address: the return type and the parameter names
    /// and types shown in the pseudocode signature (a user-set prototype wins).
    debug_protos: HashMap<u64, crate::user_proto::Proto>,
    import_slots: HashMap<u64, usize>,
    /// Names from symbols and exports, by address.
    static_names: HashMap<u64, String>,
    analysis: Option<Analysis>,
    analysis_millis: u64,
    strings: Vec<StringEntry>,
    string_by_va: HashMap<u64, usize>,
    annotations: Annotations,
    /// Original values of patched bytes, by file offset.
    original_bytes: BTreeMap<u64, u8>,
    /// Addresses that start their own listing line in data (referenced, named, strings).
    marks: BTreeSet<u64>,
    /// Addresses named from a loaded PDB.
    pdb_names: BTreeSet<u64>,
    /// Undecorated-before-demangling names from the PDB (for `.pat` output).
    raw_names: HashMap<u64, String>,
    /// Functions whose PDB module is a Microsoft runtime library object.
    pdb_library: BTreeSet<u64>,
    /// Registers from a loaded SVD file (or the Cortex-M system map), by address (see `svd`).
    svd_registers: HashMap<u64, svd::Register>,
    /// Register names from a loaded SVD file, by address (see `svd`).
    svd_names: HashMap<u64, String>,
    /// Memory regions every Cortex-M part has (code, SRAM, peripherals, …); the user's own are in the annotations.
    builtin_regions: Vec<MemoryRegion>,
    /// Peripherals from a loaded SVD file: `(start, end, name)`, sorted by start.
    svd_ranges: Vec<(u64, u64, String)>,
    /// Built-in signature matches (recomputed by every analysis).
    lib_names: HashMap<u64, String>,
    /// C++ classes from RTTI or symbols, and the names they give tables and virtual functions
    /// (recomputed by every analysis; see `rtti`).
    classes: Vec<CppClass>,
    class_names: HashMap<u64, String>,
    /// Tables and virtual functions by address: the class (index in `classes`) and the offset of the table.
    vtable_at: HashMap<u64, (usize, u32)>,
    class_methods: HashMap<u64, (usize, u32)>,
    /// Struct layouts of the classes, read from the code that uses them (see `cpp_view`); filled when first needed.
    class_layouts: Mutex<HashMap<String, Arc<StructDef>>>,
    /// Which argument registers each function reads (see `callee_shape`); filled when first needed.
    arg_reads: Mutex<HashMap<u64, Arc<Option<ssa::ArgumentReads>>>>,
    /// Pointer slots the dynamic loader fills (`R_*_RELATIVE`), for reading tables of a PIE.
    relocated: HashMap<u64, u64>,
    /// Annotation snapshots for undo / redo.
    undo_stack: Vec<Annotations>,
    redo_stack: Vec<Annotations>,
    /// Cross-call argument types harvested while rendering pseudocode:
    /// caller address → callee address → argument types by position (None = unknown).
    /// Runtime cache, derived from `var_types`; not persisted and not undone.
    /// Reaching-definition variables in the decompiler (on); off keeps the older, coarser splitting.
    options: AnalysisOptions,
    /// 32-bit ARM: where ARM / Thumb code starts (`true` = Thumb); see `loader::fix_arm_thumb`.
    arm_modes: BTreeMap<u64, bool>,
    /// Relocation targets from the loader (see `discover`).
    code_pointers: Vec<u64>,
    call_args: HashMap<u64, HashMap<u64, Vec<Option<String>>>>,
    /// Result types harvested when a caller stores a known-typed variable from a call
    /// (callee address → C type). Same runtime-cache rules as `call_args`.
    ret_types: HashMap<u64, String>,
}

impl Binary {
    /// Parses `bytes`. Cheap: no disassembly happens until [`Binary::analyze`].
    pub fn load(file_name: &str, bytes: Vec<u8>) -> Result<Self, Error> {
        if loader::detect(&bytes).is_none() {
            if let Some(kind) = firmware::sniff(&bytes) {
                return Err(Error::NeedsRawOptions(kind));
            }
        }
        let (format, loaded) = loader::load(&bytes)?;
        Self::from_loaded(file_name, bytes, format, loaded)
    }

    /// Loads firmware or a raw image: a plain `.bin` placed at `opts.base`, or an Intel HEX or
    /// S-record file (which carries its own addresses). The architecture comes from `opts`;
    /// see [`firmware::guess`] for a way to suggest it and the base. The hashes and the bytes
    /// the analysis sees are those of the decoded image.
    pub fn load_raw(file_name: &str, bytes: Vec<u8>, opts: &firmware::RawOptions) -> Result<Self, Error> {
        let raw = |e: String| Error::Malformed("raw image", e);
        let (kind, segments, entry) = match firmware::decode(&bytes) {
            Some(d) => {
                let d = d.map_err(&raw)?;
                (d.kind, d.segments, d.entry)
            }
            None => ("Raw image", firmware::plain(&bytes, opts.base).map_err(&raw)?, None),
        };
        let built = firmware::build(kind, segments, entry, opts).map_err(raw)?;
        let cortex_m = built.loaded.kind.contains("Cortex-M");
        let mut bin = Self::from_loaded(file_name, built.data, Format::Raw, built.loaded)?;
        if cortex_m {
            bin.add_cortex_m_system();
        }
        Ok(bin)
    }

    fn from_loaded(file_name: &str, bytes: Vec<u8>, format: Format, mut loaded: loader::Loaded) -> Result<Self, Error> {
        if loaded.arch == Some(Arch::Arm) {
            loader::fix_arm_thumb(&mut loaded, format);
        }
        let arm_modes: BTreeMap<u64, bool> = loaded.arm_modes.iter().copied().collect();
        let code_pointers = std::mem::take(&mut loaded.pointers);
        let relocated: HashMap<u64, u64> = std::mem::take(&mut loaded.relocated).into_iter().collect();
        let slice = loaded.slice.unwrap_or((0, bytes.len()));
        let data = &bytes[slice.0..slice.0 + slice.1];

        let mut sections = loaded.sections;
        for s in &mut sections {
            let start = (s.offset as usize).min(data.len());
            let end = start.saturating_add(s.raw_size as usize).min(data.len());
            s.entropy = metrics::entropy(&data[start..end]);
        }
        let mut hashes = metrics::hashes(&bytes);
        hashes.imphash = loaded.imphash;
        let arch = loaded.arch.unwrap_or(Arch::Unknown);

        let mut ranges = loaded.ranges;
        ranges.sort_by_key(|r| r.vaddr);
        let mut warnings = loaded.warnings;
        if !arch.disassembly_supported() {
            warnings.push(format!("Disassembly for {} is not available yet; headers, imports and strings still work.", arch.label()));
        }

        let info = BinaryInfo {
            file_name: file_name.to_string(),
            file_size: bytes.len() as u64,
            format,
            arch,
            bits: loaded.bits,
            endian: if loaded.big_endian { Endian::Big } else { Endian::Little },
            kind: loaded.kind,
            entry: loaded.entry,
            image_base: loaded.image_base,
            entropy: metrics::entropy(&bytes),
            entropy_map: metrics::entropy_map(&bytes, 512),
            hashes,
            sections,
            imports: loaded.imports,
            exports: loaded.exports,
            libraries: loaded.libraries,
            symbol_count: loaded.symbols.len(),
            mitigations: loaded.mitigations,
            headers: loaded.headers,
            warnings,
            disassembly_supported: arch.disassembly_supported(),
            toolchain: ToolchainInfo::default(),
        };

        let import_slots = info.imports.iter().enumerate().filter(|(_, i)| i.address != 0).map(|(n, i)| (i.address, n)).collect();
        let mut static_names = HashMap::new();
        let pretty = |n: &str| demangle::demangle(n).unwrap_or_else(|| n.to_string());
        for s in &loaded.symbols {
            if matches!(s.kind, SymbolKind::Function | SymbolKind::Object) {
                static_names.entry(s.address).or_insert_with(|| pretty(&s.name));
            }
        }
        for e in &info.exports {
            if e.address != 0 {
                static_names.entry(e.address).or_insert_with(|| pretty(&e.name));
            }
        }

        // DWARF: names, function bounds, source lines and local types (symbols and exports take precedence).
        let mut info = info;
        let mut seeds = loaded.seeds;
        let mut source = SourceLines::default();
        let mut debug_types = TypeLibrary::default();
        let mut debug_protos = HashMap::new();
        if let Some(d) = dwarf::load(data, &info.sections, info.endian == Endian::Big) {
            let executable = |va: u64| ranges.iter().any(|r| r.perms.x && va >= r.vaddr && va < r.vaddr + r.vsize);
            let known: HashSet<u64> = seeds.iter().map(|s| s.address).collect();
            let mut added = 0usize;
            for (low, high, name) in &d.functions {
                if !executable(*low) {
                    continue;
                }
                static_names.entry(*low).or_insert_with(|| pretty(name));
                if !known.contains(low) {
                    seeds.push(Seed { address: *low, source: FunctionSource::Symbol, end: *high });
                    added += 1;
                }
            }
            for (va, name) in &d.globals {
                static_names.entry(*va).or_insert_with(|| pretty(name));
            }
            info.headers.push(KeyValue {
                key: "Debug info".into(),
                value: format!(
                    "DWARF: {} compile units, {} functions ({} new), {} globals, {} source files, {} prototypes",
                    d.units,
                    d.functions.len(),
                    added,
                    d.globals.len(),
                    d.files.len(),
                    d.protos.len()
                ),
            });
            source = SourceLines { files: d.files, lines: d.lines };
            debug_types = d.types;
            debug_protos = d.protos;
        }

        // Go: the runtime's function table survives stripping and gives every function with its name.
        let named_table = info
            .sections
            .iter()
            .find(|s| matches!(s.name.as_str(), ".gopclntab" | "__gopclntab"))
            .map(|s| (s.offset as usize, s.raw_size as usize));
        let looks_like_go = named_table.is_some() || data.windows(14).any(|w| w == b"\xff Go buildinf:");
        if looks_like_go && arch.disassembly_supported() {
            let executable = |va: u64| ranges.iter().any(|r| r.perms.x && va >= r.vaddr && va < r.vaddr + r.vsize);
            let text_base = ranges.iter().filter(|r| r.perms.x).map(|r| r.vaddr).min().unwrap_or(0);
            let readable: Vec<(usize, usize)> =
                info.sections.iter().filter(|s| !s.perms.x && s.raw_size > 0).map(|s| (s.offset as usize, s.raw_size as usize)).collect();
            if let Some(funcs) = loader::gopclntab::find(data, &readable, named_table, info.endian == Endian::Big, text_base, &executable) {
                let known: HashSet<u64> = seeds.iter().map(|s| s.address).collect();
                let mut added = 0usize;
                let mut names = 0usize;
                for f in &funcs {
                    if !known.contains(&f.entry) {
                        seeds.push(Seed { address: f.entry, source: FunctionSource::Symbol, end: (f.end > f.entry).then_some(f.end) });
                        added += 1;
                    }
                    // The function table is what the Go runtime prints, so its spelling wins over a
                    // symbol table's (`.abi0` suffixes): a function has one name, stripped or not.
                    if !f.name.starts_with("go_func_") && static_names.insert(f.entry, f.name.clone()).as_ref() != Some(&f.name) {
                        names += 1;
                    }
                }
                info.headers.push(KeyValue {
                    key: "Go function table".into(),
                    value: format!("{} functions ({} new, {} names added)", funcs.len(), added, names),
                });
            }
        }

        let toolchain = toolchain::detect(data, &info, &loaded.symbols, &[]);
        info.toolchain = toolchain;

        Ok(Binary {
            file: bytes,
            slice,
            info,
            ranges,
            symbols: loaded.symbols,
            seeds,
            source,
            debug_types,
            debug_protos,
            import_slots,
            static_names,
            analysis: None,
            analysis_millis: 0,
            strings: Vec::new(),
            string_by_va: HashMap::new(),
            annotations: Annotations::default(),
            original_bytes: BTreeMap::new(),
            marks: BTreeSet::new(),
            pdb_names: BTreeSet::new(),
            raw_names: HashMap::new(),
            pdb_library: BTreeSet::new(),
            svd_registers: HashMap::new(),
            svd_names: HashMap::new(),
            builtin_regions: Vec::new(),
            svd_ranges: Vec::new(),
            lib_names: HashMap::new(),
            classes: Vec::new(),
            class_names: HashMap::new(),
            vtable_at: HashMap::new(),
            class_methods: HashMap::new(),
            class_layouts: Mutex::default(),
            arg_reads: Mutex::default(),
            relocated,
            undo_stack: Vec::new(),
            redo_stack: Vec::new(),
            options: AnalysisOptions::default(),
            arm_modes,
            code_pointers,
            call_args: HashMap::new(),
            ret_types: HashMap::new(),
        })
    }

    pub fn info(&self) -> &BinaryInfo {
        &self.info
    }

    pub fn symbols(&self) -> &[Symbol] {
        &self.symbols
    }

    /// Bytes of the analyzed image (the selected slice for universal binaries).
    pub fn data(&self) -> &[u8] {
        &self.file[self.slice.0..self.slice.0 + self.slice.1]
    }

    pub fn is_analyzed(&self) -> bool {
        self.analysis.is_some()
    }

    // --------------------------------------------------------------------------------------------
    // Address translation
    // --------------------------------------------------------------------------------------------

    fn range_of(&self, va: u64) -> Option<&MapRange> {
        // Ranges are few (tens); prefer the most specific (smallest) mapping.
        self.ranges.iter().filter(|r| r.contains(va)).min_by_key(|r| r.vsize)
    }

    pub fn va_to_offset(&self, va: u64) -> Option<u64> {
        let r = self.range_of(va)?;
        let delta = va - r.vaddr;
        (delta < r.file_size).then(|| r.offset + delta)
    }

    pub fn offset_to_va(&self, offset: u64) -> Option<u64> {
        self.ranges
            .iter()
            .filter(|r| offset >= r.offset && offset < r.offset + r.file_size)
            .min_by_key(|r| r.file_size)
            .map(|r| r.vaddr + (offset - r.offset))
    }

    /// File bytes backing `va` up to the end of its mapping.
    pub fn bytes_at(&self, va: u64) -> Option<&[u8]> {
        let r = self.range_of(va)?;
        let delta = va - r.vaddr;
        if delta >= r.file_size {
            return None;
        }
        let data = self.data();
        let start = (r.offset + delta) as usize;
        let end = ((r.offset + r.file_size) as usize).min(data.len());
        (start < end).then(|| &data[start..end])
    }

    pub fn is_executable(&self, va: u64) -> bool {
        self.range_of(va).is_some_and(|r| r.perms.x)
    }

    pub fn section_of(&self, va: u64) -> Option<&Section> {
        self.info.sections.iter().filter(|s| va >= s.vaddr && va < s.vaddr + s.vsize.max(1) && s.vaddr != 0).min_by_key(|s| s.vsize)
    }

    /// Raw file read (hex view). Clamped to the end of the image.
    pub fn read(&self, offset: u64, len: usize) -> &[u8] {
        let data = self.data();
        let start = (offset as usize).min(data.len());
        &data[start..start.saturating_add(len).min(data.len())]
    }

    // --------------------------------------------------------------------------------------------
    // Analysis
    // --------------------------------------------------------------------------------------------

    /// Runs auto-analysis (function discovery, CFG, xrefs, strings). Idempotent.
    pub fn analyze(&mut self) -> AnalysisStats {
        #[cfg(not(target_arch = "wasm32"))]
        let t0 = std::time::Instant::now();

        if self.analysis.is_none() {
            let skip = self.annotations.undefined.clone();
            let mut seeds: Vec<Seed> = self.seeds.iter().filter(|s| !skip.contains(&s.address)).copied().collect();
            // C++ classes come from data alone; their virtual functions are functions even when
            // nothing calls them directly.
            self.build_classes();
            self.class_layouts = Mutex::default();
            self.arg_reads = Mutex::default();
            let known: HashSet<u64> = seeds.iter().map(|s| s.address).collect();
            let virtuals: BTreeSet<u64> =
                self.classes.iter().flat_map(|c| c.vtables.iter().flat_map(|t| t.methods.iter().copied())).collect();
            seeds.extend(virtuals.into_iter().filter(|a| !known.contains(a) && !skip.contains(a)).map(|address| Seed {
                address,
                source: FunctionSource::VTable,
                end: None,
            }));
            seeds.extend(self.annotations.functions.iter().filter(|a| self.is_executable(**a)).map(|&address| Seed {
                address,
                source: FunctionSource::User,
                end: None,
            }));
            let mut learned: Vec<(u64, bool)> = Vec::new();
            let a = if self.info.disassembly_supported {
                let mut dis = Disassembler::with_mode(self.info.arch, self.info.bits, self.info.endian == Endian::Big)
                    .with_arm_modes(self.arm_modes.clone());
                let bits = match self.info.arch {
                    Arch::X86 => 32,
                    Arch::X86_64 => 64,
                    _ => 0,
                };
                let arm = matches!(self.info.arch, Arch::Arm64 | Arch::Arm | Arch::Thumb | Arch::RiscV | Arch::Mips | Arch::PowerPc);
                let user_noreturn = self.annotations.noreturn_functions.clone();
                let mut r = analysis::run(&Source(self), &mut dis, &seeds, &skip, &user_noreturn, &self.static_names, arm, bits);
                learned = dis.take_learned_modes();
                // Code nothing points at: scan what the descent left uncovered, analyse again with
                // what the scan found, and repeat while it finds more.
                let mut loose = false;
                let rounds = if self.options.gap_scan { discover::MAX_ROUNDS + 3 } else { 0 };
                for _ in 0..rounds {
                    let known: HashSet<u64> = seeds.iter().map(|s| s.address).collect();
                    let found: Vec<Seed> = self
                        .scan_function_starts(&r, loose)
                        .into_iter()
                        .filter(|a| !known.contains(a) && !skip.contains(a))
                        .map(|address| Seed { address, source: FunctionSource::Scan, end: None })
                        .collect();
                    if found.is_empty() {
                        // Raw images: once the strict scan is spent, try again accepting starts without a prologue.
                        if self.is_scannable_raw() && !loose {
                            loose = true;
                            continue;
                        }
                        break;
                    }
                    seeds.extend(found);
                    let mut dis = Disassembler::with_mode(self.info.arch, self.info.bits, self.info.endian == Endian::Big);
                    r = analysis::run(&Source(self), &mut dis, &seeds, &skip, &user_noreturn, &self.static_names, arm, bits);
                }
                r
            } else {
                Analysis::default()
            };
            // `blx` targets switch instruction set: remember them for the listing and later runs.
            self.arm_modes.extend(learned);
            self.analysis = Some(a);
            if self.options.library_signatures {
                self.apply_builtin_signatures();
            } else {
                self.lib_names.clear();
            }
            self.build_strings(self.options.min_string_length as usize);
            self.build_marks();
            let tc = toolchain::detect(self.data(), &self.info, &self.symbols, &self.strings);
            self.info.toolchain = tc;
            #[cfg(not(target_arch = "wasm32"))]
            {
                self.analysis_millis = t0.elapsed().as_millis() as u64;
            }
        }

        let a = self.analysis.as_ref().unwrap();
        let stats = AnalysisStats {
            functions: a.functions.len(),
            instructions: a.instruction_count,
            blocks: a.block_count,
            strings: self.strings.len(),
            xrefs: a.xrefs.values().map(Vec::len).sum(),
            millis: self.analysis_millis,
        };
        stats
    }

    /// Chooses reaching-definition (SSA-style) variable recovery in the decompiler (default) or the older
    /// splitting that only separates top-level overwrites. Mainly for comparing the two.
    pub fn set_ssa_variables(&mut self, on: bool) {
        self.options.ssa_variables = on;
    }

    /// Whether the C view uses the SSA IR's facts (default on): assignments SSA proves dead are
    /// left out, and values it proves constant are noted (`// = 0x10`).
    pub fn set_ssa_facts(&mut self, on: bool) {
        self.options.ssa_facts = on;
    }

    pub fn analysis_options(&self) -> AnalysisOptions {
        self.options
    }

    /// Changes how the file is analysed and decompiled. The analysis is redone only when an option
    /// that affects it changed; names, comments and types the user set are kept.
    pub fn set_analysis_options(&mut self, options: AnalysisOptions) {
        let options = options.clamped();
        let redo = self.analysis.is_some() && self.options.changes_analysis(&options);
        self.options = options;
        if redo {
            self.reanalyze();
        }
    }

    /// Renders code at `va`, following ARM / Thumb switches in mixed 32-bit ARM images.
    pub(crate) fn render_code(&self, bytes: &[u8], va: u64, max: usize, names: &dyn disasm::NameLookup) -> Vec<Instruction> {
        match self.info.arch {
            Arch::Arm | Arch::Thumb if !self.arm_modes.is_empty() => {
                disasm::render_arm_modes(self.info.arch == Arch::Thumb, &self.arm_modes, bytes, va, max, names)
            }
            _ => disasm::render_mode(self.info.arch, self.info.bits, self.info.endian == Endian::Big, bytes, va, max, names),
        }
    }

    /// Whether 32-bit ARM code at `va` is Thumb.
    pub fn is_thumb_at(&self, va: u64) -> bool {
        disasm::arm_mode_at(&self.arm_modes, self.info.arch == Arch::Thumb, va)
    }

    /// The user's Local Types over the types from debug info (DWARF, PDB).
    pub fn type_view(&self) -> types::TypeView<'_> {
        types::TypeView { user: &self.annotations.types, debug: &self.debug_types, classes: None }
    }

    /// Struct / enum definitions recovered from debug info; runtime data, never saved.
    pub fn debug_types(&self) -> &TypeLibrary {
        &self.debug_types
    }

    /// Adds definitions from `lib` that no earlier source defined (the first source wins).
    pub(crate) fn add_debug_types(&mut self, lib: TypeLibrary) -> (usize, usize) {
        let (mut s, mut e) = (0, 0);
        for (name, def) in lib.structs {
            if let std::collections::btree_map::Entry::Vacant(v) = self.debug_types.structs.entry(name) {
                v.insert(def);
                s += 1;
            }
        }
        for (name, def) in lib.enums {
            if let std::collections::btree_map::Entry::Vacant(v) = self.debug_types.enums.entry(name) {
                v.insert(def);
                e += 1;
            }
        }
        (s, e)
    }

    fn build_strings(&mut self, min_len: usize) {
        // Byte runs inside code are mostly instruction noise; keep only convincing ones.
        let raw = strings::extract_where(self.data(), min_len, |s| {
            !self.offset_to_va(s.offset).is_some_and(|a| self.is_executable(a)) || looks_like_text(&s.value)
        });
        let mut out = Vec::with_capacity(raw.len());
        for s in raw {
            let address = self.offset_to_va(s.offset);
            let section = address.and_then(|a| self.section_of(a)).map(|s| s.name.clone());
            let xrefs = address
                .and_then(|a| self.analysis.as_ref()?.xrefs.get(&a))
                .map_or(0, |x| x.iter().filter(|r| r.kind == XrefKind::Data).count());
            out.push(StringEntry { offset: s.offset, address, section, encoding: s.encoding, value: s.value, xrefs });
        }
        self.string_by_va = out.iter().enumerate().filter_map(|(i, s)| Some((s.address?, i))).collect();
        self.strings = out;
    }

    fn build_marks(&mut self) {
        let mut m: BTreeSet<u64> = BTreeSet::new();
        if let Some(a) = &self.analysis {
            m.extend(a.xrefs.keys().copied());
        }
        m.extend(self.static_names.keys().copied());
        m.extend(self.class_names.keys().copied());
        m.extend(self.import_slots.keys().copied());
        m.extend(self.string_by_va.keys().copied());
        self.marks = m;
    }

    pub fn strings(&self) -> &[StringEntry] {
        &self.strings
    }

    fn function_name(&self, f: &analysis::Function) -> String {
        if let Some(n) = self.annotations.names.get(&f.address).or_else(|| self.static_names.get(&f.address)) {
            return n.clone();
        }
        if let Some(n) = self.library_name(f.address) {
            return n.clone();
        }
        if let Some(imp) = f.thunk_slot.and_then(|s| self.import_slots.get(&s)) {
            let n = &self.info.imports[*imp].name;
            return format!("j_{}", demangle::demangle(n).unwrap_or_else(|| n.clone()));
        }
        if let Some(n) = self.class_names.get(&f.address) {
            return n.clone();
        }
        if f.address == self.info.entry {
            return "start".into();
        }
        format!("sub_{:X}", f.address)
    }

    pub fn functions(&self) -> Vec<FunctionSummary> {
        let Some(a) = &self.analysis else { return Vec::new() };
        let mut v: Vec<FunctionSummary> = a
            .functions
            .iter()
            .map(|f| FunctionSummary {
                address: f.address,
                name: self.function_name(f),
                size: f.end.saturating_sub(f.address),
                blocks: f.blocks.len(),
                instructions: f.instructions,
                calls: f.calls.len(),
                xrefs: a.xrefs.get(&f.address).map_or(0, |x| x.iter().filter(|r| r.kind != XrefKind::Data).count()),
                source: f.source,
                is_import_thunk: f.thunk_slot.is_some(),
                library: !self.annotations.names.contains_key(&f.address)
                    && !self.static_names.contains_key(&f.address)
                    && self.library_name(f.address).is_some()
                    || self.pdb_library.contains(&f.address),
            })
            .collect();
        v.sort_by_key(|f| f.address);
        v
    }

    /// The name shown for an address in operands and labels.
    pub fn name_at(&self, va: u64) -> Option<String> {
        if let Some(n) = self.annotations.names.get(&va) {
            return Some(n.clone());
        }
        if let Some(a) = &self.analysis {
            if let Some(&i) = a.by_start.get(&va) {
                return Some(self.function_name(&a.functions[i]));
            }
        }
        if let Some(n) = self.static_names.get(&va).or_else(|| self.class_names.get(&va)) {
            return Some(n.clone());
        }
        if let Some(&i) = self.import_slots.get(&va) {
            let n = &self.info.imports[i].name;
            return Some(demangle::demangle(n).unwrap_or_else(|| n.clone()));
        }
        let a = self.analysis.as_ref()?;
        if let Some((start, _)) = a.block_index.get_key_value(&va) {
            return Some(format!("loc_{start:X}"));
        }
        self.auto_data_name(va)
    }

    fn function_index_containing(&self, va: u64) -> Option<usize> {
        let a = self.analysis.as_ref()?;
        if let Some(&i) = a.by_start.get(&va) {
            return Some(i);
        }
        let f = a.function_containing(va)?;
        a.by_start.get(&f.address).copied()
    }

    pub fn function_at(&self, va: u64) -> Option<FunctionSummary> {
        let i = self.function_index_containing(va)?;
        let start = self.analysis.as_ref()?.functions[i].address;
        self.functions().into_iter().find(|f| f.address == start)
    }

    fn annotate(&self, insns: &mut [Instruction]) {
        let a = self.analysis.as_ref();
        for ins in insns {
            let va = ins.address;
            let is_data = matches!(ins.mnemonic.as_str(), "db" | "dw" | "dd" | "dq" | "text" | "extrn");
            if is_data
                || a.is_some_and(|a| a.by_start.contains_key(&va) || a.block_index.contains_key(&va))
                || self.static_names.contains_key(&va)
                || self.class_names.contains_key(&va)
                || self.annotations.names.contains_key(&va)
            {
                ins.label = self.name_at(va);
            }
            if is_data && ins.mnemonic != "extrn" {
                if let Some(refs) = a.and_then(|a| a.xrefs.get(&va)) {
                    let mut parts: Vec<String> = Vec::new();
                    for r in refs.iter().take(2) {
                        let f = a.and_then(|a| a.function_containing(r.from));
                        let k = match r.kind {
                            XrefKind::Data => "o",
                            XrefKind::Call => "p",
                            XrefKind::Jump => "j",
                        };
                        parts.push(match f {
                            Some(f) => format!("{}+{:X}↑{k}", self.function_name(f), r.from - f.address),
                            None => format!("{:X}↑{k}", r.from),
                        });
                    }
                    if refs.len() > 2 {
                        parts.push(format!("+{} more", refs.len() - 2));
                    }
                    if !parts.is_empty() {
                        ins.comment = Some(format!("XREF: {}", parts.join(", ")));
                    }
                }
            }
            ins.user_comment = self.annotations.comments.get(&va).cloned();
            if let Some(t) = ins.target {
                if let Some(&si) = self.string_by_va.get(&t).filter(|_| !self.is_executable(t)) {
                    let s = &self.strings[si];
                    let prefix = if s.encoding == StringEncoding::Utf16 { "L" } else { "" };
                    let mut v: String = s.value.chars().take(120).collect();
                    if s.value.chars().count() > 120 {
                        v.push('…');
                    }
                    ins.comment = Some(format!("{prefix}\"{}\"", v.escape_debug()));
                } else if let Some(&ii) = self.import_slots.get(&t) {
                    let imp = &self.info.imports[ii];
                    if !imp.library.is_empty() {
                        ins.comment = Some(format!("{}!{}", imp.library, imp.name));
                    }
                } else if let Some(f) = a.and_then(|a| a.by_start.get(&t)).map(|&i| &a.unwrap().functions[i]) {
                    if let Some(&ii) = f.thunk_slot.and_then(|s| self.import_slots.get(&s)) {
                        let imp = &self.info.imports[ii];
                        if !imp.library.is_empty() {
                            ins.comment = Some(format!("{}!{}", imp.library, imp.name));
                        }
                    }
                }
            }
        }
    }

    /// Linear disassembly of up to `count` instructions starting at `va`.
    /// Code-and-data listing from `va` (see [`Binary::listing`]).
    pub fn disassemble(&self, va: u64, count: usize) -> Result<Vec<Instruction>, Error> {
        let mut v = self.listing(va, count)?;
        self.annotate_calls(&mut v);
        Ok(v)
    }

    /// The start of the function (or block) that precedes `va`, for scrolling a listing backwards.
    pub fn previous_anchor(&self, va: u64) -> Option<u64> {
        let a = self.analysis.as_ref()?;
        let r = self.range_of(va)?;
        let lo = r.vaddr.max(va.saturating_sub(0x400));
        let block = a.block_index.range(r.vaddr..va).next_back().map(|(s, _)| *s);
        let mark = self.marks.range(lo..va).next().copied();
        let item = self.annotations.items.range(lo..va).next().map(|(k, _)| *k);
        // Prefer the closest structural boundary; in big unstructured data step back ~1 KiB.
        match (block, mark.into_iter().chain(item).min()) {
            (Some(b), Some(m)) => Some(b.max(m.min(b.max(lo)))),
            (Some(b), None) if va - b <= 0x4000 => Some(b),
            (_, Some(m)) => Some(m),
            _ => (va > r.vaddr).then_some(lo),
        }
    }

    pub fn function_graph(&self, va: u64) -> Option<FunctionGraph> {
        let a = self.analysis.as_ref()?;
        let f = &a.functions[self.function_index_containing(va)?];
        let names = Names(self);
        let mut blocks = Vec::with_capacity(f.blocks.len());
        for b in &f.blocks {
            let bytes = self.bytes_at(b.start)?;
            let len = ((b.end - b.start) as usize).min(bytes.len());
            let mut insns = self.render_code(&bytes[..len], b.start, usize::MAX, &names);
            self.annotate(&mut insns);
            self.annotate_calls(&mut insns);
            blocks.push(GraphBlock { start: b.start, end: b.end, instructions: insns, succs: b.succs.clone() });
        }
        Some(FunctionGraph { address: f.address, name: self.function_name(f), blocks })
    }

    /// Function start addresses that reference `va` (fast: reads the xref index without disassembling).
    pub(crate) fn xref_functions(&self, va: u64) -> Vec<u64> {
        let Some(a) = &self.analysis else { return Vec::new() };
        let Some(refs) = a.xrefs.get(&va) else { return Vec::new() };
        let mut out: Vec<u64> = refs.iter().filter_map(|r| a.function_containing(r.from).map(|f| f.address)).collect();
        out.sort_unstable();
        out.dedup();
        out
    }

    pub fn xrefs_to(&self, va: u64) -> Vec<Xref> {
        let Some(a) = &self.analysis else { return Vec::new() };
        let mut v: Vec<Xref> = a
            .xrefs
            .get(&va)
            .map(|refs| {
                refs.iter()
                    .map(|r| {
                        let f = a.function_containing(r.from);
                        Xref {
                            from: r.from,
                            to: va,
                            kind: r.kind,
                            function: f.map(|f| f.address),
                            function_name: f.map(|f| self.function_name(f)),
                            text: None,
                        }
                    })
                    .collect()
            })
            .unwrap_or_default();
        v.sort_by_key(|x| x.from);
        v.dedup_by_key(|x| x.from);
        // The referencing instruction, like IDA's xrefs dialog shows.
        for x in v.iter_mut().take(400) {
            if let Some(i) = self.bytes_at(x.from).and_then(|b| self.render_code(b, x.from, 1, &Names(self)).into_iter().next()) {
                x.text = Some(format!("{} {}", i.mnemonic, i.operands.iter().map(|t| t.t.as_str()).collect::<String>()).trim().to_string());
            }
        }
        v
    }

    pub fn address_info(&self, va: u64) -> AddressInfo {
        let f = self.function_index_containing(va).map(|i| &self.analysis.as_ref().unwrap().functions[i]);
        AddressInfo {
            address: va,
            offset: self.va_to_offset(va),
            section: self.section_of(va).map(|s| s.name.clone()),
            name: self.name_at(va),
            function: f.map(|f| f.address),
            function_name: f.map(|f| self.function_name(f)),
            executable: self.is_executable(va),
            source: self.source_line(va),
            region: self.region_at(va).map(|r| r.name.clone()),
            register: self.register_info(va).cloned(),
        }
    }

    /// `file:line` for `va` from the DWARF line table.
    pub fn source_line(&self, va: u64) -> Option<String> {
        let i = self.source.lines.partition_point(|l| l.0 <= va).checked_sub(1)?;
        let (at, file, line) = self.source.lines[i];
        (va - at < 0x1000).then(|| format!("{}:{line}", self.source.files.get(file as usize).map(String::as_str).unwrap_or("?")))
    }

    /// Searches names, imports, exports and strings. A hex number is treated as an address.
    pub fn search(&self, query: &str, limit: usize) -> Vec<SearchHit> {
        let q = query.trim();
        let mut hits = Vec::new();
        if q.is_empty() {
            return hits;
        }
        let hex = q.trim_start_matches("0x").trim_start_matches("0X");
        if let Ok(addr) = u64::from_str_radix(hex, 16) {
            if self.range_of(addr).is_some() {
                hits.push(SearchHit {
                    kind: "address".into(),
                    label: format!("{addr:#x}"),
                    detail: self.name_at(addr).unwrap_or_default(),
                    address: addr,
                });
            }
        }
        let ql = q.to_lowercase();
        let m = |s: &str| s.to_lowercase().contains(&ql);
        let rank = |s: &str| {
            let l = s.to_lowercase();
            if l == ql {
                0
            } else if l.starts_with(&ql) {
                1
            } else {
                2
            }
        };
        // Collect everything that matches, then order by match quality.
        let mut found: Vec<(u8, u8, SearchHit)> = Vec::new();
        for f in self.functions() {
            if m(&f.name) {
                found.push((
                    rank(&f.name),
                    0,
                    SearchHit {
                        kind: "function".into(),
                        detail: format!("{} instructions", f.instructions),
                        address: f.address,
                        label: f.name,
                    },
                ));
            }
        }
        for i in &self.info.imports {
            if m(&i.name) {
                found.push((
                    rank(&i.name),
                    1,
                    SearchHit { kind: "import".into(), label: i.name.clone(), detail: i.library.clone(), address: i.address },
                ));
            }
        }
        for e in &self.info.exports {
            if e.address != 0 && m(&e.name) {
                found.push((
                    rank(&e.name),
                    2,
                    SearchHit { kind: "export".into(), label: e.name.clone(), detail: "export".into(), address: e.address },
                ));
            }
        }
        // Auto-named data and labels (aString, qword_…, user names on data).
        for n in self.names() {
            if matches!(n.kind.as_str(), "data" | "string" | "label" | "user") && m(&n.name) {
                found.push((
                    rank(&n.name),
                    2,
                    SearchHit { kind: "name".into(), detail: n.kind.clone(), label: n.name, address: n.address },
                ));
            }
        }
        for s in &self.strings {
            if found.len() > limit * 4 {
                break;
            }
            if let Some(a) = s.address {
                if m(&s.value) {
                    let label: String = s.value.chars().take(80).collect();
                    found.push((
                        rank(&s.value),
                        3,
                        SearchHit { kind: "string".into(), label, detail: s.section.clone().unwrap_or_default(), address: a },
                    ));
                }
            }
        }
        found.sort_by_key(|(r, k, h)| (*r, *k, h.label.len()));
        hits.extend(found.into_iter().map(|(_, _, h)| h).take(limit.saturating_sub(hits.len())));
        hits
    }

    // --------------------------------------------------------------------------------------------
    // Annotations
    // --------------------------------------------------------------------------------------------

    pub fn annotations(&self) -> &Annotations {
        &self.annotations
    }

    /// Builds a structured first-screen triage report (toolchain, packer verdict, capabilities, top strings & functions).
    pub fn triage(&self) -> TriageReport {
        triage::build(self)
    }

    /// Marks or unmarks the function at `va` as non-returning, re-analyzing the binary when changed.
    pub fn set_noreturn(&mut self, va: u64, noreturn: bool) -> bool {
        let changed =
            if noreturn { self.annotations.noreturn_functions.insert(va) } else { self.annotations.noreturn_functions.remove(&va) };
        if changed && self.analysis.is_some() {
            self.reanalyze();
        }
        changed
    }

    /// Restores saved annotations: patches are re-applied and user functions re-analyzed.
    pub fn set_annotations(&mut self, a: Annotations) {
        let had_functions = !a.functions.is_empty() || !a.noreturn_functions.is_empty();
        self.revert_patches();
        self.call_args.clear();
        self.ret_types.clear();
        self.annotations = a;
        self.apply_saved_patches();
        if had_functions && self.analysis.is_some() {
            self.reanalyze();
        }
    }

    /// Renames an address. An empty name removes the user name.
    pub fn rename(&mut self, va: u64, name: &str) {
        let name = name.trim();
        if name.is_empty() {
            self.annotations.names.remove(&va);
        } else {
            self.annotations.names.insert(va, name.to_string());
        }
    }

    pub fn set_comment(&mut self, va: u64, text: &str) {
        let text = text.trim();
        if text.is_empty() {
            self.annotations.comments.remove(&va);
        } else {
            self.annotations.comments.insert(va, text.to_string());
        }
    }

    /// Types a pseudocode variable of the function at `va` (`a1`, `v3`, `var_8`).
    /// `ty` is a C declaration as the user writes it (`MY_STRUCT *`); empty removes it.
    pub fn set_var_type(&mut self, va: u64, var: &str, ty: &str) {
        let ty = ty.trim();
        let vars = self.annotations.var_types.entry(va).or_default();
        if ty.is_empty() {
            vars.remove(var);
        } else {
            vars.insert(var.to_string(), ty.to_string());
        }
    }

    /// Loads a CMSIS-SVD file (the vendor's map of a microcontroller's peripherals and registers). Registers
    /// and peripherals become names for their addresses: the listing then says `GPIOA_ODR` where code
    /// reads or writes `0x40020014`. Names the file already has are kept. Not saved with the annotations:
    /// load the file again next time.
    pub fn load_svd(&mut self, bytes: &[u8]) -> Result<SvdReport, String> {
        Ok(self.apply_svd(svd::parse(bytes)?))
    }

    /// Adds a parsed SVD map's names, registers and peripheral ranges.
    fn apply_svd(&mut self, svd: svd::Svd) -> SvdReport {
        let mut added = 0usize;
        for r in &svd.registers {
            self.svd_names.entry(r.address).or_insert_with(|| r.name.clone());
            self.svd_registers.entry(r.address).or_insert_with(|| r.clone());
        }
        for p in &svd.peripherals {
            self.svd_names.entry(p.base).or_insert_with(|| p.name.clone());
            self.svd_ranges.push((p.base, p.base.saturating_add(p.size.max(1)), p.name.clone()));
        }
        self.svd_ranges.sort();
        self.svd_ranges.dedup();
        for (addr, name) in &self.svd_names {
            if !self.static_names.contains_key(addr) {
                self.static_names.insert(*addr, name.clone());
                added += 1;
            }
        }
        SvdReport { device: svd.device, peripherals: svd.peripherals.len(), registers: svd.registers.len(), names: added }
    }

    /// What a Cortex-M image gets without any file: the core's own registers (SysTick, NVIC, SCB, DWT, debug)
    /// and the architecture's memory map. Called by `load_raw` when the image has a Cortex-M vector table.
    pub(crate) fn add_cortex_m_system(&mut self) {
        self.apply_svd(svd::cortex_m_system());
        let region = |name: &str, start: u64, end: u64, kind: &str| MemoryRegion {
            name: name.into(),
            start,
            size: end - start + 1,
            kind: kind.into(),
        };
        self.builtin_regions = vec![
            region("Code", 0, 0x1fff_ffff, "flash"),
            region("SRAM", 0x2000_0000, 0x3fff_ffff, "ram"),
            region("Peripheral", 0x4000_0000, 0x5fff_ffff, "peripheral"),
            region("External RAM", 0x6000_0000, 0x9fff_ffff, "ram"),
            region("External device", 0xa000_0000, 0xdfff_ffff, "peripheral"),
            region("Private peripheral bus", 0xe000_0000, 0xe00f_ffff, "peripheral"),
            region("Vendor-specific", 0xe010_0000, 0xffff_ffff, "other"),
        ];
    }

    /// The register at `addr` from a loaded SVD file, with its bit fields.
    pub fn register_info(&self, addr: u64) -> Option<&svd::Register> {
        self.svd_registers.get(&addr)
    }

    /// Names a range of addresses (RAM, a flash bank, a peripheral block). Replaces a region that starts at the
    /// same address. Saved with the annotations.
    pub fn set_region(&mut self, name: &str, start: u64, size: u64, kind: &str) -> Result<(), String> {
        let name = name.trim();
        if name.is_empty() || name.len() > 64 || name.chars().any(|c| c.is_control()) {
            return Err("a region name is 1 to 64 printable characters".into());
        }
        if size == 0 || start.checked_add(size).is_none() {
            return Err("a region needs a size above zero that does not run past the end of the address space".into());
        }
        let kind = if matches!(kind, "ram" | "flash" | "peripheral" | "rom" | "other") { kind } else { "other" };
        self.annotations.regions.retain(|r| r.start != start);
        self.annotations.regions.push(MemoryRegion { name: name.into(), start, size, kind: kind.into() });
        self.annotations.regions.sort_by_key(|r| r.start);
        Ok(())
    }

    /// Removes the region that starts at `start`.
    pub fn remove_region(&mut self, start: u64) {
        self.annotations.regions.retain(|r| r.start != start);
    }

    /// The smallest region (yours first, then the architecture's) that contains `va`.
    pub fn region_at(&self, va: u64) -> Option<&MemoryRegion> {
        fn find(list: &[MemoryRegion], va: u64) -> Option<&MemoryRegion> {
            list.iter().filter(|r| va >= r.start && va - r.start < r.size).min_by_key(|r| r.size)
        }
        find(&self.annotations.regions, va).or_else(|| find(&self.builtin_regions, va))
    }

    /// The SVD name of a memory-mapped address: the register, or `PERIPHERAL+0xOFF` inside a peripheral.
    pub fn mmio_name(&self, addr: u64) -> Option<String> {
        if let Some(n) = self.svd_names.get(&addr) {
            return Some(n.clone());
        }
        let i = self.svd_ranges.partition_point(|r| r.0 <= addr);
        let (start, end, name) = self.svd_ranges.get(i.checked_sub(1)?)?;
        (addr < *end).then(|| format!("{name}+{:#x}", addr - start))
    }

    /// Sets the prototype of the function at `va` from C text (`int __stdcall f(HANDLE h, char *buf, DWORD n)`);
    /// empty removes it. The function's own name in the text is ignored: rename the function instead.
    pub fn set_prototype(&mut self, va: u64, text: &str) -> Result<(), String> {
        let text = text.trim();
        if text.is_empty() {
            self.annotations.protos.remove(&va);
            return Ok(());
        }
        user_proto::parse(text)?;
        self.annotations.protos.insert(va, text.to_string());
        Ok(())
    }

    /// The prototype the user set for the function at `va`, as typed.
    pub fn prototype(&self, va: u64) -> Option<&str> {
        self.annotations.protos.get(&va).map(String::as_str)
    }

    /// Renames a pseudocode variable of the function at `va`. `var` is the generated name
    /// (`a1`, `v3`, `var_8`, `arg_C`); an empty `name` restores it.
    pub fn set_var_name(&mut self, va: u64, var: &str, name: &str) -> Result<(), String> {
        if !pseudo_types::is_generated_var(var) {
            return Err(format!("{var} is not a pseudocode variable"));
        }
        let name = name.trim();
        if !name.is_empty() {
            pseudo_types::check_var_name(name)?;
        }
        let names = self.annotations.var_names.entry(va).or_default();
        if name.is_empty() || name == var {
            names.remove(var);
        } else {
            names.insert(var.to_string(), name.to_string());
        }
        if names.is_empty() {
            self.annotations.var_names.remove(&va);
        }
        Ok(())
    }
}

pub(crate) struct Source<'a>(pub(crate) &'a Binary);

impl CodeSource for Source<'_> {
    fn code_at(&self, va: u64) -> Option<&[u8]> {
        if !self.0.is_executable(va) {
            return None;
        }
        self.0.bytes_at(va)
    }

    fn import_at(&self, va: u64) -> Option<&str> {
        self.0.import_slots.get(&va).map(|&i| self.0.info.imports[i].name.as_str())
    }

    fn read_at(&self, va: u64) -> Option<&[u8]> {
        self.0.bytes_at(va)
    }
}

pub(crate) struct Names<'a>(pub(crate) &'a Binary);

impl NameLookup for Names<'_> {
    fn name_at(&self, va: u64) -> Option<String> {
        self.0.name_at(va)
    }
}

fn looks_like_text(s: &str) -> bool {
    let n = s.chars().count();
    if n < 8 {
        return false;
    }
    let good = s.chars().filter(|c| c.is_alphanumeric() || *c == ' ' || *c == '_' || *c == '.' || *c == '%').count();
    // Register-push prologues ("AWAVAUATA", "UVWATAUAVAWH") decode as upper-case noise;
    // real text in code sections is mostly lower-case.
    let letters = s.chars().filter(|c| c.is_ascii_alphabetic()).count();
    let lower = s.chars().filter(|c| c.is_ascii_lowercase()).count();
    good * 10 >= n * 9 && lower * 2 >= letters && lower >= 4
}

/// Folds runs of `int3` / single-byte padding between functions into one `align` line.
pub(crate) fn collapse_padding(insns: Vec<Instruction>) -> Vec<Instruction> {
    let is_pad = |i: &Instruction| i.label.is_none() && i.user_comment.is_none() && i.mnemonic == "int3";
    let mut out: Vec<Instruction> = Vec::with_capacity(insns.len());
    for ins in insns {
        if is_pad(&ins) {
            if let Some(last) = out.last_mut() {
                if last.mnemonic == "align" || is_pad(last) {
                    if last.mnemonic != "align" {
                        last.mnemonic = "align".into();
                    }
                    last.size += ins.size;
                    last.operands = vec![Token { t: format!("{} bytes", last.size), k: TokenKind::Number }];
                    last.bytes = "cc…".into();
                    continue;
                }
            }
        }
        out.push(ins);
    }
    out
}
