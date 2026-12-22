//! Language, compiler and runtime toolchain detection for PE, ELF and Mach-O.
//!
//! Recognises **Rattle** (`anthropics/rattle` ELF layout, witness tables and helper
//! symbols), **Go** (`.go.buildinfo` version/module parser and `pclntab`), **Rust**
//! (`rustc` markers, v0/legacy mangling and panic symbols), and **C/C++**
//! (MSVC, GCC, Clang and MinGW). Every parser is bounds-checked and caps scanned
//! bytes and extracted strings so hostile binaries cannot panic or stall analysis.

use crate::model::{Arch, BinaryInfo, Format, StringEntry, Symbol, ToolchainInfo};

const GO_BUILDINFO_MAGIC: &[u8; 14] = b"\xff Go buildinf:";
const MAX_SCAN_BYTES: usize = 64 * 1024;
const MAX_TOTAL_SCAN: usize = 2 * 1024 * 1024;
const MAX_BUILDINFO_STR: usize = 4096;
const MAX_COMMENT_SCAN: usize = 64 * 1024;

/// Parsed Go build metadata from `.go.buildinfo` / `__go_buildinfo`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GoBuildInfo {
    pub version: Option<String>,
    pub module: Option<String>,
    pub ptr_size: u8,
    pub big_endian: bool,
}

/// Reads an unsigned LEB128 integer, returning `(value, next_offset)`.
fn read_uvarint(data: &[u8], start: usize) -> Option<(usize, usize)> {
    let mut result: usize = 0;
    let mut shift: u32 = 0;
    for i in 0..10 {
        let idx = start.checked_add(i)?;
        let &b = data.get(idx)?;
        let low = (b & 0x7f) as usize;
        if shift >= usize::BITS || (shift == usize::BITS - 7 && low > 1) {
            return None;
        }
        result |= low << shift;
        if b & 0x80 == 0 {
            return Some((result, idx + 1));
        }
        shift += 7;
    }
    None
}

fn read_clean_utf8(data: &[u8], start: usize, len: usize) -> Option<String> {
    if len == 0 || len > MAX_BUILDINFO_STR {
        return None;
    }
    let end = start.checked_add(len)?;
    let slice = data.get(start..end)?;
    let s = std::str::from_utf8(slice).ok()?.trim();
    if s.is_empty() || s.chars().any(|c| c.is_control() && c != '\n' && c != '\t') {
        return None;
    }
    Some(s.to_string())
}

/// Extracts the main module/path from Go's inline module info text (`path\t...`, `mod\t...`).
fn parse_go_module(text: &str) -> Option<String> {
    let mut mod_line: Option<String> = None;
    for raw in text.lines() {
        let line = raw.trim();
        if let Some(rest) = line.strip_prefix("path\t") {
            let p = rest.trim();
            if !p.is_empty() && p.len() <= 256 {
                return Some(p.to_string());
            }
        }
        if mod_line.is_none() {
            if let Some(rest) = line.strip_prefix("mod\t") {
                let first = rest.split('\t').next().unwrap_or("").trim();
                if !first.is_empty() && first.len() <= 256 {
                    mod_line = Some(first.to_string());
                }
            }
        }
    }
    mod_line
}

/// Parses a Go buildinfo header starting at `magic_offset` inside `data`.
///
/// Go 1.18+ (`flags & 0x02 != 0`) stores varint-prefixed version and module strings
/// inline right after the 32-byte header. Older Go builds store pointers at offsets
/// 16 and 24 (header-only validation is still returned without dereferencing).
pub fn parse_go_buildinfo(data: &[u8], magic_offset: usize) -> Option<GoBuildInfo> {
    let hdr_end = magic_offset.checked_add(32)?;
    let hdr = data.get(magic_offset..hdr_end)?;
    if hdr.get(..14)? != GO_BUILDINFO_MAGIC {
        return None;
    }
    let ptr_size = hdr[14];
    if ptr_size != 4 && ptr_size != 8 {
        return None;
    }
    let flags = hdr[15];
    let big_endian = flags & 0x01 != 0;
    let inline_strings = flags & 0x02 != 0;
    let mut out = GoBuildInfo { ptr_size, big_endian, ..GoBuildInfo::default() };

    if inline_strings {
        let (ver_len, after_ver_len) = read_uvarint(data, hdr_end)?;
        if let Some(ver) = read_clean_utf8(data, after_ver_len, ver_len) {
            out.version = Some(ver.lines().next().unwrap_or(&ver).trim().to_string());
        }
        let mod_len_at = after_ver_len.checked_add(ver_len)?;
        if let Some((mod_len, after_mod_len)) = read_uvarint(data, mod_len_at) {
            if let Some(mod_text) = read_clean_utf8(data, after_mod_len, mod_len) {
                out.module = parse_go_module(&mod_text);
            }
        }
    }
    Some(out)
}

/// Locates and parses `.go.buildinfo` / `__go_buildinfo`, falling back to scanning the
/// first 64 KiB of readable data sections for the magic header.
pub fn find_go_buildinfo(data: &[u8], info: &BinaryInfo) -> Option<GoBuildInfo> {
    for s in info.sections.iter().filter(|s| matches!(s.name.as_str(), ".go.buildinfo" | "__go_buildinfo")) {
        let start = usize::try_from(s.offset).ok()?;
        let size = usize::try_from(s.raw_size).ok()?.min(MAX_SCAN_BYTES);
        let end = start.checked_add(size)?.min(data.len());
        if let Some(slice) = data.get(start..end) {
            if let Some(pos) = slice.windows(GO_BUILDINFO_MAGIC.len()).position(|w| w == GO_BUILDINFO_MAGIC) {
                if let Some(parsed) = parse_go_buildinfo(data, start.checked_add(pos)?) {
                    return Some(parsed);
                }
            }
        }
    }
    let mut scanned = 0usize;
    for s in info.sections.iter().filter(|s| !s.perms.x && s.raw_size > 0) {
        if scanned >= MAX_TOTAL_SCAN {
            break;
        }
        let Ok(start) = usize::try_from(s.offset) else { continue };
        let Ok(raw) = usize::try_from(s.raw_size) else { continue };
        let size = raw.min(MAX_SCAN_BYTES).min(MAX_TOTAL_SCAN.saturating_sub(scanned));
        let Some(end) = start.checked_add(size).map(|e| e.min(data.len())) else { continue };
        let Some(slice) = data.get(start..end) else { continue };
        scanned = scanned.saturating_add(slice.len());
        if let Some(pos) = slice.windows(GO_BUILDINFO_MAGIC.len()).position(|w| w == GO_BUILDINFO_MAGIC) {
            if let Some(at) = start.checked_add(pos) {
                if let Some(parsed) = parse_go_buildinfo(data, at) {
                    return Some(parsed);
                }
            }
        }
    }
    None
}

/// Scans ASCII printable strings in a slice (e.g. `.comment`) for compiler banners.
fn scan_ascii_banners(slice: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = Vec::new();
    for &b in slice.iter().take(MAX_COMMENT_SCAN) {
        if (0x20..=0x7e).contains(&b) {
            if cur.len() < 256 {
                cur.push(b);
            }
        } else if !cur.is_empty() {
            if cur.len() >= 3 {
                if let Ok(s) = std::str::from_utf8(&cur) {
                    out.push(s.trim().to_string());
                }
            }
            cur.clear();
        }
    }
    if cur.len() >= 3 {
        if let Ok(s) = std::str::from_utf8(&cur) {
            out.push(s.trim().to_string());
        }
    }
    out
}

/// Extracts a `X.Y.Z` (or `X.Y`) version token after `marker`.
fn extract_semver_after(text: &str, marker: &str) -> Option<String> {
    let rest = text.split_once(marker)?.1.trim_start();
    let ver: String = rest.chars().take_while(|c| c.is_ascii_digit() || *c == '.').collect();
    let trimmed = ver.trim_matches('.');
    (trimmed.contains('.') && trimmed.len() >= 3 && trimmed.len() <= 24).then(|| trimmed.to_string())
}

fn has_section(info: &BinaryInfo, name: &str) -> bool {
    info.sections.iter().any(|s| s.name == name)
}

fn push_unique(vec: &mut Vec<String>, item: impl Into<String>) {
    let s = item.into();
    if !s.is_empty() && !vec.contains(&s) && vec.len() < 12 {
        vec.push(s);
    }
}

/// Detects the primary language, compiler and notable runtime traits of a loaded binary.
pub fn detect(data: &[u8], info: &BinaryInfo, symbols: &[Symbol], strings: &[StringEntry]) -> ToolchainInfo {
    let mut evidence: Vec<String> = Vec::new();
    let mut runtime_notes: Vec<String> = Vec::new();

    // --- 1. Rattle (anthropics/rattle) ELF x86-64 layout ---
    let has_bss_tables = has_section(info, ".bss.tables");
    let has_bss_thread = has_section(info, ".bss.thread");
    let has_build_id = has_section(info, ".note.gnu.build-id");
    let has_rela_dyn = has_section(info, ".rela.dyn");
    let thunk_syms = symbols.iter().filter(|s| s.name.ends_with(".thunk")).count();
    let shortcut_syms = symbols.iter().filter(|s| s.name.ends_with(".shortcut")).count();
    let has_libc_dep = info.libraries.iter().any(|l| {
        let low = l.to_ascii_lowercase();
        low.contains("libc.so") || low.contains("ld-linux") || low.contains("libc.dylib")
    });

    if info.format == Format::Elf && has_bss_tables && has_bss_thread {
        push_unique(&mut evidence, "ELF sections .bss.tables and .bss.thread");
        if info.arch == Arch::X86_64 {
            push_unique(&mut evidence, "x86-64 ELF target");
        }
        if thunk_syms > 0 {
            push_unique(&mut evidence, format!("{thunk_syms} .thunk helper symbol(s)"));
        }
        if shortcut_syms > 0 {
            push_unique(&mut evidence, format!("{shortcut_syms} .shortcut helper symbol(s)"));
        }
        if has_build_id && has_rela_dyn && !has_libc_dep {
            push_unique(&mut evidence, "Static-PIE layout (.note.gnu.build-id, .rela.dyn, no libc dependency)");
            runtime_notes.push("Rattle static-PIE runtime (no glibc dependency)".into());
        }
        runtime_notes.push("Witness tables stored in .bss.tables; thread-local storage in .bss.thread".into());
        if thunk_syms > 0 || shortcut_syms > 0 {
            runtime_notes.push("Descriptor call helpers (.thunk / .shortcut) present in symbol table".into());
        }
        return ToolchainInfo {
            language: "Rattle".into(),
            compiler: Some("rattle".into()),
            version: None,
            module: None,
            runtime_notes,
            confidence: if has_build_id && has_rela_dyn { "high".into() } else { "medium".into() },
            evidence,
        };
    }

    // --- 2. Go (.go.buildinfo / pclntab / runtime symbols) ---
    let go_build = find_go_buildinfo(data, info);
    let has_gopclntab =
        has_section(info, ".gopclntab") || has_section(info, "__gopclntab") || info.headers.iter().any(|h| h.key == "Go function table");
    let has_go_sym = symbols.iter().any(|s| s.name.starts_with("runtime.goexit") || s.name.starts_with("runtime.main"));
    if go_build.is_some() || has_gopclntab || has_go_sym {
        let mut version = None;
        let mut module = None;
        if let Some(gb) = go_build {
            push_unique(&mut evidence, ".go.buildinfo header");
            version = gb.version;
            module = gb.module;
            if let Some(v) = &version {
                push_unique(&mut evidence, format!("Go version {v}"));
            }
            if let Some(m) = &module {
                push_unique(&mut evidence, format!("Go module {m}"));
            }
        }
        if has_gopclntab {
            push_unique(&mut evidence, "Go function table (pclntab)");
            runtime_notes.push("Go pclntab recovered function boundaries and names".into());
        }
        if has_go_sym {
            push_unique(&mut evidence, "Go runtime symbols");
        }
        let confidence = if version.is_some() || has_gopclntab { "high" } else { "medium" };
        return ToolchainInfo {
            language: "Go".into(),
            compiler: Some("gc (Go)".into()),
            version,
            module,
            runtime_notes,
            confidence: confidence.into(),
            evidence,
        };
    }

    // --- 3. Rust (.rustc section, mangling, panic markers) ---
    let has_rustc_sec = has_section(info, ".rustc");
    let has_rust_v0_sym = symbols.iter().any(|s| s.name.starts_with("_R"));
    let has_rust_legacy_sym = symbols.iter().any(|s| s.name.starts_with("_ZN") && s.name.ends_with('E') && s.name.contains("17h"));
    let has_rust_personality = symbols.iter().any(|s| s.name.contains("rust_eh_personality") || s.name.contains("rust_begin_unwind"));
    let mut rust_version: Option<String> = None;
    let mut rust_str_hit = false;

    for s in strings.iter().take(25_000) {
        let v = &s.value;
        if v.contains("rust_begin_unwind")
            || v.contains("core::panicking")
            || v.contains("/rustc/")
            || v.contains("\\rustc\\")
            || v.contains("rustc version ")
            || v.contains("rustc/")
        {
            rust_str_hit = true;
            if rust_version.is_none() {
                if let Some(ver) = extract_semver_after(v, "rustc version ") {
                    rust_version = Some(ver);
                } else if let Some(ver) = extract_semver_after(v, "rustc/") {
                    rust_version = Some(ver);
                }
            }
            if rust_version.is_some() {
                break;
            }
        }
    }

    // Also inspect ELF `.comment` for `rustc version ...`.
    let mut comment_banners = Vec::new();
    for s in info.sections.iter().filter(|s| s.name == ".comment" && s.raw_size > 0) {
        if let (Ok(start), Ok(raw)) = (usize::try_from(s.offset), usize::try_from(s.raw_size)) {
            let end = start.saturating_add(raw.min(MAX_COMMENT_SCAN)).min(data.len());
            if let Some(slice) = data.get(start..end) {
                comment_banners = scan_ascii_banners(slice);
            }
        }
    }
    for b in &comment_banners {
        if rust_version.is_none() && b.contains("rustc version ") {
            rust_version = extract_semver_after(b, "rustc version ");
            rust_str_hit = true;
        }
    }

    if has_rustc_sec || has_rust_v0_sym || has_rust_legacy_sym || has_rust_personality || rust_str_hit {
        if has_rustc_sec {
            push_unique(&mut evidence, ".rustc section");
        }
        if has_rust_v0_sym {
            push_unique(&mut evidence, "Rust v0 mangled symbols (_R...)");
        }
        if has_rust_legacy_sym {
            push_unique(&mut evidence, "Rust legacy mangled symbols (_ZN...17h...E)");
        }
        if has_rust_personality {
            push_unique(&mut evidence, "rust_eh_personality / rust_begin_unwind");
        }
        if rust_str_hit {
            push_unique(&mut evidence, "rustc panic/path markers");
        }
        let confidence = if has_rustc_sec || has_rust_v0_sym || has_rust_legacy_sym || has_rust_personality { "high" } else { "medium" };
        if info.libraries.iter().any(|l| l.to_ascii_lowercase().contains("libgcc") || l.to_ascii_lowercase().contains("mingw"))
            || strings.iter().take(5000).any(|s| s.value.contains("mingw"))
        {
            runtime_notes.push("GNU / MinGW-linked Rust binary".into());
        }
        return ToolchainInfo {
            language: "Rust".into(),
            compiler: Some("rustc".into()),
            version: rust_version,
            module: None,
            runtime_notes,
            confidence: confidence.into(),
            evidence,
        };
    }

    // --- 4. C/C++ compilers (GCC, Clang, MSVC, MinGW) ---
    let mut compiler: Option<String> = None;
    let mut version: Option<String> = None;

    for b in &comment_banners {
        if compiler.is_none() && b.contains("clang version ") {
            compiler = Some("Clang".into());
            version = extract_semver_after(b, "clang version ");
            push_unique(&mut evidence, format!(".comment: {b}"));
        } else if compiler.is_none() && b.contains("GCC:") {
            compiler = Some("GCC".into());
            version = extract_semver_after(b, ") ").or_else(|| extract_semver_after(b, "GCC: "));
            push_unique(&mut evidence, format!(".comment: {b}"));
        }
    }

    if info.format == Format::Pe {
        let has_msvc_lib = info.libraries.iter().any(|l| {
            let low = l.to_ascii_lowercase();
            low.starts_with("vcruntime") || low.starts_with("msvcp") || low.starts_with("msvcr") || low.starts_with("ucrtbase")
        });
        let has_mingw_marker = symbols.iter().any(|s| s.name.contains("__mingw_"))
            || info.libraries.iter().any(|l| l.to_ascii_lowercase().contains("libgcc"))
            || strings.iter().take(5000).any(|s| s.value.contains("Mingw-w64") || s.value.contains("__mingw_"));
        let has_rich = data.get(..4096).is_some_and(|head| head.windows(4).any(|w| w == b"Rich"));
        let has_msvc_cpp = symbols.iter().any(|s| s.name.starts_with('?'))
            || info.imports.iter().any(|i| i.name.starts_with('?'))
            || info.exports.iter().any(|e| e.name.starts_with('?'));

        if has_mingw_marker {
            compiler = Some("MinGW".into());
            push_unique(&mut evidence, "MinGW runtime markers");
        } else if has_msvc_lib || has_rich || has_msvc_cpp {
            if compiler.is_none() {
                compiler = Some("MSVC".into());
            }
            if has_rich {
                push_unique(&mut evidence, "PE Rich header");
            }
            if has_msvc_lib {
                push_unique(&mut evidence, "MSVC CRT import library");
            }
            if has_msvc_cpp {
                push_unique(&mut evidence, "MSVC C++ decorated symbols");
            }
        }
    }

    if compiler.is_none() {
        let has_itanium = symbols.iter().any(|s| s.name.starts_with("_Z") || s.name.starts_with("__Z"));
        if has_itanium {
            push_unique(&mut evidence, "Itanium C++ mangled symbols");
        }
        if has_libc_dep {
            push_unique(&mut evidence, "C runtime library dependency");
        }
    }

    if compiler.is_some() || !evidence.is_empty() {
        let confidence = if compiler.is_some() { "medium" } else { "low" };
        ToolchainInfo { language: "C/C++".into(), compiler, version, module: None, runtime_notes, confidence: confidence.into(), evidence }
    } else {
        ToolchainInfo {
            language: "Unknown".into(),
            compiler: None,
            version: None,
            module: None,
            runtime_notes,
            confidence: "low".into(),
            evidence,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Endian, Hashes, Perms, Section, SymbolKind};

    fn empty_info(format: Format, arch: Arch, sections: Vec<Section>, libraries: Vec<String>) -> BinaryInfo {
        BinaryInfo {
            file_name: "test.bin".into(),
            file_size: 0,
            format,
            arch,
            bits: 64,
            endian: Endian::Little,
            kind: "executable".into(),
            entry: 0,
            image_base: 0,
            entropy: 0.0,
            entropy_map: Vec::new(),
            hashes: Hashes { md5: String::new(), sha1: String::new(), sha256: String::new(), imphash: None },
            sections,
            imports: Vec::new(),
            exports: Vec::new(),
            libraries,
            symbol_count: 0,
            mitigations: Vec::new(),
            headers: Vec::new(),
            warnings: Vec::new(),
            disassembly_supported: true,
            toolchain: ToolchainInfo::default(),
        }
    }

    fn sec(name: &str, offset: u64, raw_size: u64) -> Section {
        Section {
            name: name.into(),
            segment: None,
            vaddr: 0x1000,
            vsize: raw_size.max(1),
            offset,
            raw_size,
            perms: Perms { r: true, w: false, x: false },
            entropy: 0.0,
            flags: 0,
        }
    }

    fn build_go_buildinfo_inline(ver: &str, mod_info: &str) -> Vec<u8> {
        let mut buf = vec![0u8; 32];
        buf[..14].copy_from_slice(GO_BUILDINFO_MAGIC);
        buf[14] = 8; // ptr_size
        buf[15] = 0x02; // inline strings, little-endian
        buf.push(ver.len() as u8);
        buf.extend_from_slice(ver.as_bytes());
        buf.push(mod_info.len() as u8);
        buf.extend_from_slice(mod_info.as_bytes());
        buf
    }

    #[test]
    fn parses_go_buildinfo_inline_and_handles_truncation() {
        let blob = build_go_buildinfo_inline("go1.26.0", "path\tgithub.com/example/app\nmod\tgithub.com/example/app\t(devel)\n");
        let parsed = parse_go_buildinfo(&blob, 0).expect("valid go buildinfo");
        assert_eq!(parsed.version.as_deref(), Some("go1.26.0"));
        assert_eq!(parsed.module.as_deref(), Some("github.com/example/app"));
        assert_eq!(parsed.ptr_size, 8);
        assert!(!parsed.big_endian);

        // Truncated or corrupted headers must not panic.
        for len in 0..blob.len() {
            let _ = parse_go_buildinfo(&blob[..len], 0);
        }
        assert!(parse_go_buildinfo(b"\xff Go buildinf:\x03\x02", 0).is_none());
    }

    #[test]
    fn detects_rattle_elf_layout() {
        let sections = vec![
            sec(".note.gnu.build-id", 0, 24),
            sec(".rela.dyn", 0, 24),
            sec(".text", 0, 64),
            sec(".bss.tables", 0, 0),
            sec(".bss.thread", 0, 0),
        ];
        let symbols = vec![
            Symbol { name: "app::main.thunk".into(), address: 0x2000, size: 16, kind: SymbolKind::Function, global: false },
            Symbol { name: "app::main.shortcut".into(), address: 0x2010, size: 16, kind: SymbolKind::Function, global: false },
        ];
        let info = empty_info(Format::Elf, Arch::X86_64, sections, Vec::new());
        let tc = detect(&[], &info, &symbols, &[]);
        assert_eq!(tc.language, "Rattle");
        assert_eq!(tc.compiler.as_deref(), Some("rattle"));
        assert_eq!(tc.confidence, "high");
        assert!(tc.evidence.iter().any(|e| e.contains(".thunk")));
        assert!(tc.evidence.iter().any(|e| e.contains(".shortcut")));
    }

    #[test]
    fn detects_go_from_buildinfo() {
        let blob = build_go_buildinfo_inline("go1.24.3", "path\texample.com/cmd/tool\n");
        let info = empty_info(Format::Elf, Arch::X86_64, vec![sec(".go.buildinfo", 0, blob.len() as u64)], Vec::new());
        let tc = detect(&blob, &info, &[], &[]);
        assert_eq!(tc.language, "Go");
        assert_eq!(tc.version.as_deref(), Some("go1.24.3"));
        assert_eq!(tc.module.as_deref(), Some("example.com/cmd/tool"));
        assert_eq!(tc.confidence, "high");
    }

    #[test]
    fn detects_rust_and_version() {
        let comment = b"rustc version 1.94.1 (e408947bf 2026-03-25)\0";
        let info = empty_info(Format::Elf, Arch::X86_64, vec![sec(".comment", 0, comment.len() as u64)], Vec::new());
        let symbols = vec![Symbol {
            name: "_ZN4core3fmt5write17h0123456789abcdefE".into(),
            address: 0x1000,
            size: 10,
            kind: SymbolKind::Function,
            global: false,
        }];
        let tc = detect(comment, &info, &symbols, &[]);
        assert_eq!(tc.language, "Rust");
        assert_eq!(tc.compiler.as_deref(), Some("rustc"));
        assert_eq!(tc.version.as_deref(), Some("1.94.1"));
        assert_eq!(tc.confidence, "high");
    }

    #[test]
    fn detects_clang_and_msvc() {
        let clang = b"Ubuntu clang version 19.1.0\0";
        let info = empty_info(Format::Elf, Arch::X86_64, vec![sec(".comment", 0, clang.len() as u64)], vec!["libc.so.6".into()]);
        let tc = detect(clang, &info, &[], &[]);
        assert_eq!(tc.language, "C/C++");
        assert_eq!(tc.compiler.as_deref(), Some("Clang"));
        assert_eq!(tc.version.as_deref(), Some("19.1.0"));

        let pe_info = empty_info(Format::Pe, Arch::X86_64, Vec::new(), vec!["VCRUNTIME140.dll".into()]);
        let tc_pe = detect(&[], &pe_info, &[], &[]);
        assert_eq!(tc_pe.language, "C/C++");
        assert_eq!(tc_pe.compiler.as_deref(), Some("MSVC"));
    }
}
