use goblin::elf::{dynamic, header, program_header as ph, section_header as sh, sym, Elf};

use super::{Loaded, MapRange, Seed};
use crate::model::*;

pub fn load(bytes: &[u8]) -> goblin::error::Result<Loaded> {
    let elf = Elf::parse(bytes)?;
    let mut out = Loaded::default();
    let h = &elf.header;

    out.arch = Some(match h.e_machine {
        header::EM_386 => Arch::X86,
        header::EM_X86_64 => Arch::X86_64,
        header::EM_ARM => Arch::Arm,
        header::EM_AARCH64 => Arch::Arm64,
        header::EM_MIPS => Arch::Mips,
        header::EM_PPC | header::EM_PPC64 => Arch::PowerPc,
        header::EM_RISCV => Arch::RiscV,
        _ => Arch::Unknown,
    });
    out.bits = if elf.is_64 { 64 } else { 32 };
    out.big_endian = !elf.little_endian;
    out.entry = elf.entry;

    let pie = h.e_type == header::ET_DYN && elf.interpreter.is_some();
    out.kind = match h.e_type {
        header::ET_EXEC => "Executable".into(),
        header::ET_DYN if pie => "Position-independent executable".into(),
        header::ET_DYN => "Shared object".into(),
        header::ET_REL => "Relocatable object".into(),
        header::ET_CORE => "Core dump".into(),
        t => format!("Type {t:#x}"),
    };

    out.header("Class", if elf.is_64 { "ELF64" } else { "ELF32" });
    out.header("Data", if elf.little_endian { "little-endian" } else { "big-endian" });
    out.header("OS/ABI", osabi_name(h.e_ident[header::EI_OSABI]).to_string());
    out.header("Type", header::et_to_str(h.e_type).to_string());
    out.header("Machine", format!("{} ({})", header::machine_to_str(h.e_machine), h.e_machine));
    out.header("Entry point", format!("{:#x}", elf.entry));
    out.header("Program headers", h.e_phnum.to_string());
    out.header("Section headers", h.e_shnum.to_string());
    out.header("Flags", format!("{:#x}", h.e_flags));
    if let Some(interp) = elf.interpreter {
        out.header("Interpreter", interp);
    }
    if let Some(soname) = elf.soname {
        out.header("SONAME", soname);
    }
    if !elf.runpaths.is_empty() || !elf.rpaths.is_empty() {
        let paths: Vec<&str> = elf.runpaths.iter().chain(elf.rpaths.iter()).copied().collect();
        out.header("RUNPATH", paths.join(":"));
    }

    // Segments -> address mapping. Image base is the lowest PT_LOAD vaddr.
    let mut base = u64::MAX;
    for p in elf.program_headers.iter().filter(|p| p.p_type == ph::PT_LOAD) {
        base = base.min(p.p_vaddr);
        out.ranges.push(MapRange {
            name: format!("LOAD@{:#x}", p.p_vaddr),
            vaddr: p.p_vaddr,
            vsize: p.p_memsz,
            offset: p.p_offset,
            file_size: p.p_filesz,
            perms: Perms { r: p.is_read(), w: p.is_write(), x: p.is_executable() },
        });
    }
    out.image_base = if base == u64::MAX { 0 } else { base };

    // Sections.
    for s in &elf.section_headers {
        if s.sh_type == sh::SHT_NULL {
            continue;
        }
        let name = elf.shdr_strtab.get_at(s.sh_name).unwrap_or("").to_string();
        let raw_size = if s.sh_type == sh::SHT_NOBITS { 0 } else { s.sh_size };
        out.sections.push(Section {
            name,
            segment: None,
            vaddr: s.sh_addr,
            vsize: s.sh_size,
            offset: s.sh_offset,
            raw_size: raw_size.min(bytes.len().saturating_sub(s.sh_offset as usize) as u64),
            perms: Perms {
                r: s.sh_flags & sh::SHF_ALLOC as u64 != 0,
                w: s.sh_flags & sh::SHF_WRITE as u64 != 0,
                x: s.sh_flags & sh::SHF_EXECINSTR as u64 != 0,
            },
            entropy: 0.0,
            flags: s.sh_flags,
        });
        // Relocatable objects have no segments: map allocated sections directly.
        if h.e_type == header::ET_REL && s.sh_flags & sh::SHF_ALLOC as u64 != 0 {
            out.ranges.push(MapRange {
                name: out.sections.last().unwrap().name.clone(),
                vaddr: s.sh_addr,
                vsize: s.sh_size,
                offset: s.sh_offset,
                file_size: raw_size,
                perms: out.sections.last().unwrap().perms,
            });
        }
    }

    // Symbols: static symtab first, then the dynamic one.
    let mut seen = std::collections::HashSet::new();
    for (tab, strtab) in [(&elf.syms, &elf.strtab), (&elf.dynsyms, &elf.dynstrtab)] {
        for s in tab.iter() {
            let Some(name) = strtab.get_at(s.st_name).filter(|n| !n.is_empty()) else { continue };
            if s.st_shndx == sh::SHN_UNDEF as usize || s.st_value == 0 {
                continue;
            }
            let kind = match s.st_type() {
                sym::STT_FUNC | sym::STT_GNU_IFUNC => SymbolKind::Function,
                sym::STT_OBJECT | sym::STT_TLS => SymbolKind::Object,
                sym::STT_SECTION => SymbolKind::Section,
                sym::STT_FILE => SymbolKind::File,
                _ => SymbolKind::Other,
            };
            if !seen.insert((name, s.st_value)) {
                continue;
            }
            let global = matches!(s.st_bind(), sym::STB_GLOBAL | sym::STB_WEAK);
            out.symbols.push(Symbol { name: name.to_string(), address: s.st_value, size: s.st_size, kind, global });
            if kind == SymbolKind::Function {
                let end = (s.st_size > 0).then(|| s.st_value + s.st_size);
                out.seeds.push(Seed { address: s.st_value, source: FunctionSource::Symbol, end });
            }
        }
    }

    // Exports: defined global dynamic symbols.
    for s in elf.dynsyms.iter() {
        if s.st_shndx == sh::SHN_UNDEF as usize || s.st_value == 0 || !matches!(s.st_bind(), sym::STB_GLOBAL | sym::STB_WEAK) {
            continue;
        }
        if let Some(name) = elf.dynstrtab.get_at(s.st_name).filter(|n| !n.is_empty()) {
            out.exports.push(Export { name: name.to_string(), address: s.st_value, ordinal: None, forward: None });
        }
    }

    // Imports: relocations against undefined dynamic symbols. The relocation offset
    // is the GOT slot the PLT stub (or code) loads the target from.
    let lib_hint = if elf.libraries.len() == 1 { elf.libraries[0] } else { "" };
    let mut imported = std::collections::HashSet::new();
    for rel in elf.pltrelocs.iter().chain(elf.dynrelas.iter()).chain(elf.dynrels.iter()) {
        let Some(s) = elf.dynsyms.get(rel.r_sym) else { continue };
        if s.st_shndx != sh::SHN_UNDEF as usize {
            continue;
        }
        let Some(name) = elf.dynstrtab.get_at(s.st_name).filter(|n| !n.is_empty()) else { continue };
        if !imported.insert(name) {
            continue;
        }
        out.imports.push(Import { name: name.to_string(), library: lib_hint.to_string(), address: rel.r_offset, ordinal: None });
    }
    out.libraries = elf.libraries.iter().map(|s| s.to_string()).collect();

    // What the loader writes into data slots. Pointer tables in `.data.rel.ro` (virtual tables, type_info objects) are
    // zeros on disk without it: relative relocations (base + addend) in a program, symbolic ones (symbol + addend) for
    // whatever a shared library exports. A symbol defined elsewhere has no address here and stays as it is.
    if let Some((relative, absolute)) = data_relocations(h.e_machine, elf.is_64) {
        for rel in elf.dynrelas.iter().chain(elf.dynrels.iter()) {
            if Some(rel.r_type) == relative {
                // Without an explicit addend the slot already holds the address for a load at zero.
                if let Some(a) = rel.r_addend.and_then(|a| u64::try_from(a).ok()) {
                    out.relocated.push((rel.r_offset, a));
                }
            } else if rel.r_type == absolute {
                let Some(s) = elf.dynsyms.get(rel.r_sym).filter(|s| s.st_shndx != sh::SHN_UNDEF as usize && s.st_value != 0) else {
                    continue;
                };
                let in_place = || word_at(bytes, &out.ranges, rel.r_offset, elf.is_64, elf.little_endian);
                let Some(addend) = rel.r_addend.map(|a| a as u64).or_else(in_place) else { continue };
                let value = s.st_value.wrapping_add(addend);
                out.relocated.push((rel.r_offset, if elf.is_64 { value } else { value & 0xffff_ffff }));
            }
        }
    }

    // Mitigations (checksec semantics).
    let nx = elf.program_headers.iter().find(|p| p.p_type == ph::PT_GNU_STACK).map(|p| !p.is_executable()).unwrap_or(false);
    let relro_seg = elf.program_headers.iter().any(|p| p.p_type == ph::PT_GNU_RELRO);
    let bind_now = elf.dynamic.as_ref().is_some_and(|d| {
        d.dyns.iter().any(|e| {
            e.d_tag == dynamic::DT_BIND_NOW
                || (e.d_tag == dynamic::DT_FLAGS && e.d_val & dynamic::DF_BIND_NOW != 0)
                || (e.d_tag == dynamic::DT_FLAGS_1 && e.d_val & dynamic::DF_1_NOW != 0)
        })
    });
    let imports_have = |needle: &str| out.imports.iter().any(|i| i.name.starts_with(needle));
    let canary = imports_have("__stack_chk_fail") || out.symbols.iter().any(|s| s.name.starts_with("__stack_chk_fail"));
    let fortify = out.imports.iter().any(|i| i.name.starts_with("__") && i.name.ends_with("_chk") && i.name != "__stack_chk_fail");
    let pie_flag = h.e_type == header::ET_DYN;
    let relro = match (relro_seg, bind_now) {
        (true, true) => "Full RELRO",
        (true, false) => "Partial RELRO",
        _ => "No RELRO",
    };
    out.mitigation("PIE", pie_flag, if pie_flag { "position-independent" } else { "fixed load address" });
    out.mitigation("NX", nx, "PT_GNU_STACK not executable");
    out.mitigation("RELRO", relro_seg, relro);
    out.mitigation("Stack canary", canary, "__stack_chk_fail referenced");
    out.mitigation("FORTIFY_SOURCE", fortify, "*_chk libc wrappers referenced");
    let stripped = elf.syms.is_empty();
    out.mitigation("Stripped", stripped, if stripped { "no static symbol table" } else { "static symbols present" });

    if out.entry != 0 {
        out.seeds.push(Seed { address: out.entry, source: FunctionSource::Entry, end: None });
    }

    // Unwind table: function starts that survive stripping. Only starts inside an
    // executable segment are kept, and only ones no symbol already covers.
    if let Some(p) = elf.program_headers.iter().find(|p| p.p_type == ph::PT_GNU_EH_FRAME) {
        let range = usize::try_from(p.p_offset).ok().and_then(|o| Some(o..o.checked_add(usize::try_from(p.p_filesz).ok()?)?));
        if let Some(hdr) = range.and_then(|r| bytes.get(r)) {
            let known: std::collections::HashSet<u64> = out.seeds.iter().map(|s| s.address).collect();
            let exec = |va: u64| out.ranges.iter().any(|r| r.perms.x && r.contains(va));
            let found: Vec<u64> = super::eh_frame::function_starts(hdr, p.p_vaddr, out.big_endian, out.bits)
                .into_iter()
                .filter(|&va| va != 0 && exec(va) && !known.contains(&va))
                .collect();
            for va in found {
                out.seeds.push(Seed { address: va, source: FunctionSource::ExceptionTable, end: None });
            }
        }
    }
    Ok(out)
}

/// The relocation types that fill a pointer-sized data slot: `(relative, symbolic)`.
fn data_relocations(machine: u16, is_64: bool) -> Option<(Option<u32>, u32)> {
    Some(match (machine, is_64) {
        (header::EM_X86_64, true) => (Some(8), 1),       // R_X86_64_RELATIVE, R_X86_64_64
        (header::EM_AARCH64, true) => (Some(1027), 257), // R_AARCH64_RELATIVE, R_AARCH64_ABS64
        (header::EM_386, false) => (Some(8), 1),         // R_386_RELATIVE, R_386_32
        (header::EM_ARM, false) => (Some(23), 2),        // R_ARM_RELATIVE, R_ARM_ABS32
        (header::EM_RISCV, true) => (Some(3), 2),        // R_RISCV_RELATIVE, R_RISCV_64
        (header::EM_RISCV, false) => (Some(3), 1),       // R_RISCV_RELATIVE, R_RISCV_32
        (header::EM_PPC, false) => (Some(22), 1),        // R_PPC_RELATIVE, R_PPC_ADDR32
        (header::EM_PPC64, true) => (Some(22), 38),      // R_PPC64_RELATIVE, R_PPC64_ADDR64
        (header::EM_MIPS, false) => (None, 3),           // R_MIPS_REL32 against a symbol
        _ => return None,
    })
}

/// The pointer stored at `va` in the file, for relocations that keep their addend in the slot.
fn word_at(bytes: &[u8], ranges: &[MapRange], va: u64, is_64: bool, little: bool) -> Option<u64> {
    let r = ranges.iter().find(|r| va >= r.vaddr && va - r.vaddr < r.file_size)?;
    let at = usize::try_from(r.offset.checked_add(va - r.vaddr)?).ok()?;
    let b = bytes.get(at..at.checked_add(if is_64 { 8 } else { 4 })?)?;
    Some(b.iter().enumerate().fold(0, |v, (k, &x)| v | u64::from(x) << (8 * if little { k } else { b.len() - 1 - k })))
}

fn osabi_name(v: u8) -> &'static str {
    match v {
        0 => "System V",
        1 => "HP-UX",
        2 => "NetBSD",
        3 => "Linux",
        6 => "Solaris",
        9 => "FreeBSD",
        12 => "OpenBSD",
        97 => "ARM",
        255 => "Standalone",
        _ => "Other",
    }
}

#[cfg(test)]
mod tests {
    use super::load;

    /// A shared library of one segment with a dynamic symbol at 0x1234 and, against it, a symbolic relocation in the
    /// slot at 0x300; a second one against an undefined symbol at 0x310; a relative one at 0x320.
    fn library(machine: u16, is_64: bool, relative: u64, absolute: u64) -> Vec<u8> {
        let word = if is_64 { 8 } else { 4 };
        let mut f = vec![0u8; 0x400];
        let put = |f: &mut Vec<u8>, at: usize, v: u64, n: usize| f[at..at + n].copy_from_slice(&v.to_le_bytes()[..n]);
        f[..7].copy_from_slice(&[0x7f, b'E', b'L', b'F', if is_64 { 2 } else { 1 }, 1, 1]);
        put(&mut f, 16, 3, 2);
        put(&mut f, 18, u64::from(machine), 2);
        put(&mut f, 20, 1, 4);
        // e_phoff, e_ehsize, e_phentsize, e_phnum
        let (phoff, sizes, phent) = if is_64 { (32, 52, 56) } else { (28, 40, 32) };
        put(&mut f, phoff, 64, word);
        put(&mut f, sizes, if is_64 { 64 } else { 52 }, 2);
        put(&mut f, sizes + 2, phent as u64, 2);
        put(&mut f, sizes + 4, 2, 2);
        for (k, (kind, at, len)) in [(1u64, 0u64, 0x400u64), (2, 0x100, 0x80)].into_iter().enumerate() {
            let p = 64 + k * phent;
            put(&mut f, p, kind, 4);
            // p_offset, p_vaddr, p_paddr, p_filesz, p_memsz
            let fields = if is_64 { [8, 16, 24, 32, 40] } else { [4, 8, 12, 16, 20] };
            for (field, v) in fields.into_iter().zip([at, at, at, len, len]) {
                put(&mut f, p + field, v, word);
            }
        }
        // DT_HASH, DT_STRTAB, DT_STRSZ, DT_SYMTAB, DT_SYMENT, then RELA (64-bit) or REL (32-bit) and its sizes.
        let (rel_tags, entry) = if is_64 { ([7u64, 8, 9], 24) } else { ([17, 18, 19], 8) };
        let dynamic = [
            (4u64, 0x180u64),
            (5, 0x1a0),
            (10, 8),
            (6, 0x200),
            (11, if is_64 { 24 } else { 16 }),
            (rel_tags[0], 0x280),
            (rel_tags[1], 3 * entry),
            (rel_tags[2], entry),
        ];
        for (k, (tag, v)) in dynamic.into_iter().enumerate() {
            put(&mut f, 0x100 + k * 2 * word, tag, word);
            put(&mut f, 0x100 + k * 2 * word + word, v, word);
        }
        put(&mut f, 0x180, 1, 4);
        put(&mut f, 0x184, 3, 4); // three symbols
        f[0x1a1] = b's';
        // Symbols 1 (defined at 0x1234, in section 1) and 2 (undefined).
        let size = if is_64 { 24 } else { 16 };
        for (k, shndx, value) in [(1, 1u64, 0x1234u64), (2, 0, 0)] {
            let s = 0x200 + k * size;
            put(&mut f, s, 1, 4);
            let (info, sec, val) = if is_64 { (4, 6, 8) } else { (12, 14, 4) };
            f[s + info] = 0x11;
            put(&mut f, s + sec, shndx, 2);
            put(&mut f, s + val, value, word);
        }
        for (k, (slot, sym, kind)) in [(0x300u64, 1u64, absolute), (0x310, 2, absolute), (0x320, 0, relative)].into_iter().enumerate() {
            let r = 0x280 + k * entry as usize;
            put(&mut f, r, slot, word);
            put(&mut f, r + word, if is_64 { sym << 32 | kind } else { sym << 8 | kind }, word);
            // The addend: in the entry (RELA) or in the slot (REL).
            let at = if is_64 { r + 16 } else { slot as usize };
            put(&mut f, at, if slot == 0x320 { 0x2000 } else { 8 }, word);
        }
        f
    }

    #[test]
    fn symbolic_and_relative_data_relocations_are_applied() {
        let x64 = load(&library(62, true, 8, 1)).unwrap();
        assert_eq!(x64.relocated, [(0x300, 0x123c), (0x320, 0x2000)]);
        let a64 = load(&library(183, true, 1027, 257)).unwrap();
        assert_eq!(a64.relocated, [(0x300, 0x123c), (0x320, 0x2000)]);
        // REL: the addend is in the slot, and a relative slot is already right as it is on disk.
        for (machine, relative, absolute) in [(3, 8, 1), (40, 23, 2)] {
            let l = load(&library(machine, false, relative, absolute)).unwrap();
            assert_eq!(l.relocated, [(0x300, 0x123c)], "machine {machine}");
        }
    }
}
