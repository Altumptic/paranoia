//! C++ classes from the run-time type information that MSVC leaves in PE files (`/GR`, on by
//! default): each polymorphic class has a type descriptor with its decorated name, a complete
//! object locator per virtual table, and a class hierarchy descriptor listing its bases. They are
//! found by their own structure, so a stripped binary keeps its class names, virtual tables and
//! inheritance. Itanium C++ (GCC, Clang) is read from symbols where they exist (`vtable for X`).
//!
//! Layouts (MSVC, x86 and x64; x64 stores 32-bit image-relative offsets where x86 stores addresses):
//! - TypeDescriptor: `void *vftable; void *spare; char name[]` with `name` = `.?AVName@@` (class)
//!   or `.?AUName@@` (struct).
//! - CompleteObjectLocator: `u32 signature (0 on x86, 1 on x64); u32 offset; u32 cdOffset;
//!   TypeDescriptor *; ClassHierarchyDescriptor *; [x64: u32 self]`.
//! - ClassHierarchyDescriptor: `u32 signature; u32 attributes; u32 numBaseClasses; BaseClassArray *`.
//! - BaseClassArray: `numBaseClasses` pointers to BaseClassDescriptor, whose first field is the
//!   TypeDescriptor; the first entry is the class itself.
//! - A virtual table is preceded by a pointer to its locator.

use std::collections::{BTreeMap, HashMap};

use serde::Serialize;

use crate::{Arch, Binary, Format};

/// One polymorphic class.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct CppClass {
    /// Readable name, `ns::Widget` (the decorated name when it cannot be read).
    pub name: String,
    /// The MSVC decorated name (`.?AVWidget@ns@@`), empty for a class from Itanium symbols.
    pub decorated: String,
    /// Address of the type descriptor (MSVC) or of the type_info object (Itanium).
    pub type_info: u64,
    /// Base classes, nearest first as the compiler lists them (MSVC), without the class itself.
    pub bases: Vec<String>,
    pub vtables: Vec<VTable>,
}

/// A virtual table: one per base sub-object that has one (multiple inheritance gives several).
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct VTable {
    /// Address of the first slot.
    pub address: u64,
    /// Offset of the sub-object this table belongs to inside the complete object.
    pub offset: u32,
    /// The functions in its slots, in order.
    pub methods: Vec<u64>,
}

/// Longest decorated name read (MSVC limits names to 4 KiB; real ones are far shorter).
const MAX_NAME: usize = 1024;
/// Most slots read from one table, and most base classes read from one hierarchy.
const MAX_SLOTS: usize = 4096;
const MAX_BASES: usize = 256;

impl Binary {
    /// The C++ classes found by the last analysis.
    pub fn classes(&self) -> &[CppClass] {
        &self.classes
    }

    pub(crate) fn build_classes(&mut self) {
        let classes = match (self.info.format, self.info.arch) {
            (Format::Pe, Arch::X86 | Arch::X86_64) => self.msvc_classes(),
            _ => {
                // type_info objects first, with or without symbols: they give the bases and every
                // table of a class. `vtable for` symbols add the classes built without RTTI.
                let mut all = self.itanium_classes_from_type_info();
                let known: std::collections::HashSet<String> = all.iter().map(|c| c.name.clone()).collect();
                all.extend(self.itanium_classes_from_symbols().into_iter().filter(|c| !known.contains(&c.name)));
                all
            }
        };
        let mut names = HashMap::new();
        let mut taken = std::collections::HashSet::new();
        // Tables first, from the most basic class (fewest bases, then by name, so it is stable).
        let mut order: Vec<&CppClass> = classes.iter().collect();
        order.sort_by(|a, b| a.bases.len().cmp(&b.bases.len()).then_with(|| a.name.cmp(&b.name)));
        // Where each function sits: (class, table offset, slot), in that order.
        let mut sites: BTreeMap<u64, Vec<(&CppClass, u32, usize)>> = BTreeMap::new();
        for c in &order {
            for (k, t) in c.vtables.iter().enumerate() {
                let label = if c.vtables.len() > 1 && t.offset != 0 {
                    format!("{}::vftable_{:X}", c.name, t.offset)
                } else if k == 0 {
                    format!("{}::vftable", c.name)
                } else {
                    format!("{}::vftable_{k}", c.name)
                };
                names.entry(t.address).or_insert(label);
                for (i, m) in t.methods.iter().enumerate() {
                    sites.entry(*m).or_default().push((c, t.offset, i));
                }
            }
            if !c.decorated.is_empty() {
                names.entry(c.type_info).or_insert_with(|| format!("{}::`RTTI Type Descriptor'", c.name));
            }
        }
        // A virtual function is named after the class that defines it as far as the tables tell:
        // the most derived class that every class holding it inherits from (or is). A function in
        // the tables of `Rect`, `Square` and `Tracked` belongs to `Rect`; one shared by every
        // shape to their common base, even when that base has no table of its own.
        let lineage = |c: &CppClass| -> Vec<String> { std::iter::once(c.name.clone()).chain(c.bases.iter().cloned()).collect() };
        let by_name: HashMap<&str, &CppClass> = classes.iter().map(|c| (c.name.as_str(), c)).collect();
        let index_of: HashMap<&str, usize> = classes.iter().enumerate().map(|(i, c)| (c.name.as_str(), i)).collect();
        let mut methods = HashMap::new();
        for (m, at) in &sites {
            let mut common = lineage(at[0].0);
            for (c, _, _) in &at[1..] {
                let l = lineage(c);
                common.retain(|n| l.contains(n));
            }
            // Most derived of the common classes: the one with the most bases (it has the others among them).
            let depth = |n: &String| by_name.get(n.as_str()).map_or(0, |c| c.bases.len());
            let owner = common.iter().max_by(|a, b| depth(a).cmp(&depth(b)).then_with(|| b.cmp(a))).cloned();
            let (first, offset, slot) = at[0];
            let owner = owner.unwrap_or_else(|| first.name.clone());
            // An owner without a table of its own (an abstract base) has no entry; the first class stands for it.
            let class = index_of.get(owner.as_str()).or_else(|| index_of.get(first.name.as_str())).copied().unwrap_or(0);
            methods.insert(*m, (class, offset));
            let name = if offset == 0 { format!("{owner}::vfunc_{slot}") } else { format!("{owner}::vfunc_{offset:X}_{slot}") };
            if !taken.contains(&name) {
                taken.insert(name.clone());
                names.insert(*m, name);
            }
        }
        self.vtable_at = classes.iter().enumerate().flat_map(|(i, c)| c.vtables.iter().map(move |t| (t.address, (i, t.offset)))).collect();
        self.class_methods = methods;
        self.class_names = names;
        self.classes = classes;
    }

    fn read_u32(&self, va: u64) -> Option<u32> {
        let b = self.bytes_at(va)?;
        Some(u32::from_le_bytes(b.get(..4)?.try_into().ok()?))
    }

    /// A pointer as the program sees it once loaded: a relocated slot's value wins over the
    /// bytes on disk (zeros in a position-independent file).
    fn read_ptr(&self, va: u64) -> Option<u64> {
        if let Some(v) = self.relocated.get(&va) {
            return Some(*v);
        }
        if self.ptr_size() == 8 {
            let b = self.bytes_at(va)?;
            Some(u64::from_le_bytes(b.get(..8)?.try_into().ok()?))
        } else {
            self.read_u32(va).map(u64::from)
        }
    }

    /// An image-relative offset (x64) or an address (x86) stored in a 32-bit field.
    fn msvc_ref(&self, raw: u32) -> u64 {
        if self.info.bits == 64 {
            self.info.image_base.wrapping_add(u64::from(raw))
        } else {
            u64::from(raw)
        }
    }

    /// Readable, initialised, not executable: where the compiler puts RTTI and virtual tables. In address order and
    /// without overlaps; a section that runs past the end of the address space is left out, so `base + len` of a range
    /// never overflows.
    fn data_ranges(&self) -> Vec<(u64, &[u8])> {
        let mut all: Vec<(u64, &[u8])> = self
            .info
            .sections
            .iter()
            .filter(|s| s.perms.r && !s.perms.x && s.raw_size > 0 && s.vaddr != 0)
            .filter_map(|s| self.bytes_at(s.vaddr).map(|b| (s.vaddr, &b[..b.len().min(s.raw_size as usize)])))
            .filter(|(base, bytes)| base.checked_add(bytes.len() as u64).is_some())
            .collect();
        // Many section headers may name the same bytes: each address is scanned once.
        all.sort_by_key(|(base, bytes)| (*base, std::cmp::Reverse(bytes.len())));
        let mut covered = 0u64;
        all.into_iter()
            .filter_map(|(base, bytes)| {
                let skip = covered.saturating_sub(base);
                let rest = bytes.get(usize::try_from(skip).ok()?..).filter(|r| !r.is_empty())?;
                covered = base + bytes.len() as u64;
                Some((base + skip, rest))
            })
            .collect()
    }

    fn msvc_classes(&self) -> Vec<CppClass> {
        let ptr = self.ptr_size();
        let ranges = self.data_ranges();
        // Type descriptors: `.?AV` / `.?AU` names, two pointers after the descriptor's start.
        let mut tds: BTreeMap<u64, String> = BTreeMap::new();
        for (base, bytes) in &ranges {
            let mut i = 0;
            while let Some(k) = find(&bytes[i..], b".?A").map(|k| k + i) {
                i = k + 3;
                if !matches!(bytes.get(k + 3), Some(b'V' | b'U')) || (k as u64) < 2 * ptr || !(base + k as u64).is_multiple_of(ptr) {
                    continue;
                }
                let end = bytes[k..].iter().take(MAX_NAME).position(|&c| c == 0).map(|e| k + e);
                let Some(end) = end else { continue };
                let Ok(name) = std::str::from_utf8(&bytes[k..end]) else { continue };
                if !name.ends_with("@@") || !name.bytes().all(|c| c.is_ascii_graphic()) {
                    continue;
                }
                tds.insert(base + k as u64 - 2 * ptr, name.to_string());
            }
        }
        if tds.is_empty() {
            return Vec::new();
        }
        // Complete object locators: a 4-aligned record whose descriptor field names a known one.
        let col_size = if ptr == 8 { 24 } else { 20 };
        let mut cols: BTreeMap<u64, (u64, u32, u64)> = BTreeMap::new(); // locator -> (td, offset, chd)
        for (base, bytes) in &ranges {
            let mut k = (4 - (*base % 4) as usize) % 4;
            while k + col_size <= bytes.len() {
                let at = |n: usize| u32::from_le_bytes(bytes[k + n..k + n + 4].try_into().unwrap());
                let va = base + k as u64;
                let sig = at(0);
                let ok = if ptr == 8 { sig == 1 && self.msvc_ref(at(20)) == va } else { sig == 0 };
                if ok {
                    let td = self.msvc_ref(at(12));
                    if tds.contains_key(&td) {
                        cols.insert(va, (td, at(4), self.msvc_ref(at(16))));
                    }
                }
                k += 4;
            }
        }
        // Virtual tables: a pointer to a locator, followed by pointers into code.
        let mut tables: BTreeMap<u64, Vec<VTable>> = BTreeMap::new(); // td -> tables
        for (base, bytes) in &ranges {
            let mut k = ((ptr - base % ptr) % ptr) as usize;
            while k + ptr as usize <= bytes.len() {
                let va = base + k as u64;
                let v = if ptr == 8 {
                    u64::from_le_bytes(bytes[k..k + 8].try_into().unwrap())
                } else {
                    u64::from(u32::from_le_bytes(bytes[k..k + 4].try_into().unwrap()))
                };
                if let Some(&(td, offset, _)) = cols.get(&v) {
                    let start = va + ptr;
                    let mut methods = Vec::new();
                    let mut slot = start;
                    while methods.len() < MAX_SLOTS {
                        // The next table's locator pointer ends this one.
                        match self.read_ptr(slot) {
                            Some(f) if f != 0 && self.is_executable(f) && !cols.contains_key(&f) => methods.push(f),
                            _ => break,
                        }
                        slot = slot.saturating_add(ptr);
                        if cols.contains_key(&self.read_ptr(slot).unwrap_or(0)) {
                            break;
                        }
                    }
                    if !methods.is_empty() {
                        tables.entry(td).or_default().push(VTable { address: start, offset, methods });
                    }
                }
                k += ptr as usize;
            }
        }
        // Bases from each class's hierarchy descriptor (any of its locators names it; the first by address is taken).
        let mut hierarchies: HashMap<u64, u64> = HashMap::new();
        for &(td, _, chd) in cols.values() {
            hierarchies.entry(td).or_insert(chd);
        }
        let mut out = Vec::new();
        for (td, decorated) in &tds {
            let Some(mut vtables) = tables.remove(td) else { continue };
            vtables.sort_by_key(|t| (t.offset, t.address));
            let bases = hierarchies.get(td).map(|c| self.msvc_bases(*c, &tds)).unwrap_or_default();
            out.push(CppClass { name: msvc_class_name(decorated), decorated: decorated.clone(), type_info: *td, bases, vtables });
        }
        out
    }

    fn msvc_bases(&self, chd: u64, tds: &BTreeMap<u64, String>) -> Vec<String> {
        let (Some(count), Some(array)) = (self.read_u32(chd.saturating_add(8)), self.read_u32(chd.saturating_add(12))) else {
            return Vec::new();
        };
        let array = self.msvc_ref(array);
        (1..count.min(MAX_BASES as u32))
            .filter_map(|i| {
                let bcd = self.msvc_ref(self.read_u32(array.saturating_add(4 * u64::from(i)))?);
                let td = self.msvc_ref(self.read_u32(bcd)?);
                tds.get(&td).map(|d| msvc_class_name(d))
            })
            .collect()
    }

    /// Itanium (GCC, Clang): `vtable for X` symbols name the table; the slots start two pointers in
    /// (offset to top, type_info). Stripped binaries keep their type names but not these symbols.
    fn itanium_classes_from_symbols(&self) -> Vec<CppClass> {
        let ptr = self.ptr_size();
        let mut out: BTreeMap<String, CppClass> = BTreeMap::new();
        for s in self.symbols() {
            let Some(rest) = s.name.strip_prefix("_ZTV").or_else(|| s.name.strip_prefix("__ZTV")) else { continue };
            let Some(name) = crate::demangle::demangle(&format!("_Z{rest}")) else { continue };
            if s.address == 0 {
                continue;
            }
            let mut methods = Vec::new();
            let first = s.address.saturating_add(2 * ptr);
            let mut slot = first;
            while methods.len() < MAX_SLOTS {
                match self.read_ptr(slot) {
                    Some(f) if f != 0 && self.is_executable(f) => methods.push(f),
                    _ => break,
                }
                slot = slot.saturating_add(ptr);
            }
            let type_info = self.read_ptr(s.address.saturating_add(ptr)).unwrap_or(0);
            out.entry(name.clone()).or_insert_with(|| CppClass {
                name,
                decorated: String::new(),
                type_info,
                bases: Vec::new(),
                vtables: vec![VTable { address: first, offset: 0, methods }],
            });
        }
        out.into_values().collect()
    }
}

impl Binary {
    /// Itanium classes without symbols: a `type_info` object is a vtable pointer followed by a
    /// pointer to the mangled type name (`N3geo4RectE`), which the demangler must accept; a single
    /// base adds a pointer to the base's `type_info`, several bases a count and an array. A virtual
    /// table is `offset_to_top`, a pointer to a `type_info`, then the functions.
    fn itanium_classes_from_type_info(&self) -> Vec<CppClass> {
        if !matches!(self.info.format, Format::Elf | Format::MachO) {
            return Vec::new();
        }
        let ptr = self.ptr_size();
        let slots: Vec<u64> = self
            .data_ranges()
            .iter()
            .flat_map(|(base, bytes)| {
                // (`data_ranges` gives ranges whose end fits in 64 bits; rounding the start up may still not)
                let end = base + bytes.len() as u64;
                let first = base.checked_next_multiple_of(ptr).unwrap_or(end);
                (first..end).step_by(ptr as usize).filter(move |s| end - s >= ptr)
            })
            .collect();
        // type_info objects and their names.
        let mut infos: BTreeMap<u64, String> = BTreeMap::new();
        for &s in &slots {
            let Some(name_at) = self.read_ptr(s + ptr) else { continue };
            // (not "outside code": AArch64 and other linkers put `.rodata`, and so the names, in the
            // executable segment; the name's own form below is the test)
            if name_at == 0 {
                continue;
            }
            let Some(bytes) = self.bytes_at(name_at) else { continue };
            let Some(len) = bytes.iter().take(MAX_NAME).position(|&c| c == 0) else { continue };
            let Ok(text) = std::str::from_utf8(&bytes[..len]) else { continue };
            if len < 2 || !(text.as_bytes()[0].is_ascii_digit() || text.starts_with('N')) || !text.bytes().all(|c| c.is_ascii_graphic()) {
                continue;
            }
            let Some(d) = crate::demangle::demangle(&format!("_ZTS{text}")) else { continue };
            let Some(name) = d.strip_prefix("typeinfo name for ") else { continue };
            infos.insert(s, name.to_string());
        }
        if infos.is_empty() {
            return Vec::new();
        }
        // Virtual tables: the slot after `offset_to_top` names a type_info.
        let mut tables: BTreeMap<u64, Vec<VTable>> = BTreeMap::new();
        for &s in &slots {
            let Some(ti) = self.read_ptr(s) else { continue };
            if !infos.contains_key(&ti) || infos.contains_key(&s) {
                continue;
            }
            let top = self.read_ptr(s - ptr).unwrap_or(1);
            let top = if ptr == 8 { top as i64 } else { i64::from(top as u32 as i32) };
            if !(-0x10_0000..=0).contains(&top) || top % ptr as i64 != 0 {
                continue;
            }
            let mut methods = Vec::new();
            let mut slot = s + ptr;
            while methods.len() < MAX_SLOTS {
                match self.read_ptr(slot) {
                    Some(f) if f != 0 && self.is_executable(f) => methods.push(f),
                    _ => break,
                }
                slot = slot.saturating_add(ptr);
            }
            if !methods.is_empty() {
                tables.entry(ti).or_default().push(VTable { address: s + ptr, offset: (-top) as u32, methods });
            }
        }
        let mut out = Vec::new();
        for (ti, name) in &infos {
            let Some(mut vtables) = tables.remove(ti) else { continue };
            vtables.sort_by_key(|t| (t.offset, t.address));
            vtables.dedup_by_key(|t| t.address);
            out.push(CppClass {
                name: name.clone(),
                decorated: String::new(),
                type_info: *ti,
                bases: self.itanium_bases(*ti, &infos),
                vtables,
            });
        }
        out
    }

    /// Bases from a `__si_class_type_info` (one pointer) or `__vmi_class_type_info` (flags, count,
    /// then `{type_info *, offset_flags}` pairs). Transitive, nearest first.
    fn itanium_bases(&self, ti: u64, infos: &BTreeMap<u64, String>) -> Vec<String> {
        let ptr = self.ptr_size();
        let direct = |t: u64| -> Vec<u64> {
            if let Some(b) = self.read_ptr(t.saturating_add(2 * ptr)).filter(|b| infos.contains_key(b)) {
                return vec![b];
            }
            let Some(count) = self.read_u32(t.saturating_add(2 * ptr + 4)) else { return Vec::new() };
            if count == 0 || count > MAX_BASES as u32 {
                return Vec::new();
            }
            let first = t.saturating_add(2 * ptr + 8);
            (0..u64::from(count))
                .filter_map(|i| self.read_ptr(first.saturating_add(i * 2 * ptr)).filter(|b| infos.contains_key(b)))
                .collect()
        };
        let mut out = Vec::new();
        let mut queue = direct(ti);
        let mut seen = std::collections::HashSet::new();
        while !queue.is_empty() && out.len() < MAX_BASES {
            let b = queue.remove(0);
            if !seen.insert(b) {
                continue;
            }
            out.push(infos[&b].clone());
            queue.extend(direct(b));
        }
        out
    }
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

/// `.?AVWidget@ns@@` → `ns::Widget`; templates and other forms go through the demangler, and the
/// decorated name stays when nothing reads it.
pub fn msvc_class_name(decorated: &str) -> String {
    let body = decorated.strip_prefix(".?AV").or_else(|| decorated.strip_prefix(".?AU")).unwrap_or(decorated);
    if let Some(plain) = body.strip_suffix("@@") {
        if !plain.is_empty() && plain.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'@') && !plain.contains("@@") {
            return plain.split('@').rev().collect::<Vec<_>>().join("::");
        }
    }
    // `??_R0?AV…@8` is how the descriptor itself is decorated: the demangler reads that form.
    let symbol = format!("??_R0{}@8", &decorated[1..]);
    match crate::demangle::demangle(&symbol) {
        Some(d) => d
            .trim_end_matches("::`RTTI Type Descriptor'")
            .trim_end_matches(" `RTTI Type Descriptor'")
            .trim_start_matches("class ")
            .trim_start_matches("struct ")
            .to_string(),
        None => decorated.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::msvc_class_name;

    /// An ELF64 whose only section is data that ends at the top of the address space: rounding its start up to a
    /// pointer boundary used to wrap to 0, and the slot list then had about 2^61 entries.
    #[test]
    fn a_data_section_at_the_top_of_memory_ends() {
        const AT: u64 = 0xffff_ffff_ffff_fff9;
        let mut f = vec![0u8; 0x200];
        let put = |f: &mut Vec<u8>, at: usize, v: u64, n: usize| f[at..at + n].copy_from_slice(&v.to_le_bytes()[..n]);
        f[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        for (at, v, n) in [(16, 2, 2), (18, 62, 2), (20, 1, 4), (32, 64, 8), (40, 0x100, 8), (52, 64, 2), (54, 56, 2)] {
            put(&mut f, at, v, n);
        }
        for (at, v, n) in [(56, 1, 2), (58, 64, 2), (60, 2, 2)] {
            put(&mut f, at, v, n);
        }
        // PT_LOAD (read only) of 4 bytes, and a SHF_ALLOC section header over them.
        for (at, v, n) in [(64, 1, 4), (68, 4, 4), (72, 0x1f0, 8), (80, AT, 8), (96, 4, 8), (104, 4, 8)] {
            put(&mut f, at, v, n);
        }
        for (at, v, n) in [(4, 1, 4), (8, 2, 8), (16, AT, 8), (24, 0x1f0, 8), (32, 4, 8)] {
            put(&mut f, 0x140 + at, v, n);
        }
        let mut bin = crate::Binary::load("top.elf", f).unwrap();
        assert!(bin.info().sections.iter().any(|s| s.vaddr == AT && s.raw_size == 4));
        bin.analyze();
        assert!(bin.classes().is_empty());
    }

    #[test]
    fn class_names() {
        assert_eq!(msvc_class_name(".?AVWidget@@"), "Widget");
        assert_eq!(msvc_class_name(".?AUPoint@geo@@"), "geo::Point");
        assert_eq!(msvc_class_name(".?AVtype_info@@"), "type_info");
    }
}
