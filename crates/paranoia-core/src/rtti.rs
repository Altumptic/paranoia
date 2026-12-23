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
            _ => self.itanium_classes_from_symbols(),
        };
        let mut names = HashMap::new();
        let mut taken = std::collections::HashSet::new();
        // Virtual functions without a better name: `Class::vfunc_N`, from the most basic class
        // whose table holds it at that slot (fewest bases first, then by name, so it is stable).
        let mut order: Vec<&CppClass> = classes.iter().collect();
        order.sort_by(|a, b| a.bases.len().cmp(&b.bases.len()).then_with(|| a.name.cmp(&b.name)));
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
                    // A secondary table (multiple inheritance) numbers its slots after its offset,
                    // so `Tracked::vfunc_0` and `Tracked::vfunc_8_0` stay apart.
                    let name =
                        if t.offset == 0 { format!("{}::vfunc_{i}", c.name) } else { format!("{}::vfunc_{:X}_{i}", c.name, t.offset) };
                    if !taken.contains(&name) && !names.contains_key(m) {
                        taken.insert(name.clone());
                        names.insert(*m, name);
                    }
                }
            }
            if !c.decorated.is_empty() {
                names.entry(c.type_info).or_insert_with(|| format!("{}::`RTTI Type Descriptor'", c.name));
            }
        }
        self.class_names = names;
        self.classes = classes;
    }

    fn read_u32(&self, va: u64) -> Option<u32> {
        let b = self.bytes_at(va)?;
        Some(u32::from_le_bytes(b.get(..4)?.try_into().ok()?))
    }

    fn read_ptr(&self, va: u64) -> Option<u64> {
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
            self.info.image_base + u64::from(raw)
        } else {
            u64::from(raw)
        }
    }

    /// Readable, initialised, not executable: where the compiler puts RTTI and virtual tables.
    fn data_ranges(&self) -> Vec<(u64, &[u8])> {
        self.info
            .sections
            .iter()
            .filter(|s| s.perms.r && !s.perms.x && s.raw_size > 0 && s.vaddr != 0)
            .filter_map(|s| self.bytes_at(s.vaddr).map(|b| (s.vaddr, &b[..b.len().min(s.raw_size as usize)])))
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
                        slot += ptr;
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
        // Bases from each class's hierarchy descriptor (any of its locators names it).
        let mut out = Vec::new();
        for (td, decorated) in &tds {
            let Some(mut vtables) = tables.remove(td) else { continue };
            vtables.sort_by_key(|t| (t.offset, t.address));
            let chd = cols.values().find(|(t, _, _)| t == td).map(|(_, _, c)| *c);
            let bases = chd.map(|c| self.msvc_bases(c, &tds)).unwrap_or_default();
            out.push(CppClass { name: msvc_class_name(decorated), decorated: decorated.clone(), type_info: *td, bases, vtables });
        }
        out
    }

    fn msvc_bases(&self, chd: u64, tds: &BTreeMap<u64, String>) -> Vec<String> {
        let (Some(count), Some(array)) = (self.read_u32(chd + 8), self.read_u32(chd + 12)) else { return Vec::new() };
        let array = self.msvc_ref(array);
        (1..count.min(MAX_BASES as u32))
            .filter_map(|i| {
                let bcd = self.msvc_ref(self.read_u32(array + 4 * u64::from(i))?);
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
            let mut slot = s.address + 2 * ptr;
            while methods.len() < MAX_SLOTS {
                match self.read_ptr(slot) {
                    Some(f) if f != 0 && self.is_executable(f) => methods.push(f),
                    _ => break,
                }
                slot += ptr;
            }
            let type_info = self.read_ptr(s.address + ptr).unwrap_or(0);
            out.entry(name.clone()).or_insert_with(|| CppClass {
                name,
                decorated: String::new(),
                type_info,
                bases: Vec::new(),
                vtables: vec![VTable { address: s.address + 2 * ptr, offset: 0, methods }],
            });
        }
        out.into_values().collect()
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

    #[test]
    fn class_names() {
        assert_eq!(msvc_class_name(".?AVWidget@@"), "Widget");
        assert_eq!(msvc_class_name(".?AUPoint@geo@@"), "geo::Point");
        assert_eq!(msvc_class_name(".?AVtype_info@@"), "type_info");
    }
}
