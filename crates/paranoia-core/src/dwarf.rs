//! DWARF debug information (ELF, Mach-O, and MinGW / Rust-gnu PE files):
//! function names and bounds, global variables, the line table, and local types
//! (structs, unions and enums with their fields and layouts).

use std::borrow::Cow;
use std::collections::HashMap;

use gimli::{AttributeValue, EndianSlice, RunTimeEndian, SectionId};

use crate::model::Section;
use crate::types::{EnumDef, Field, StructDef, TypeLibrary};

#[derive(Debug, Default)]
pub struct DwarfInfo {
    /// `(start, end, linkage or plain name)`.
    pub functions: Vec<(u64, Option<u64>, String)>,
    pub globals: Vec<(u64, String)>,
    pub files: Vec<String>,
    /// `(address, file index, line)`, sorted by address.
    pub lines: Vec<(u64, u32, u32)>,
    pub units: usize,
    /// Struct, union and enum definitions carried by the debug info.
    pub types: TypeLibrary,
    /// Function prototypes from `DW_TAG_formal_parameter` and the return type, by address.
    pub protos: HashMap<u64, crate::user_proto::Proto>,
}

/// A subprogram before its type references are resolved (types may be defined later in the unit).
struct FuncRaw {
    low: u64,
    ret: Option<usize>,
    params: Vec<(Option<String>, Option<usize>)>,
    /// Return values Go lists as flagged formal parameters (no `DW_AT_type` on the subprogram).
    rets: Vec<Option<usize>>,
    variadic: bool,
}

/// A parsed compile unit, kept for the type and prototype passes.
struct UnitData<'a> {
    unit: gimli::Unit<Reader<'a>>,
    types: TypeCollect,
    funcs: Vec<FuncRaw>,
    /// Section offset of the unit header: `DW_AT_type` references are resolved against the whole
    /// section, because Go puts the types in one unit and refers to them from every other one.
    offset: usize,
}

const SHF_COMPRESSED: u64 = 0x800;
/// ELF compression header: `ch_type`, then (64-bit only) `ch_reserved`, `ch_size`, `ch_addralign`.
const ELFCOMPRESS_ZLIB: u32 = 1;
const MAX_DEBUG_SECTION: usize = 512 << 20;

/// Decompresses an ELF `SHF_COMPRESSED` section (zlib only; zstd is not supported). The 32-bit
/// header is 12 bytes, the 64-bit one 24: `ch_reserved` comes after the type.
fn decompress_section(raw: &[u8], big_endian: bool, is_64: bool) -> Option<Vec<u8>> {
    let word = |at: usize| -> Option<u32> {
        let b = raw.get(at..at + 4)?;
        let a: [u8; 4] = b.try_into().ok()?;
        Some(if big_endian { u32::from_be_bytes(a) } else { u32::from_le_bytes(a) })
    };
    let xword = |at: usize| -> Option<u64> {
        let b = raw.get(at..at + 8)?;
        let a: [u8; 8] = b.try_into().ok()?;
        Some(if big_endian { u64::from_be_bytes(a) } else { u64::from_le_bytes(a) })
    };
    if word(0)? != ELFCOMPRESS_ZLIB {
        return None;
    }
    let (size, header) = if is_64 { (xword(8)?, 24) } else { (word(4)? as u64, 12) };
    if size as usize > MAX_DEBUG_SECTION {
        return None;
    }
    let out = miniz_oxide::inflate::decompress_to_vec_zlib_with_limit(raw.get(header..)?, MAX_DEBUG_SECTION).ok()?;
    (out.len() as u64 == size).then_some(out)
}

/// Parses whatever DWARF the image carries; `None` when there is none.
pub fn load(data: &[u8], sections: &[Section], big_endian: bool) -> Option<DwarfInfo> {
    // Go and recent GCC/Clang builds compress debug sections with zlib and the `SHF_COMPRESSED`
    // flag instead of the older `.zdebug_*` names; decompress those before gimli sees them.
    let is_64 = data.get(4) != Some(&1);
    let mut store: HashMap<String, Cow<'_, [u8]>> = HashMap::new();
    for s in sections {
        let Some(raw) = data.get(s.offset as usize..(s.offset + s.raw_size) as usize) else { continue };
        let bytes = if s.flags & SHF_COMPRESSED != 0 {
            match decompress_section(raw, big_endian, is_64) {
                Some(v) => Cow::Owned(v),
                None => continue,
            }
        } else {
            Cow::Borrowed(raw)
        };
        store.entry(s.name.clone()).or_insert(bytes);
    }
    let find = |name: &str| -> &[u8] {
        let macho = format!("__{}", name.trim_start_matches('.'));
        store.get(name).or_else(|| store.get(&macho)).map(|b| b.as_ref()).unwrap_or(&[])
    };
    if find(".debug_info").is_empty() {
        return None;
    }
    let endian = if big_endian { RunTimeEndian::Big } else { RunTimeEndian::Little };
    let dwarf = gimli::Dwarf::load(|id: SectionId| -> Result<_, gimli::Error> { Ok(EndianSlice::new(find(id.name()), endian)) }).ok()?;

    let mut out = DwarfInfo::default();
    let mut file_ids: std::collections::HashMap<String, u32> = std::collections::HashMap::new();
    // Units are kept for a second pass: Go's linker puts the types in one unit and refers to them
    // from the others with `DW_FORM_ref_addr`, so a type is resolved against every unit.
    let mut parsed: Vec<UnitData<'_>> = Vec::new();
    let mut units = dwarf.units();
    while let Ok(Some(header)) = units.next() {
        let Ok(unit) = dwarf.unit(header) else { continue };
        out.units += 1;
        let unit_offset = unit.header.offset().0;
        let name_of = |e: &gimli::DebuggingInformationEntry<EndianSlice<'_, RunTimeEndian>>| -> Option<String> {
            for at in [gimli::DW_AT_linkage_name, gimli::DW_AT_MIPS_linkage_name, gimli::DW_AT_name] {
                if let Some(v) = e.attr_value(at) {
                    if let Ok(s) = dwarf.attr_string(&unit, v) {
                        return Some(s.to_string_lossy().into_owned());
                    }
                }
            }
            None
        };
        // One pass collects function boundaries, globals and the raw local-type DIEs;
        // the types are resolved afterwards, once every definition in the unit is known.
        let mut t = TypeCollect::default();
        let mut frames: Vec<(i64, Frame)> = Vec::new();
        let mut funcs: Vec<FuncRaw> = Vec::new();
        let mut current: Option<(i64, FuncRaw)> = None;
        let mut entries = unit.entries();
        while let Ok(Some(e)) = entries.next_dfs() {
            let depth = e.depth() as i64;
            while frames.last().is_some_and(|(d, _)| *d >= depth) {
                frames.pop();
            }
            if current.as_ref().is_some_and(|(d, _)| depth <= *d) {
                if let Some((_, f)) = current.take() {
                    funcs.push(f);
                }
            }
            match e.tag() {
                gimli::DW_TAG_subprogram => {
                    if let Some((_, f)) = current.take() {
                        funcs.push(f);
                    }
                    let Some(low) = e.attr_value(gimli::DW_AT_low_pc).and_then(|v| dwarf.attr_address(&unit, v).ok().flatten()) else {
                        continue;
                    };
                    if low == 0 {
                        continue;
                    }
                    current = Some((
                        depth,
                        FuncRaw { low, ret: type_ref_at(e, unit_offset), params: Vec::new(), rets: Vec::new(), variadic: false },
                    ));
                    let high = match e.attr_value(gimli::DW_AT_high_pc) {
                        Some(AttributeValue::Udata(n)) => Some(low + n),
                        Some(v) => dwarf.attr_address(&unit, v).ok().flatten(),
                        None => None,
                    };
                    // Out-of-line definitions name themselves through their declaration.
                    let mut name = name_of(e);
                    if name.is_none() {
                        for at in [gimli::DW_AT_specification, gimli::DW_AT_abstract_origin] {
                            if let Some(AttributeValue::UnitRef(off)) = e.attr_value(at) {
                                if let Ok(decl) = unit.entry(off) {
                                    name = name_of(&decl);
                                    if name.is_some() {
                                        break;
                                    }
                                }
                            }
                        }
                    }
                    if let Some(n) = name {
                        out.functions.push((low, high.filter(|&h| h > low), n));
                    }
                }
                gimli::DW_TAG_formal_parameter => {
                    if let Some((_, f)) = current.as_mut() {
                        if flag(e, gimli::DW_AT_variable_parameter) {
                            // Go lists return values as formal parameters and marks them with this flag.
                            f.rets.push(type_ref_at(e, unit_offset));
                        } else {
                            let name = die_name(&dwarf, &unit, e).filter(|n| crate::pseudo_types::check_var_name(n).is_ok());
                            f.params.push((name, type_ref_at(e, unit_offset)));
                        }
                    }
                }
                gimli::DW_TAG_unspecified_parameters => {
                    if let Some((_, f)) = current.as_mut() {
                        f.variadic = true;
                    }
                }
                gimli::DW_TAG_variable => {
                    let Some(AttributeValue::Exprloc(expr)) = e.attr_value(gimli::DW_AT_location) else { continue };
                    let bytes = expr.0.slice();
                    let size = unit.encoding().address_size as usize;
                    let addr = match bytes.first() {
                        // DW_OP_addr <address>
                        Some(0x03) if bytes.len() == 1 + size => {
                            let raw = &bytes[1..];
                            let mut v = 0u64;
                            for (i, b) in raw.iter().enumerate() {
                                v |= (*b as u64) << if big_endian { 8 * (size - 1 - i) } else { 8 * i };
                            }
                            Some(v)
                        }
                        // DW_OP_addrx <uleb index>
                        Some(0xa1) => {
                            let mut r = EndianSlice::new(&bytes[1..], endian);
                            gimli::Reader::read_uleb128(&mut r)
                                .ok()
                                .and_then(|i| dwarf.address(&unit, gimli::DebugAddrIndex(i as usize)).ok())
                        }
                        _ => None,
                    };
                    if let (Some(a), Some(n)) = (addr.filter(|&a| a != 0), name_of(e)) {
                        out.globals.push((a, n));
                    }
                }
                gimli::DW_TAG_structure_type | gimli::DW_TAG_union_type | gimli::DW_TAG_class_type => {
                    let Some(name) = die_name(&dwarf, &unit, e) else { continue };
                    let off = e.offset().0;
                    t.heads.insert(off, Head { name, size: udata(e, gimli::DW_AT_byte_size).unwrap_or(0), is_enum: false });
                    frames.push((depth, Frame::Struct(off)));
                }
                gimli::DW_TAG_enumeration_type => {
                    let Some(name) = die_name(&dwarf, &unit, e) else { continue };
                    let off = e.offset().0;
                    t.heads.insert(off, Head { name, size: udata(e, gimli::DW_AT_byte_size).unwrap_or(4), is_enum: true });
                    frames.push((depth, Frame::Enum(off)));
                }
                gimli::DW_TAG_array_type => frames.push((depth, Frame::Array(e.offset().0))),
                gimli::DW_TAG_subrange_type => {
                    if let Some((_, Frame::Array(off))) = frames.last() {
                        let n = udata(e, gimli::DW_AT_count)
                            .or_else(|| sdata(e, gimli::DW_AT_upper_bound).filter(|v| *v >= 0).map(|v| (v as u64).saturating_add(1)))
                            .unwrap_or(1);
                        t.array_counts.entry(*off).or_default().push(n);
                    }
                }
                gimli::DW_TAG_member => {
                    let Some((_, Frame::Struct(off))) = frames.last() else { continue };
                    // Bit fields cannot be represented as plain fields yet.
                    if udata(e, gimli::DW_AT_bit_size).is_some() {
                        continue;
                    }
                    let Some(name) = die_name(&dwarf, &unit, e) else { continue };
                    let type_ref = type_ref_at(e, unit_offset);
                    let offset = member_offset(e).unwrap_or(0);
                    t.members.entry(*off).or_default().push(MemberRaw { name, offset, type_ref });
                }
                gimli::DW_TAG_enumerator => {
                    let Some((_, Frame::Enum(off))) = frames.last() else { continue };
                    if let (Some(name), Some(v)) = (die_name(&dwarf, &unit, e), sdata(e, gimli::DW_AT_const_value)) {
                        t.enumerators.entry(*off).or_default().push((name, v));
                    }
                }
                _ => {}
            }
        }
        if let Some((_, f)) = current.take() {
            funcs.push(f);
        }
        // Line table.
        if let Some(program) = unit.line_program.clone() {
            let comp_dir = unit.comp_dir.map(|d| d.to_string_lossy().into_owned()).unwrap_or_default();
            let mut rows = program.rows();
            let mut last_file = (u64::MAX, 0u32);
            while let Ok(Some((header, row))) = rows.next_row() {
                if row.end_sequence() {
                    continue;
                }
                let Some(line) = row.line() else { continue };
                let fi = if row.file_index() == last_file.0 {
                    last_file.1
                } else {
                    let path = row.file(header).map(|f| {
                        let file = dwarf.attr_string(&unit, f.path_name()).map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
                        let dir = f
                            .directory(header)
                            .and_then(|d| dwarf.attr_string(&unit, d).ok())
                            .map(|s| s.to_string_lossy().into_owned())
                            .unwrap_or_default();
                        join_path(&comp_dir, &dir, &file)
                    });
                    let path = path.unwrap_or_else(|| "?".into());
                    let next = file_ids.len() as u32;
                    let id = *file_ids.entry(path.clone()).or_insert_with(|| {
                        out.files.push(path);
                        next
                    });
                    last_file = (row.file_index(), id);
                    id
                };
                out.lines.push((row.address(), fi, line.get().min(u32::MAX as u64) as u32));
            }
        }
        parsed.push(UnitData { unit, types: t, funcs, offset: unit_offset });
    }
    // Local types: structs, unions and enums with their fields.
    for ud in &parsed {
        build_types(&parsed, &dwarf, ud, &mut out.types);
    }
    // Function prototypes: return type, parameter names and types.
    for ud in &parsed {
        let addr_size = u64::from(ud.unit.encoding().address_size);
        let fallback = if addr_size == 8 { "__int64" } else { "int" };
        for f in &ud.funcs {
            // Go has no result type on the subprogram; the first flagged result names it.
            let ret_ref = f.ret.or_else(|| f.rets.first().copied().flatten());
            let ret = match ret_ref {
                None => "void".to_string(),
                Some(abs) => resolve_type(&parsed, &dwarf, abs, 0).map_or_else(|| fallback.to_string(), |r| proto_type(r.ty, fallback)),
            };
            let mut seen = std::collections::HashSet::new();
            let mut params = Vec::with_capacity(f.params.len());
            for (name, tref) in &f.params {
                let ty = tref
                    .and_then(|abs| resolve_type(&parsed, &dwarf, abs, 0))
                    .map_or_else(|| fallback.to_string(), |r| proto_type(r.ty, fallback));
                // The signature printer renames `aN`; two parameters cannot share a name.
                let name = name.clone().filter(|n| seen.insert(n.clone()));
                params.push(crate::user_proto::Param { ty, name });
            }
            out.protos.insert(f.low, crate::user_proto::Proto { ret, conv: None, params, variadic: f.variadic, from_debug: true });
        }
    }
    out.lines.sort_unstable_by_key(|l| l.0);
    out.lines.dedup_by_key(|l| l.0);
    Some(out)
}

// ------------------------------------------------------------------------------------------------
// Local types

/// A struct / union / enum definition inside one unit, keyed by DIE offset.
struct Head {
    name: String,
    size: u64,
    is_enum: bool,
}

struct MemberRaw {
    name: String,
    offset: u64,
    type_ref: Option<usize>,
}

#[derive(Default)]
struct TypeCollect {
    heads: HashMap<usize, Head>,
    members: HashMap<usize, Vec<MemberRaw>>,
    enumerators: HashMap<usize, Vec<(String, i64)>>,
    array_counts: HashMap<usize, Vec<u64>>,
}

/// An enclosing container DIE, used to attach members to their parent.
enum Frame {
    Struct(usize),
    Enum(usize),
    Array(usize),
}

const MAX_TYPE_DEPTH: u32 = 6;

/// A debug-info type as the pseudocode prints it. Types with characters the printer cannot show
/// (Go's `interface {}`, function types) become an integer of the target's word size.
fn proto_type(ty: String, fallback: &str) -> String {
    let ty = ty.trim();
    let ok = !ty.is_empty()
        && ty.len() <= 128
        && ty.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, ' ' | '_' | '*' | ':' | '<' | '>' | '[' | ']' | ',' | '.' | '&'));
    if ok {
        ty.to_string()
    } else {
        fallback.to_string()
    }
}

/// A base type in C spelling. The debug info names its integers the way the source language does
/// (`int32`, `u64`, `long`, `unsigned long`); the pseudocode is C, so size and signedness decide
/// the word. Types without a usable encoding keep their own name.
fn base_type_c(name: &str, size: u64, encoding: u64) -> String {
    const DW_ATE_BOOLEAN: u64 = 0x02;
    const DW_ATE_FLOAT: u64 = 0x04;
    const DW_ATE_SIGNED: u64 = 0x05;
    const DW_ATE_SIGNED_CHAR: u64 = 0x06;
    const DW_ATE_UNSIGNED: u64 = 0x07;
    const DW_ATE_UNSIGNED_CHAR: u64 = 0x08;
    const DW_ATE_UTF: u64 = 0x10;
    let ty = match (encoding, size) {
        (DW_ATE_BOOLEAN, _) => "bool",
        (DW_ATE_FLOAT, 4) => "float",
        (DW_ATE_FLOAT, 8) => "double",
        (DW_ATE_FLOAT, 16) => "long double",
        (DW_ATE_SIGNED | DW_ATE_SIGNED_CHAR | DW_ATE_UTF, 1) => "char",
        (DW_ATE_SIGNED | DW_ATE_SIGNED_CHAR, 2) => "short",
        (DW_ATE_SIGNED | DW_ATE_SIGNED_CHAR, 4) => "int",
        (DW_ATE_SIGNED | DW_ATE_SIGNED_CHAR, 8) => "int64_t",
        (DW_ATE_UNSIGNED | DW_ATE_UNSIGNED_CHAR, 1) => "unsigned char",
        (DW_ATE_UNSIGNED | DW_ATE_UNSIGNED_CHAR, 2) => "unsigned short",
        (DW_ATE_UNSIGNED | DW_ATE_UNSIGNED_CHAR, 4) => "unsigned int",
        (DW_ATE_UNSIGNED | DW_ATE_UNSIGNED_CHAR, 8) => "uint64_t",
        _ => return proto_type(name.to_string(), if size == 8 { "__int64" } else { "int" }),
    };
    ty.to_string()
}

/// The `DW_AT_type` of a DIE as a section-relative offset: a unit-relative reference (the common
/// case) or a section-relative one (`DW_FORM_ref_addr`, which Go uses across units).
fn type_ref_at(e: &gimli::DebuggingInformationEntry<Reader<'_>>, unit_offset: usize) -> Option<usize> {
    match e.attr_value(gimli::DW_AT_type)? {
        AttributeValue::UnitRef(off) => Some(unit_offset + off.0),
        AttributeValue::DebugInfoRef(off) => Some(off.0),
        _ => None,
    }
}

/// A DWARF flag attribute (`DW_AT_variable_parameter` and friends).
fn flag(e: &gimli::DebuggingInformationEntry<Reader<'_>>, at: gimli::DwAt) -> bool {
    match e.attr_value(at) {
        Some(AttributeValue::Flag(v)) => v,
        Some(AttributeValue::Udata(v)) => v != 0,
        _ => false,
    }
}

/// The reader the type helpers work with (as everywhere in this module).
type Reader<'a> = EndianSlice<'a, RunTimeEndian>;

/// A DWARF attribute as an unsigned integer (any integer form).
fn udata(e: &gimli::DebuggingInformationEntry<Reader<'_>>, at: gimli::DwAt) -> Option<u64> {
    match e.attr_value(at)? {
        AttributeValue::Udata(v) | AttributeValue::Data8(v) => Some(v),
        AttributeValue::Data1(v) => Some(v as u64),
        AttributeValue::Data2(v) => Some(v as u64),
        AttributeValue::Data4(v) => Some(v as u64),
        AttributeValue::Sdata(v) if v >= 0 => Some(v as u64),
        // `DW_AT_encoding` has its own class; gimli hands it back as `DwAte`.
        AttributeValue::Encoding(v) => Some(v.0.into()),
        _ => None,
    }
}

/// A DWARF attribute as a signed integer (any integer form).
fn sdata(e: &gimli::DebuggingInformationEntry<Reader<'_>>, at: gimli::DwAt) -> Option<i64> {
    match e.attr_value(at)? {
        AttributeValue::Udata(v) | AttributeValue::Data8(v) => Some(v as i64),
        AttributeValue::Data1(v) => Some(v as i64),
        AttributeValue::Data2(v) => Some(v as i64),
        AttributeValue::Data4(v) => Some(v as i64),
        AttributeValue::Sdata(v) => Some(v),
        _ => None,
    }
}

fn die_name<'a>(
    dwarf: &gimli::Dwarf<Reader<'a>>,
    unit: &gimli::Unit<Reader<'a>>,
    e: &gimli::DebuggingInformationEntry<Reader<'a>>,
) -> Option<String> {
    let v = e.attr_value(gimli::DW_AT_name)?;
    dwarf.attr_string(unit, v).ok().map(|s| s.to_string_lossy().into_owned())
}

/// `DW_AT_data_member_location` in both the constant and `DW_OP_plus_uconst` forms.
fn member_offset(e: &gimli::DebuggingInformationEntry<Reader<'_>>) -> Option<u64> {
    match e.attr_value(gimli::DW_AT_data_member_location)? {
        AttributeValue::Exprloc(expr) => {
            let bytes = expr.0.slice();
            if bytes.first() != Some(&0x23) {
                return None; // only DW_OP_plus_uconst maps to one constant offset
            }
            let mut v = 0u64;
            let mut shift = 0u32;
            for b in &bytes[1..] {
                if shift > 63 {
                    return None;
                }
                v |= ((b & 0x7f) as u64) << shift;
                if b & 0x80 == 0 {
                    return Some(v);
                }
                shift += 7;
            }
            None
        }
        _ => udata(e, gimli::DW_AT_data_member_location),
    }
}

/// A resolved member type.
struct Resolved {
    size: u64,
    ty: String,
    nested: Option<String>,
    pointer: bool,
    count: u64,
}

/// The unit holding a section-relative DIE offset, and the offset inside that unit.
fn unit_at<'u, 'a>(units: &'u [UnitData<'a>], abs: usize) -> Option<(&'u UnitData<'a>, usize)> {
    let ud = units.iter().rev().find(|u| u.offset <= abs)?;
    Some((ud, abs - ud.offset))
}

/// Name a pointer points at (`PKT`, `char`, `void`), for the `PKT *` spelling.
fn pointee_name<'a>(
    units: &[UnitData<'a>],
    dwarf: &gimli::Dwarf<Reader<'a>>,
    pointer_abs: usize,
    pointer: &gimli::DebuggingInformationEntry<Reader<'a>>,
    depth: u32,
) -> Option<String> {
    let ud = unit_at(units, pointer_abs)?.0;
    let Some(target) = type_ref_at(pointer, ud.offset) else {
        return Some("void".into());
    };
    if depth > MAX_TYPE_DEPTH {
        return Some("void".into());
    }
    let (tud, off) = match unit_at(units, target) {
        Some(v) => v,
        None => return Some("void".into()),
    };
    let Ok(e) = tud.unit.entry(gimli::UnitOffset(off)) else { return Some("void".into()) };
    let name = match e.tag() {
        gimli::DW_TAG_structure_type
        | gimli::DW_TAG_union_type
        | gimli::DW_TAG_class_type
        | gimli::DW_TAG_enumeration_type
        | gimli::DW_TAG_base_type
        | gimli::DW_TAG_typedef => tud.types.heads.get(&off).map(|h| h.name.clone()).or_else(|| die_name(dwarf, &tud.unit, &e)),
        _ => None,
    };
    Some(name.filter(|n| !n.is_empty()).unwrap_or_else(|| "void".into()))
}

/// Resolves a type at a section-relative DIE offset, following references through every unit.
fn resolve_type<'a>(units: &[UnitData<'a>], dwarf: &gimli::Dwarf<Reader<'a>>, abs: usize, depth: u32) -> Option<Resolved> {
    if depth > MAX_TYPE_DEPTH {
        return None;
    }
    let (ud, off) = unit_at(units, abs)?;
    let addr_size = u64::from(ud.unit.encoding().address_size);
    let e = ud.unit.entry(gimli::UnitOffset(off)).ok()?;
    match e.tag() {
        gimli::DW_TAG_pointer_type => {
            let name = pointee_name(units, dwarf, abs, &e, depth)?;
            Some(Resolved { size: addr_size.max(4), ty: format!("{name} *"), nested: None, pointer: true, count: 1 })
        }
        gimli::DW_TAG_structure_type | gimli::DW_TAG_union_type | gimli::DW_TAG_class_type => {
            let h = ud.types.heads.get(&off)?;
            Some(Resolved { size: h.size, ty: h.name.clone(), nested: Some(h.name.clone()), pointer: false, count: 1 })
        }
        gimli::DW_TAG_enumeration_type => {
            let h = ud.types.heads.get(&off)?;
            Some(Resolved { size: h.size, ty: h.name.clone(), nested: None, pointer: false, count: 1 })
        }
        gimli::DW_TAG_base_type => {
            let size = udata(&e, gimli::DW_AT_byte_size).unwrap_or(8);
            let name = die_name(dwarf, &ud.unit, &e).unwrap_or_else(|| "int".into());
            let encoding = udata(&e, gimli::DW_AT_encoding).unwrap_or(0);
            Some(Resolved { size, ty: base_type_c(&name, size, encoding), nested: None, pointer: false, count: 1 })
        }
        // Rust references hold an address, like a pointer.
        gimli::DW_TAG_reference_type | gimli::DW_TAG_rvalue_reference_type => {
            let inner = resolve_type(units, dwarf, type_ref_at(&e, ud.offset)?, depth + 1)?;
            Some(Resolved { size: addr_size.max(4), ty: format!("{} *", inner.ty), nested: inner.nested, pointer: true, count: 1 })
        }
        gimli::DW_TAG_typedef
        | gimli::DW_TAG_const_type
        | gimli::DW_TAG_volatile_type
        | gimli::DW_TAG_restrict_type
        | gimli::DW_TAG_atomic_type => resolve_type(units, dwarf, type_ref_at(&e, ud.offset)?, depth + 1),
        gimli::DW_TAG_array_type => {
            let elem = resolve_type(units, dwarf, type_ref_at(&e, ud.offset)?, depth + 1)?;
            let count: u64 = ud.types.array_counts.get(&off)?.iter().copied().fold(1u64, |acc, n| acc.saturating_mul(n));
            Some(Resolved { size: elem.size, ty: elem.ty, nested: elem.nested, pointer: elem.pointer, count: count.max(1) })
        }
        gimli::DW_TAG_subroutine_type => {
            Some(Resolved { size: addr_size.max(4), ty: "void *".into(), nested: None, pointer: true, count: 1 })
        }
        _ => None,
    }
}

/// Resolves the collected DIEs of one unit into struct and enum definitions.
fn build_types<'a>(units: &[UnitData<'a>], dwarf: &gimli::Dwarf<Reader<'a>>, ud: &UnitData<'a>, lib: &mut TypeLibrary) {
    let c = &ud.types;
    for (off, head) in &c.heads {
        if head.is_enum || head.size == 0 || head.name.is_empty() {
            continue;
        }
        let Some(raw) = c.members.get(off) else { continue };
        let mut fields = Vec::with_capacity(raw.len());
        for m in raw {
            let Some(type_ref) = m.type_ref else { continue };
            let Some(r) = resolve_type(units, dwarf, type_ref, 0) else { continue };
            fields.push(Field {
                name: m.name.clone(),
                ty: r.ty,
                offset: m.offset,
                elem_size: r.size.max(1),
                count: r.count.max(1),
                nested: r.nested,
                pointer: r.pointer,
            });
        }
        if fields.is_empty() {
            continue;
        }
        let align = fields.iter().map(|f| f.elem_size.min(8)).max().unwrap_or(1).max(1);
        lib.structs.entry(head.name.clone()).or_insert(StructDef { name: head.name.clone(), size: head.size, align, fields });
    }
    for (off, head) in &c.heads {
        if !head.is_enum {
            continue;
        }
        let Some(members) = c.enumerators.get(off) else { continue };
        if members.is_empty() {
            continue;
        }
        lib.enums.entry(head.name.clone()).or_insert(EnumDef { name: head.name.clone(), members: members.clone() });
    }
}

fn join_path(comp_dir: &str, dir: &str, file: &str) -> String {
    let p = join_raw(comp_dir, dir, file);
    // Windows toolchains mix separators (`C:\toolchain\lib/rustlib/src`): use the native one throughout.
    if p.get(1..2) == Some(":") || p.starts_with("\\\\") {
        p.replace('/', "\\")
    } else {
        p
    }
}

fn join_raw(comp_dir: &str, dir: &str, file: &str) -> String {
    let absolute = |p: &str| p.starts_with('/') || p.starts_with('\\') || p.get(1..2) == Some(":");
    if absolute(file) {
        return file.to_string();
    }
    let dir = if dir.is_empty() || absolute(dir) { dir.to_string() } else { format!("{comp_dir}/{dir}") };
    if dir.is_empty() {
        file.to_string()
    } else {
        format!("{}/{file}", dir.trim_end_matches(['/', '\\']))
    }
}

#[cfg(test)]
mod tests {
    /// zlib of `b"DWARF compressed section test"` (30 bytes).
    const ZLIB: &[u8] = &[
        0x78, 0x9c, 0x73, 0x9, 0x77, 0xc, 0x72, 0x53, 0x48, 0xce, 0xcf, 0x2d, 0x28, 0x4a, 0x2d, 0x2e, 0x4e, 0x4d, 0x51, 0x28, 0x4e, 0x4d,
        0x2e, 0xc9, 0xcc, 0xcf, 0x53, 0x28, 0x49, 0x2d, 0x2e, 0x1, 0x0, 0x99, 0x6b, 0xa, 0xbf,
    ];
    const TEXT: &[u8] = b"DWARF compressed section test";

    fn header(is_64: bool, big: bool, kind: u32, size: u64) -> Vec<u8> {
        let mut h = Vec::new();
        let mut push = |v: u64, n: usize| {
            let b = if big { v.to_be_bytes() } else { v.to_le_bytes() };
            if big {
                h.extend_from_slice(&b[8 - n..]);
            } else {
                h.extend_from_slice(&b[..n]);
            }
        };
        push(u64::from(kind), 4);
        if is_64 {
            push(0, 4); // ch_reserved
            push(size, 8);
            push(1, 8); // ch_addralign
        } else {
            push(size, 4);
            push(1, 4);
        }
        h
    }

    #[test]
    fn compressed_sections_in_both_elf_classes() {
        for (is_64, big) in [(true, false), (false, false), (true, true), (false, true)] {
            let mut raw = header(is_64, big, 1, TEXT.len() as u64);
            raw.extend_from_slice(ZLIB);
            assert_eq!(super::decompress_section(&raw, big, is_64).as_deref(), Some(TEXT), "64={is_64} big={big}");
        }
    }

    #[test]
    fn hostile_compressed_sections_are_rejected() {
        // zstd, a size that disagrees with the stream, a truncated header and a truncated stream.
        let mut zstd = header(true, false, 2, TEXT.len() as u64);
        zstd.extend_from_slice(ZLIB);
        assert!(super::decompress_section(&zstd, false, true).is_none());
        let mut wrong = header(true, false, 1, TEXT.len() as u64 + 1);
        wrong.extend_from_slice(ZLIB);
        assert!(super::decompress_section(&wrong, false, true).is_none());
        assert!(super::decompress_section(&header(true, false, 1, 10), false, true).is_none());
        let mut cut = header(true, false, 1, TEXT.len() as u64);
        cut.extend_from_slice(&ZLIB[..10]);
        assert!(super::decompress_section(&cut, false, true).is_none());
        // A header that claims more than the cap is refused before anything is inflated.
        assert!(super::decompress_section(&header(true, false, 1, u64::MAX), false, true).is_none());
    }

    #[test]
    fn paths() {
        assert_eq!(super::join_path("/src", "lib", "a.c"), "/src/lib/a.c");
        assert_eq!(super::join_path("/src", "/usr/include", "stdio.h"), "/usr/include/stdio.h");
        assert_eq!(super::join_path("C:\\w", "src", "main.rs"), "C:\\w\\src\\main.rs");
    }

    /// Signatures on a Go binary follow the DWARF prototypes (`PARANOIA_GO_ARM64`: a Go ELF with
    /// DWARF, e.g. `GOOS=linux GOARCH=arm64 go build`). Go spreads a struct, string or slice passed
    /// by value over several argument registers, so a prototype whose parameter count does not
    /// match the registers the code reads is not applied; the check allows that minority.
    #[test]
    fn go_arm64_signatures_follow_dwarf_prototypes() {
        let Ok(path) = std::env::var("PARANOIA_GO_ARM64") else { return };
        let Ok(bytes) = std::fs::read(&path) else { return };
        let mut bin = crate::Binary::load(&path, bytes).expect("load");
        bin.analyze();
        let protos = bin.debug_protos.clone();
        assert!(protos.len() > 100, "DWARF prototypes found: {}", protos.len());
        let (mut applied, mut total) = (0usize, 0usize);
        let mut missed: Vec<String> = Vec::new();
        for (va, proto) in &protos {
            let Some(pc) = bin.pseudocode_from_ssa(*va) else { continue };
            let Some(first) = pc.lines.first() else { continue };
            let sig: String = first.tokens.iter().map(|t| t.t.as_str()).collect();
            total += 1;
            let registers = first.tokens.iter().filter(|t| t.k == crate::model::TokenKind::Register).count();
            if registers == proto.params.len() && sig.starts_with(&proto.ret) {
                applied += 1;
            } else if missed.len() < 6 {
                missed.push(sig);
            }
        }
        assert!(total > 100, "functions with a signature: {total}");
        let rate = applied * 100 / total;
        println!("DWARF prototypes: {}; applied {applied} of {total} ({rate}%); e.g. {missed:?}", protos.len());
        assert!(rate >= 90, "{applied} of {total} signatures follow the DWARF prototype ({rate}%); e.g. {missed:?}");
    }
}
