//! What the C++ classes found by [`crate::rtti`] add to pseudocode: the type of `this` and of objects a function
//! constructs, member access through class layouts read from the code, and virtual calls by method name
//! (`v4->price(i)` for a call through slot 2 of the object's table).
//!
//! A layout holds only what the class's own code shows: a field for every offset read or written through a pointer to
//! the class, with the size of the access. Names and signedness are not in the binary.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use crate::model::{Token, TokenKind};
use crate::pseudo::PseudoLine;
use crate::pseudo_opt::parse_c_number;
use crate::types::{Field, StructDef, TypeLibrary, TypeView};
use crate::{Arch, Binary, CppClass};

/// Most functions read for the layout of one class, most of them that only mention its table, and the longest chain of
/// base classes followed.
const MAX_METHODS: usize = 64;
const MAX_CONSTRUCTORS: usize = 8;
const MAX_CHAIN: u8 = 8;
/// Most instructions read for the layout of one class.
const MAX_LAYOUT_INSTRUCTIONS: usize = 6000;

/// `*(uint64_t *)` → 8.
fn access_size(t: &Token) -> Option<u64> {
    if t.k != TokenKind::Keyword {
        return None;
    }
    let bits: u64 = t.t.strip_prefix("*(uint")?.strip_suffix("_t *)")?.parse().ok()?;
    Some(bits / 8)
}

fn is(t: Option<&Token>, text: &str) -> bool {
    t.is_some_and(|t| t.t == text)
}

/// `*(uintN_t *)(var)` or `*(uintN_t *)(var + n)` at `p`: variable, offset, size, and the index after it.
fn access(toks: &[Token], p: usize) -> Option<(&str, u64, u64, usize)> {
    let size = access_size(toks.get(p)?)?;
    let var = toks.get(p + 2).filter(|t| t.k == TokenKind::Register && is(toks.get(p + 1), "("))?;
    if is(toks.get(p + 3), ")") {
        return Some((&var.t, 0, size, p + 4));
    }
    if is(toks.get(p + 3), " + ") && is(toks.get(p + 5), ")") {
        let off = parse_c_number(&toks[p + 4].t).filter(|v| (0..0x10_0000).contains(v))?;
        return Some((&var.t, off as u64, size, p + 6));
    }
    None
}

/// Whether the first thing the body does with `a1` is to read memory it has not written there itself. A buffer for a
/// returned object starts uninitialised, so it is never read like that.
fn reads_a1_first(lines: &[PseudoLine]) -> bool {
    let mut written: Vec<(u64, u64)> = Vec::new();
    for l in lines.iter().skip(1) {
        let mut store = None;
        let mut p = 0;
        while p < l.tokens.len() {
            match access(&l.tokens, p) {
                Some(("a1", off, size, next)) => {
                    if p == 0 && is(l.tokens.get(next), " = ") {
                        store = Some((off, size));
                    } else if written.iter().all(|&(o, n)| off + size <= o || o + n <= off) {
                        return true;
                    }
                    p = next;
                }
                // Passed to a call, copied, returned: from here on others may have initialised it.
                _ if l.tokens[p].k == TokenKind::Register && l.tokens[p].t == "a1" => return false,
                _ => p += 1,
            }
        }
        written.extend(store);
    }
    false
}

/// Whether the body neither returns a computed value nor lets `a1` go anywhere but a memory access. On x86 and x86-64 a
/// function that fills a buffer for a returned object returns the buffer's address, so such a body does not.
fn never_hands_a1_back(lines: &[PseudoLine]) -> bool {
    lines.iter().skip(1).all(|l| {
        let constant = |t: &Token| matches!(t.k, TokenKind::Number | TokenKind::Address);
        let returns_value = l.tokens.iter().position(|t| t.t.trim() == "return").is_some_and(|r| {
            !matches!(&l.tokens[r + 1..], [end] if end.t == ";")
                && !matches!(&l.tokens[r + 1..], [v, end] | [_, v, end] if constant(v) && end.t == ";")
        });
        let mut p = 0;
        while p < l.tokens.len() {
            match access(&l.tokens, p) {
                Some(("a1", _, _, next)) => p = next,
                _ if l.tokens[p].t == "a1" => return false,
                _ => p += 1,
            }
        }
        !returns_value
    })
}

/// The method's own name in `ns::Class<T>::name(args)`; `None` for a name that has no class in it.
fn method_name(full: &str) -> Option<String> {
    let mut depth = 0i32;
    let mut cut = None;
    let mut end = full.len();
    let b = full.as_bytes();
    for i in 0..b.len() {
        match b[i] {
            b'<' => depth += 1,
            b'>' => depth -= 1,
            b'(' if depth == 0 && i > 0 => {
                end = i;
                break;
            }
            b':' if depth == 0 && b.get(i + 1) == Some(&b':') => cut = Some(i + 2),
            _ => {}
        }
    }
    let name = full.get(cut?..end)?;
    (!name.is_empty() && !name.starts_with("operator") && name.chars().all(|c| c.is_alphanumeric() || c == '_' || c == '~'))
        .then(|| name.to_string())
}

impl Binary {
    fn class_named(&self, name: &str) -> Option<&CppClass> {
        self.classes.iter().find(|c| c.name == name)
    }

    /// Whether `a1` of a virtual function of `class` is its object. A method that returns a class by value gets the
    /// address of the result as one more argument, and type names in the binary do not say what a method returns. In the
    /// Microsoft ABI that address comes after `this`, and AArch64 passes it in `x8`; elsewhere it comes first, so the
    /// code itself has to show that `a1` is not such a buffer.
    fn a1_is_this(&self, class: &CppClass, lines: &[PseudoLine]) -> bool {
        // Only Microsoft's RTTI gives a class a decorated name.
        !class.decorated.is_empty()
            || self.info.arch == Arch::Arm64
            || reads_a1_first(lines)
            || (matches!(self.info.arch, Arch::X86 | Arch::X86_64) && never_hands_a1_back(lines))
    }

    /// Variables of a function that hold a pointer to an object of a known class: `a1` of a virtual function, and
    /// whatever gets the address of a class's table stored at its start (constructors, inlined ones too).
    fn class_vars(&self, f_addr: u64, lines: &[PseudoLine]) -> BTreeMap<String, String> {
        let mut writes: HashMap<&str, usize> = HashMap::new();
        for l in lines {
            if l.tokens.get(1).is_some_and(|t| t.t.starts_with(" = ")) && l.tokens[0].k == TokenKind::Register {
                *writes.entry(l.tokens[0].t.as_str()).or_default() += 1;
            }
        }
        let steady = |v: &str| writes.get(v).copied().unwrap_or(0) <= usize::from(!v.starts_with('a'));
        let mut best: BTreeMap<String, &CppClass> = BTreeMap::new();
        let mut note = |v: &str, c: usize| {
            let c = &self.classes[c];
            // A constructor stores the tables of its bases first, a destructor last: the most derived one is the object's.
            best.entry(v.to_string())
                .and_modify(|b| {
                    if c.bases.len() > b.bases.len() {
                        *b = c;
                    }
                })
                .or_insert(c);
        };
        let has_a1 = lines.first().is_some_and(|l| l.tokens.iter().any(|t| t.k == TokenKind::Register && t.t == "a1"));
        if let Some((class, 0)) = self.class_methods.get(&f_addr) {
            if has_a1 && steady("a1") && self.a1_is_this(&self.classes[*class], lines) {
                note("a1", *class);
            }
        }
        for l in lines {
            let Some((var, 0, size, next)) = access(&l.tokens, 0) else { continue };
            if size != self.ptr_size() || !is(l.tokens.get(next), " = ") || !steady(var) {
                continue;
            }
            let [value, end] = &l.tokens[next + 1..] else { continue };
            if value.k != TokenKind::Number || end.t != ";" {
                continue;
            }
            if let Some((class, 0)) = parse_c_number(&value.t).and_then(|v| self.vtable_at.get(&(v as u64))) {
                note(var, *class);
            }
        }
        best.into_iter().map(|(v, c)| (v, format!("{} *", c.name))).collect()
    }

    /// The layout of a class: what its virtual functions, its constructors and those of its first base read and write
    /// through a pointer to it.
    fn class_layout(&self, name: &str, chain: u8) -> Option<Arc<StructDef>> {
        if let Some(s) = self.class_layouts.lock().ok()?.get(name) {
            return Some(s.clone());
        }
        let c = self.class_named(name)?;
        let ptr = self.ptr_size();
        let mut seen: BTreeMap<(u64, u64), usize> = BTreeMap::new();
        let primary = || c.vtables.iter().filter(|t| t.offset == 0);
        let mut functions: Vec<u64> = primary().flat_map(|t| t.methods.iter().copied()).collect();
        functions.sort_unstable();
        functions.dedup();
        functions.truncate(MAX_METHODS);
        let methods = functions.len();
        functions.extend(primary().flat_map(|t| self.xref_functions(t.address)).take(MAX_CONSTRUCTORS));
        let want = format!("{name} *");
        // The short ones first: they are most of what tells the fields, and a few huge functions would take seconds.
        let a = self.analysis.as_ref()?;
        let mut order: Vec<(usize, usize, u64, usize)> = functions
            .iter()
            .enumerate()
            .filter_map(|(k, f)| a.by_start.get(f).map(|&index| (a.functions[index].instructions, k, *f, index)))
            .collect();
        order.sort_unstable();
        let mut budget = MAX_LAYOUT_INSTRUCTIONS;
        for (size, k, f, index) in order {
            if size > budget {
                break;
            }
            budget -= size;
            let Some(mut lines) = self.ssa_c(index, "") else { continue };
            crate::pseudo_structs::split_for_types(&mut lines);
            let vars = self.class_vars(f, &lines);
            // A virtual function inherited from a base has `a1` typed as the base: it is this class's object too.
            let inherited = k < methods && self.a1_is_this(c, &lines);
            let mine = |v: &str| vars.get(v).is_some_and(|t| *t == want) || (inherited && v == "a1");
            for l in &lines {
                for p in 0..l.tokens.len() {
                    if let Some((v, off, size, _)) = access(&l.tokens, p) {
                        if mine(v) {
                            *seen.entry((off, size)).or_default() += 1;
                        }
                    }
                }
            }
        }
        // Most used first; what overlaps a field already placed stays a plain memory access.
        let mut order: Vec<((u64, u64), usize)> =
            seen.into_iter().filter(|((off, size), _)| *off >= ptr || (*off, *size) == (0, ptr)).collect();
        order.sort_by_key(|((off, size), n)| (std::cmp::Reverse(*n), *off, std::cmp::Reverse(*size)));
        let mut fields: Vec<Field> = Vec::new();
        let field = |off: u64, size: u64| Field {
            name: if off == 0 { "vftable".into() } else { format!("field_{off:X}") },
            ty: format!("uint{}_t", size * 8),
            offset: off,
            elem_size: size,
            count: 1,
            nested: None,
            pointer: false,
        };
        let mut place = |f: Field| {
            if fields.iter().all(|x| f.offset + f.elem_size <= x.offset || x.offset + x.elem_size <= f.offset) {
                fields.push(f);
            }
        };
        place(field(0, ptr));
        if chain > 0 {
            if let Some(b) = c.bases.first().and_then(|b| self.class_layout(b, chain - 1)) {
                b.fields.iter().for_each(|f| place(f.clone()));
            }
        }
        for ((off, size), _) in order {
            place(field(off, size));
        }
        fields.sort_by_key(|f| f.offset);
        // The size of the object is not known, so nothing steps over whole objects.
        let def = Arc::new(StructDef { name: name.to_string(), size: 0, align: ptr, fields });
        if chain == MAX_CHAIN {
            self.class_layouts.lock().ok()?.insert(name.to_string(), def.clone());
        }
        Some(def)
    }

    /// The recovered layout of a class: its fields as far as the code shows them.
    pub fn class_fields(&self, name: &str) -> Vec<Field> {
        self.class_layout(name, MAX_CHAIN).map(|s| s.fields.clone()).unwrap_or_default()
    }

    /// Adds what the classes tell about a function to the types in `user`, writes virtual calls by method name, and
    /// returns the layouts of the classes those types name.
    pub(crate) fn class_view(&self, f_addr: u64, lines: &mut [PseudoLine], user: &mut BTreeMap<String, String>) -> TypeLibrary {
        let mut lib = TypeLibrary::default();
        if self.classes.is_empty() {
            return lib;
        }
        crate::pseudo_structs::split_for_types(lines);
        for (v, ty) in self.class_vars(f_addr, lines) {
            user.entry(v).or_insert(ty);
        }
        for ty in user.values() {
            let name = ty.trim_end_matches('*').trim();
            if let Some(def) = self.class_layout(name, MAX_CHAIN) {
                lib.structs.insert(name.to_string(), (*def).clone());
            }
        }
        if lib.structs.is_empty() {
            return lib;
        }
        let view = TypeView { classes: Some(&lib), ..self.type_view() };
        let types = crate::pseudo_structs::resolved_var_types(lines, &view, user);
        for l in lines.iter_mut() {
            while let Some((at, end, slot)) = virtual_call(&l.tokens, self.ptr_size(), &types) {
                let object = l.tokens[at + 6].clone();
                let class = self.class_named(types[&object.t].trim_end_matches('*').trim());
                let method = class
                    .and_then(|c| c.vtables.iter().find(|t| t.offset == 0))
                    .and_then(|t| t.methods.get(slot))
                    .and_then(|m| self.name_at(*m))
                    .and_then(|n| method_name(&n))
                    .unwrap_or_else(|| format!("vfunc_{slot}"));
                let call = [
                    object,
                    Token { t: "->".into(), k: TokenKind::Punct },
                    Token { t: method, k: TokenKind::Symbol },
                    Token { t: "(".into(), k: TokenKind::Punct },
                ];
                l.tokens.splice(at..end, call);
            }
        }
        lib
    }

    /// Writes the addresses a function's code refers to by name: `0x3d08` becomes `&Book::vftable`, the address of a
    /// string its text. Only numbers that the listing records as a reference from this function.
    pub(crate) fn name_addresses(&self, f_addr: u64, lines: &mut [PseudoLine]) {
        let Some(a) = &self.analysis else { return };
        let relative = matches!(self.info.arch, Arch::X86_64 | Arch::Arm64);
        for l in lines.iter_mut() {
            for k in 1..l.tokens.len() {
                if l.tokens[k].k != TokenKind::Number {
                    continue;
                }
                let Some(v) = parse_c_number(l.tokens[k].t.trim_end_matches("LL")).filter(|v| *v > 0) else { continue };
                let v = v as u64;
                let here =
                    a.xrefs.get(&v).is_some_and(|r| r.iter().any(|r| a.function_containing(r.from).is_some_and(|f| f.address == f_addr)));
                if !here {
                    continue;
                }
                let alone = |t: Option<&Token>, ends: &[&str]| t.is_some_and(|t| t.k == TokenKind::Punct && ends.contains(&t.t.trim()));
                let whole = (alone(l.tokens.get(k - 1), &["=", ",", "("]) || l.tokens[k - 1].t.ends_with('('))
                    && l.tokens.get(k + 1).is_some_and(|t| t.t.starts_with([',', ')', ';']));
                // A sum with an index may start at an address; a factor or a mask is a number that happens to look like one.
                let sum = |t: Option<&Token>| t.is_some_and(|t| t.t.contains(" + "));
                if !whole && !sum(l.tokens.get(k - 1)) && !sum(l.tokens.get(k + 1)) {
                    continue;
                }
                let text = self.string_text(v).filter(|_| whole);
                let token = match text {
                    Some(t) => Token { t, k: TokenKind::Address },
                    None => {
                        let Some(n) = self.name_at(v).filter(|n| !n.starts_with("loc_")) else { continue };
                        // Where addresses are built like any other constant (`lui` + `addi`), only a name that is not
                        // made up from the address counts.
                        if !relative && n.ends_with(&format!("_{v:X}")) {
                            continue;
                        }
                        let is_code = a.by_start.contains_key(&v);
                        let cast = if whole { "" } else { "(uintptr_t)" };
                        Token { t: format!("{cast}{}{n}", if is_code { "" } else { "&" }), k: TokenKind::Symbol }
                    }
                };
                l.tokens[k] = token;
            }
        }
    }
}

/// `(**(uint64_t *)(*(uint64_t *)(obj) + n))(obj, ` for an `obj` of a known class: where it starts, where the
/// remaining arguments start, and the slot.
fn virtual_call(toks: &[Token], ptr: u64, types: &HashMap<String, String>) -> Option<(usize, usize, usize)> {
    (0..toks.len()).find_map(|at| {
        if !(is(toks.get(at), "(") && is(toks.get(at + 1), "*") && access_size(toks.get(at + 2)?)? == ptr && is(toks.get(at + 3), "(")) {
            return None;
        }
        let (var, 0, size, mut p) = access(toks, at + 4)? else { return None };
        if size != ptr || !types.contains_key(var) {
            return None;
        }
        let mut off = 0;
        if is(toks.get(p), " + ") {
            off = u64::try_from(parse_c_number(&toks.get(p + 1)?.t)?).ok()?;
            p += 2;
        }
        // `))(obj` and then `, ` or `)`
        if !(is(toks.get(p), ")") && is(toks.get(p + 1), ")") && is(toks.get(p + 2), "(") && is(toks.get(p + 3), var)) || off % ptr != 0 {
            return None;
        }
        let end = match toks.get(p + 4) {
            Some(t) if t.t == ", " => p + 5,
            Some(t) if t.t == ")" => p + 4,
            _ => return None,
        };
        Some((at, end, (off / ptr) as usize))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `sig { body }` as tokens: words that start with `a` or `v` are variables, digits numbers.
    fn lines(body: &[&str]) -> Vec<PseudoLine> {
        std::iter::once("f ( a1 )")
            .chain(body.iter().copied())
            .map(|text| {
                let tokens = text
                    .split(' ')
                    .map(|w| {
                        let k = match w {
                            "*(uint64_t_*)" => TokenKind::Keyword,
                            "return" => TokenKind::Keyword,
                            "a1" | "a2" | "v1" => TokenKind::Register,
                            _ if w.starts_with(|c: char| c.is_ascii_digit()) => TokenKind::Number,
                            _ => TokenKind::Punct,
                        };
                        let t = match w {
                            "=" => " = ".into(),
                            "+" => " + ".into(),
                            _ => w.replace("_*", " *"),
                        };
                        Token { t, k }
                    })
                    .collect();
                PseudoLine { address: None, indent: 0, tokens }
            })
            .collect()
    }

    #[test]
    fn a_returned_object_is_not_taken_for_this() {
        // `std::string Book::name()`: fills the buffer `a1` from `this` in `a2`, hands the buffer back.
        let sret = lines(&["*(uint64_t_*) ( a1 ) = *(uint64_t_*) ( a2 + 8 ) ;", "v1 = *(uint64_t_*) ( a1 ) ;", "return a1 ;"]);
        assert!(!reads_a1_first(&sret) && !never_hands_a1_back(&sret));
        // Built by a constructor that gets the buffer: what is read later was written there.
        let built = lines(&["ctor ( a1 , a2 ) ;", "v1 = *(uint64_t_*) ( a1 + 8 ) ;", "return v1 ;"]);
        assert!(!reads_a1_first(&built) && !never_hands_a1_back(&built));
        // A getter and a setter.
        assert!(reads_a1_first(&lines(&["return *(uint64_t_*) ( a1 + 8 ) ;"])));
        assert!(never_hands_a1_back(&lines(&["*(uint64_t_*) ( a1 + 8 ) = a2 ;", "return ;"])));
        assert!(never_hands_a1_back(&lines(&["return 0 ;"])));
    }

    #[test]
    fn method_names() {
        assert_eq!(method_name("Book::price(int)").as_deref(), Some("price"));
        assert_eq!(method_name("ns::Box<a::b>::~Box").as_deref(), Some("~Box"));
        assert_eq!(method_name("__cxa_pure_virtual"), None);
        assert_eq!(method_name("Book::operator()(int)"), None);
    }
}
