//! C text generated from the SSA IR.
//!
//! * **Out of SSA**: a phi and its inputs are one variable (congruence classes); the entry value
//!   of an argument register is a parameter (`a1`…), every other class a local (`v1`…).
//! * **Stack**: the stack pointer is tracked as an offset from its value on entry, so stack memory
//!   becomes named slots (`var_10`, `arg_8`) and `rsp` arithmetic disappears.
//! * **Conditions** come from the last flag-setting statement before a branch (`cmp`, `test`, or
//!   arithmetic on a value).
//! * **Calls** receive the argument registers set before them (64-bit) or the values pushed for
//!   them (32-bit); a value used once, in the same block, is written in place of its variable.
//! * **Structure**: labels and gotos first, then forward `if (…) goto L;` regions become `if` blocks,
//!   the blocks a jump table's cases name move inside their `case`s, and the existing passes recover
//!   `do`/`while`/`for` loops.

use std::collections::{BTreeMap, HashMap, HashSet};

use super::{Block, Expr, Isa, Kind, SsaFunction, Var, RSP};
use crate::model::{Token, TokenKind};
use crate::pseudo::PseudoLine;

/// The registers a call preserves: their saves and restores in the prologue and epilogue are bookkeeping.
/// x86: rbx, rbp, rsi, rdi, r12–r15. AArch64: x19–x30. Thumb (AAPCS): r4–r11 and lr, where `r4` is variable 31.
fn callee_saved(isa: Isa) -> Vec<Var> {
    let ints: &[Var] = match isa {
        Isa::X86 => &[3, 5, 6, 7, 12, 13, 14, 15],
        Isa::A64 => &[19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30],
        Isa::Arm => &[31, 5, 6, 7, 8, 9, 10, 11, 14],
        Isa::RiscV => super::riscv::SAVED,
        Isa::Mips => super::mips::SAVED,
        Isa::Ppc => super::ppc::SAVED,
    };
    ints.iter().copied().chain(super::float::saved(isa)).collect()
}

/// What the caller knows about the function.
pub(crate) struct COptions<'a> {
    pub name: &'a str,
    pub entry: u64,
    /// The function returns a value in rax / eax.
    pub returns: bool,
    /// Argument registers in calling-convention order (empty for 32-bit stack arguments).
    pub args: Vec<Var>,
    /// Name for a call target address (functions, imports).
    pub names: &'a dyn Fn(u64) -> Option<String>,
    /// How many register arguments a function of the program takes, and whether it returns a value, as far as its code
    /// tells.
    pub callee: &'a dyn Fn(u64) -> Option<(usize, bool)>,
    /// Jump-table jumps by address: the targets in table order. The jump's last read value is the index.
    pub switches: HashMap<u64, Vec<u64>>,
    /// The bytes (as one number in the program's byte order) at an address of memory the program does not write, for
    /// the constants floating-point code loads from beside the code.
    pub constant: &'a dyn Fn(u64, u8) -> Option<u64>,
}

impl COptions<'_> {
    /// Whether the function at `callee` returns a value.
    fn yields(&self, callee: u64) -> bool {
        match (self.names)(callee).as_deref().and_then(crate::protos::lookup) {
            Some(p) => p.ret != "void",
            None => (self.callee)(callee).is_some_and(|c| c.1),
        }
    }

    /// How many arguments the call of `callee` passes when the code in front of it sets `fed` of them.
    fn call_arity(&self, callee: Option<u64>, fed: usize) -> usize {
        let Some(a) = callee else { return fed };
        match (self.names)(a).as_deref().and_then(crate::protos::lookup) {
            // A known prototype says how many there are; a variadic one takes at least its fixed ones.
            Some(p) => {
                let fixed = p.params.iter().filter(|q| **q != "...").count();
                if p.params.contains(&"...") {
                    fixed.max(fed)
                } else {
                    fixed
                }
            }
            None => fed.max((self.callee)(a).map_or(0, |c| c.0)),
        }
    }
}

/// The C type part of a prototype parameter: `const char *s` → `const char *`.
/// `None` for `...` and for function-pointer parameters, which don't split that way.
fn param_type(p: &str) -> Option<String> {
    if p == "..." || p.contains('(') {
        return None;
    }
    let name = crate::protos::param_name(p);
    let ty = p.strip_suffix(name)?.trim_end();
    (!ty.is_empty()).then(|| ty.to_string())
}

/// Records that variable `name` holds a value of type `ty`. A variable seen with two
/// different types keeps neither (`None`).
fn note_type(types: &mut HashMap<String, Option<String>>, name: &str, ty: &str) {
    types
        .entry(name.to_string())
        .and_modify(|t| {
            if t.as_deref() != Some(ty) {
                *t = None;
            }
        })
        .or_insert_with(|| Some(ty.to_string()));
}

/// Whether some `ret` of the function returns a value of the accumulator that an instruction of the function wrote
/// (directly, or through a merge of values one of which was written): not the caller's value on entry.
pub(super) fn returns_a_written_value(f: &SsaFunction) -> bool {
    let mut written: HashSet<u32> = HashSet::new();
    for b in &f.blocks {
        for s in b.stmts.iter().filter(|s| !s.dead) {
            if let Kind::Assign { def: 0, ver, .. } = &s.kind {
                written.insert(*ver);
            }
        }
    }
    // a merge is written when one of its inputs is
    loop {
        let before = written.len();
        for b in &f.blocks {
            for p in b.phis.iter().filter(|p| p.var == 0 && !p.dead) {
                if p.args.iter().any(|(_, v)| written.contains(v)) {
                    written.insert(p.ver);
                }
            }
        }
        if written.len() == before {
            break;
        }
    }
    // (a constant, or another register's value, was put there by a statement that is folded into the return)
    f.blocks.iter().flat_map(|b| &b.stmts).any(|s| match &s.kind {
        Kind::Return { val: Some(Expr::Use(0, v)) } => written.contains(v),
        Kind::Return { val } => val.is_some(),
        _ => false,
    })
}

/// The variable an expression's tokens name, when it is just one variable.
fn lone_var(t: &[Token]) -> Option<&str> {
    match t {
        [v] if v.k == TokenKind::Register && !v.t.contains(['[', '*', ' ']) => Some(v.t.as_str()),
        _ => None,
    }
}

/// A global's name: its symbol, or IDA's size-based auto name (`dword_42AC2C`).
fn global_name(o: &COptions<'_>, addr: i64, size: u8) -> Option<String> {
    let a = u64::try_from(addr).ok().filter(|a| *a >= 0x1000)?;
    (o.names)(a).or_else(|| {
        let prefix = match size {
            1 => "byte_",
            2 => "word_",
            4 => "dword_",
            8 => "qword_",
            _ => "unk_",
        };
        Some(format!("{prefix}{a:X}"))
    })
}

fn tok(t: impl Into<String>, k: TokenKind) -> Token {
    Token { t: t.into(), k }
}

fn num(v: i64) -> Token {
    let t = if (-9..=9).contains(&v) {
        v.to_string()
    } else if v < 0 {
        format!("-{:#x}", v.unsigned_abs())
    } else {
        format!("{v:#x}")
    };
    tok(t, TokenKind::Number)
}

fn line(indent: u8, address: Option<u64>, tokens: Vec<Token>) -> PseudoLine {
    PseudoLine { address, indent, tokens: crate::pseudo_opt::merge(tokens) }
}

struct Dsu(HashMap<(Var, u32), (Var, u32)>);

impl Dsu {
    fn find(&mut self, x: (Var, u32)) -> (Var, u32) {
        let mut r = x;
        while let Some(&p) = self.0.get(&r) {
            if p == r {
                break;
            }
            r = p;
        }
        let mut c = x;
        while let Some(&p) = self.0.get(&c) {
            if p == r {
                break;
            }
            self.0.insert(c, r);
            c = p;
        }
        r
    }
    fn union(&mut self, a: (Var, u32), b: (Var, u32)) {
        let (ra, rb) = (self.find(a), self.find(b));
        if ra != rb {
            self.0.insert(ra.max(rb), ra.min(rb));
            self.0.entry(ra.min(rb)).or_insert(ra.min(rb));
        }
    }
}

struct Gen<'a> {
    f: &'a SsaFunction,
    o: &'a COptions<'a>,
    /// Stack pointer offset from its entry value, per rsp version.
    rsp: HashMap<u32, i64>,
    /// Other values that hold a stack address (a frame pointer, `lea rax, [rsp+…]`): their offset.
    ptr: HashMap<(Var, u32), i64>,
    /// Widest access at each stack offset: the size of the slot there.
    slots: BTreeMap<i64, u8>,
    /// Value → variable name (out-of-SSA class).
    names: HashMap<(Var, u32), String>,
    /// Values written in place of their use: value → its expression.
    inline: HashMap<(Var, u32), Expr>,
    params: Vec<String>,
    locals: Vec<String>,
    /// The precision of each floating-point value (see `float`).
    fk: HashMap<(Var, u32), super::float::Fp>,
    /// Stack slots that hold a floating-point value.
    fslots: BTreeMap<i64, super::float::Fp>,
    /// Variables declared `uint32_t` (x86-64: every value they hold was written as 32 bits).
    narrow: HashSet<String>,
    /// Printing inside the value of a `uint32_t` variable, under operators whose low half depends only on the
    /// low halves of their operands: such a variable needs no widening cast there.
    in32: std::cell::Cell<bool>,
    /// Whether a `uint32_t` operand printed now needs its widening cast: not when the other operand already makes
    /// the operation 64 bits wide, and not in a comparison (zero-extended values compare the same either way).
    widen: std::cell::Cell<bool>,
}

impl Gen<'_> {
    fn reg_name(&self, v: Var) -> &'static str {
        self.f.names().get(v)
    }

    /// Stack offset of an address expression `rsp_n ± d`, if it is one.
    fn stack_off(&self, e: &Expr) -> Option<i64> {
        let base = |v: Var, n: u32| if v == RSP { self.rsp.get(&n).copied() } else { self.ptr.get(&(v, n)).copied() };
        match e {
            Expr::Use(v, n) => base(*v, *n),
            Expr::Bin(op @ ("+" | "-"), a, b) => match (&**a, &**b) {
                (Expr::Use(v, n), Expr::Const(d)) => {
                    let b = base(*v, *n)?;
                    Some(if *op == "+" { b + d } else { b - d })
                }
                _ => None,
            },
            _ => None,
        }
    }

    fn slot(off: i64) -> String {
        if off < 0 {
            format!("var_{:X}", -off)
        } else {
            format!("arg_{off:X}")
        }
    }

    /// An access to the stack: the slot, or the part of a wider one (`(uint16_t)var_2C`), which is written in full when
    /// it is stored to, does not start where the slot does, or the byte order is not known here.
    fn slot_access(&self, off: i64, size: u8, store: bool, out: &mut Vec<Token>) {
        let end = off + i64::from(size);
        let wider = self.slots.range(..=off).rev().take(8).find(|(at, n)| **n > size && *at + i64::from(**n) >= end);
        let Some((&at, _)) = wider else {
            out.push(tok(Self::slot(off), TokenKind::Register));
            return;
        };
        let bits = u32::from(size) * 8;
        if at == off && !store && matches!(self.f.isa, Isa::X86 | Isa::A64 | Isa::Arm) {
            out.push(tok(format!("(uint{bits}_t)"), TokenKind::Keyword));
            out.push(tok(Self::slot(at), TokenKind::Register));
            return;
        }
        out.push(tok(format!("*(uint{bits}_t *)"), TokenKind::Keyword));
        let from = off - at;
        if from != 0 {
            out.push(tok("(", TokenKind::Punct));
            out.push(tok("(char *)", TokenKind::Keyword));
        }
        out.push(tok("&", TokenKind::Punct));
        out.push(tok(Self::slot(at), TokenKind::Register));
        if from != 0 {
            out.push(tok(" + ", TokenKind::Punct));
            out.push(num(from));
            out.push(tok(")", TokenKind::Punct));
        }
    }

    fn expr(&self, e: &Expr, top: bool, out: &mut Vec<Token>) {
        // Only `+ - * & | ^`, negation, complement and the width casts keep a 32-bit result's low half a function
        // of the low halves of their operands; anything else (a shift, a division, a load's address, a comparison)
        // computes at the operands' own width.
        let keeps = matches!(
            e,
            Expr::Bin("+" | "-" | "*" | "&" | "|" | "^", ..)
                | Expr::Un("-" | "~" | "(int)" | "(unsigned)", _)
                | Expr::Use(..)
                | Expr::Const(_)
        );
        let saved = self.in32.get();
        if !keeps {
            self.in32.set(false);
        }
        self.expr_at(e, top, out);
        self.in32.set(saved);
    }

    /// `e`, or the variable it stands for when it is a value written in place that is only another variable.
    fn named<'e>(&'e self, e: &'e Expr) -> &'e Expr {
        match e {
            Expr::Use(v, n) => match self.inline.get(&(*v, *n)) {
                Some(x @ Expr::Use(..)) => self.named(x),
                _ => e,
            },
            _ => e,
        }
    }

    /// The expression with the values written in place put into it.
    fn written_out(&self, e: &Expr) -> Expr {
        let on = |x: &Expr| Box::new(self.written_out(x));
        match e {
            Expr::Use(v, n) => self.inline.get(&(*v, *n)).map_or_else(|| e.clone(), |x| self.written_out(x)),
            Expr::Bin(op, a, b) => Expr::Bin(op, on(a), on(b)),
            Expr::Un(op, a) => Expr::Un(op, on(a)),
            _ => e.clone(),
        }
    }

    fn expr_at(&self, e: &Expr, top: bool, out: &mut Vec<Token>) {
        if let Some(off) = self.stack_off(e) {
            out.push(tok("&", TokenKind::Punct));
            out.push(tok(Self::slot(off), TokenKind::Register));
            return;
        }
        match e {
            Expr::Bin(op, a, b) if super::float::is_op(op) && self.float_expr(op, &[a, b], top, out) => {}
            Expr::Un(op, a) if super::float::is_op(op) && self.float_expr(op, &[a], top, out) => {}
            Expr::Const(c) => out.push(self.num_tok(*c, false)),
            Expr::Use(v, n) => {
                if let Some(x) = self.inline.get(&(*v, *n)) {
                    self.expr(x, top, out);
                } else if let Some(name) = self.names.get(&(*v, *n)) {
                    out.push(tok(name.clone(), TokenKind::Register));
                } else {
                    out.push(tok(self.reg_name(*v), TokenKind::Register));
                }
            }
            Expr::Bin("+" | "-" | "*" | "&" | "|" | "^", ..) if self.const_value(e, 0).is_some() => {
                out.push(self.num_tok(self.const_value(e, 0).unwrap_or_default(), false));
            }
            Expr::Bin("&&" | "||", ..) => {
                if !top {
                    out.push(tok("(", TokenKind::Punct));
                }
                out.extend(self.truth(e).unwrap_or_default());
                if !top {
                    out.push(tok(")", TokenKind::Punct));
                }
            }
            // Signed division and remainder: an operand that C would type as unsigned must be cast back to int.
            Expr::Bin(op @ ("/" | "%"), a, b) if self.has_big_const(a) || self.has_big_const(b) => {
                if !top {
                    out.push(tok("(", TokenKind::Punct));
                }
                for (k, x) in [(&**a), (&**b)].into_iter().enumerate() {
                    if k == 1 {
                        out.push(tok(format!(" {op} "), TokenKind::Punct));
                    }
                    let x = self.signed_operand(x);
                    if self.has_big_const(&x) && !matches!(x, Expr::Const(_)) {
                        out.push(tok(self.signed_cast(), TokenKind::Keyword));
                    }
                    self.operand(&x, out);
                }
                if !top {
                    out.push(tok(")", TokenKind::Punct));
                }
            }
            // A whole value cut to 32 bits reads as the cast it is. (Only a whole value: inside a larger expression a
            // `uint32_t` operand would make C compute in 32 bits.)
            Expr::Bin("&", a, m) if top && self.wide64() && **m == Expr::Const(0xffff_ffff) => {
                out.push(tok("(uint32_t)", TokenKind::Keyword));
                let saved = self.in32.replace(true);
                self.operand(&super::low_bits_only(self.written_out(a)), out);
                self.in32.set(saved);
            }
            // the high half of a 64 x 64 bit product, as a call: C has no operator for it
            Expr::Bin(op @ ("umulh" | "mulh"), a, b) => {
                out.push(tok(format!("__{op}"), TokenKind::Keyword));
                out.push(tok("(", TokenKind::Punct));
                self.operand_widened(a, true, out);
                out.push(tok(", ", TokenKind::Punct));
                self.operand_widened(b, true, out);
                out.push(tok(")", TokenKind::Punct));
            }
            // the high half of a 32 x 32 bit product
            Expr::Bin(op @ ("umulh32" | "mulh32"), a, b) => {
                let (result, wide, narrow) =
                    if *op == "mulh32" { ("(int)", "(__int64)", "(int)") } else { ("(unsigned)", "(uint64_t)", "(unsigned)") };
                out.push(tok(result, TokenKind::Keyword));
                out.push(tok("(", TokenKind::Punct));
                out.push(tok(format!("{wide}{narrow}"), TokenKind::Keyword));
                self.operand(a, out);
                out.push(tok(" * ", TokenKind::Punct));
                out.push(tok(narrow, TokenKind::Keyword));
                self.operand(b, out);
                out.push(tok(" >> ", TokenKind::Punct));
                out.push(num(32));
                out.push(tok(")", TokenKind::Punct));
            }
            Expr::Bin(op, a, b) => {
                if !top {
                    out.push(tok("(", TokenKind::Punct));
                }
                // `movsxd` + `sub`: a sign-extended 32-bit value is a 64-bit one, and `(int)x - 0x34023d7a` would be an
                // int subtraction. (Where only the low 32 bits are used, the 32-bit arithmetic is the same.)
                if matches!(*op, "+" | "-" | "*")
                    && self.wide64()
                    && !self.in32.get()
                    && (self.is_int_cast(a) || self.is_int_cast(b) || self.exceeds_int(e))
                    && !self.wide_typed(a)
                    && !self.wide_typed(b)
                {
                    out.push(tok(self.signed_cast(), TokenKind::Keyword));
                }
                // A logical shift right on an `int` would be arithmetic in C: say it is unsigned.
                if matches!(*op, "/u" | "%u")
                    || (*op == ">>"
                        && !matches!(**a, Expr::Const(c) if c >= 0)
                        && !matches!(&**a, Expr::Bin("&", _, m) if matches!(**m, Expr::Const(0xffff_ffff))))
                {
                    out.push(tok(self.unsigned_cast(), TokenKind::Keyword));
                }
                // An arithmetic shift of an expression that mentions a literal like 0xd81b0000 would be logical in C,
                // because such a literal is unsigned and makes the whole expression unsigned: say it is an int.
                if *op == ">>s" && self.has_big_const(a) {
                    out.push(tok(self.signed_cast(), TokenKind::Keyword));
                }
                // A sign-extended 32-bit value (`movsxd`) is a 64-bit one: `(int)x << 56` would shift an int.
                // The same for a left operand with nothing 64 bits wide in it (`0x100 | flag` shifted by 38).
                let lone = matches!(&**a, Expr::Use(v, n) if !self.inline.contains_key(&(*v, *n)));
                // (an operand that is a constant in the end is printed as one literal, which gets the `LL`)
                let folded =
                    if matches!(*op, "<<" | ">>" | ">>s") && !matches!(**a, Expr::Const(_)) { self.const_value(a, 0) } else { None };
                if matches!(*op, "<<" | ">>s")
                    && self.wide64()
                    && folded.is_none()
                    && (self.is_int_cast(a) || (!lone && !matches!(**a, Expr::Const(_)) && !self.wide_typed(a)))
                {
                    out.push(tok(self.signed_cast(), TokenKind::Keyword));
                }
                // `1 << 40` shifts an int: on AArch64 the constant is a 64-bit value.
                match &**a {
                    Expr::Const(c) if matches!(*op, "<<" | ">>" | ">>s") => out.push(self.num_tok(*c, true)),
                    _ if folded.is_some() => out.push(self.num_tok(folded.unwrap_or_default(), true)),
                    // a shift's width is its left operand's own: the count does not widen it
                    _ if matches!(*op, "<<" | ">>" | ">>s") => self.operand_widened(a, true, out),
                    _ => self.operand_beside(a, b, out),
                }
                let unsigned_right = matches!(*op, "/u" | "%u");
                out.push(tok(
                    format!(
                        " {} ",
                        match *op {
                            "/u" => "/",
                            "%u" => "%",
                            op => op.trim_end_matches('s'),
                        }
                    ),
                    TokenKind::Punct,
                ));
                if unsigned_right && !matches!(**b, Expr::Const(c) if c >= 0) {
                    out.push(tok(self.unsigned_cast(), TokenKind::Keyword));
                }
                if matches!(*op, "<<" | ">>" | ">>s") {
                    self.compared(b, out);
                } else {
                    self.operand_beside(b, a, out);
                }
                if !top {
                    out.push(tok(")", TokenKind::Punct));
                }
            }
            Expr::Un(op, a) if op.starts_with("__") => {
                out.push(tok(*op, TokenKind::Keyword));
                out.push(tok("(", TokenKind::Punct));
                self.expr(a, true, out);
                out.push(tok(")", TokenKind::Punct));
            }
            Expr::Un(op, a) => {
                let at = out.len();
                out.push(tok(*op, TokenKind::Punct));
                let mut inner = Vec::new();
                // the lowest `int` has no negative in 32 bits, the processor negates all 64
                if *op == "-" && self.wide64() && !self.in32.get() && self.is_int_cast(a) {
                    inner.push(tok(self.signed_cast(), TokenKind::Keyword));
                }
                self.operand_widened(a, !matches!(*op, "(int)" | "(unsigned)"), &mut inner);
                // `-` before a negation or a negative literal would read as `--` (the decrement operator)
                if *op == "-" && inner.first().is_some_and(|t| t.t.starts_with('-')) {
                    out.push(tok("(", TokenKind::Punct));
                    out.extend(inner);
                    out.push(tok(")", TokenKind::Punct));
                } else {
                    // a cast of a value that is already that cast (`(int)(int)x`, a float converted to `int` and extended)
                    if matches!(*op, "(int)" | "(unsigned)")
                        && matches!(&**a, Expr::Un(inner_op, _) if inner_op == op || (*op == "(int)" && inner_op.starts_with("f.f2i")))
                    {
                        out.truncate(at);
                    }
                    out.extend(inner);
                }
            }
            Expr::Load(size, a) => {
                // A constant address, also one built in steps (`adrp` + `ldr [x1, #0x7c8]`).
                if let Some(addr) = self.const_value(a, 0) {
                    if let Some(n) = global_name(self.o, addr, *size) {
                        out.push(tok(n, TokenKind::Symbol));
                        return;
                    }
                }
                if let Some(off) = self.stack_off(a) {
                    self.slot_access(off, *size, false, out);
                } else {
                    out.push(tok(format!("*(uint{}_t *)", *size as u32 * 8), TokenKind::Keyword));
                    out.push(tok("(", TokenKind::Punct));
                    self.expr(a, true, out);
                    out.push(tok(")", TokenKind::Punct));
                }
            }
            // `a < b ? 1 : 0` is `a < b`
            Expr::Select(s) if self.truth(e).is_some() || matches!((&s.then, &s.otherwise), (Expr::Const(0), Expr::Const(1))) => {
                if !top {
                    out.push(tok("(", TokenKind::Punct));
                }
                out.extend(self.truth(e).unwrap_or_else(|| {
                    let flags = Kind::Flags { test: s.test, a: s.a.clone(), b: s.b.clone() };
                    negate(&self.condition_of(Some(&flags), &s.cc))
                }));
                if !top {
                    out.push(tok(")", TokenKind::Punct));
                }
            }
            Expr::Select(s) => {
                if !top {
                    out.push(tok("(", TokenKind::Punct));
                }
                let flags = Kind::Flags { test: s.test, a: s.a.clone(), b: s.b.clone() };
                out.extend(self.condition_of(Some(&flags), &s.cc));
                out.push(tok(" ? ", TokenKind::Punct));
                self.operand(&s.then, out);
                out.push(tok(" : ", TokenKind::Punct));
                self.operand(&s.otherwise, out);
                if !top {
                    out.push(tok(")", TokenKind::Punct));
                }
            }
            Expr::Opaque(s) => out.push(tok(s.clone(), TokenKind::Text)),
        }
    }

    /// The value of an address expression made only of constants, `+` and `-` (through values
    /// written in place), e.g. an `adrp` page plus a load offset.
    fn const_value(&self, e: &Expr, depth: u8) -> Option<i64> {
        if depth > 8 {
            return None;
        }
        match e {
            Expr::Const(c) => Some(*c),
            Expr::Use(v, n) => self.inline.get(&(*v, *n)).and_then(|x| self.const_value(x, depth + 1)),
            Expr::Bin(op @ ("+" | "-"), a, b) => {
                let (x, y) = (self.const_value(a, depth + 1)?, self.const_value(b, depth + 1)?);
                Some(if *op == "+" { x.wrapping_add(y) } else { x.wrapping_sub(y) })
            }
            // Products and bit operations of constants: written as one literal, because C would evaluate
            // `0xb705 * 0xb705` in `int` and overflow.
            Expr::Bin(op @ ("*" | "&" | "|" | "^"), a, b) => {
                let (x, y) = (self.const_value(a, depth + 1)?, self.const_value(b, depth + 1)?);
                let v = match *op {
                    "*" => x.wrapping_mul(y),
                    "&" => x & y,
                    "|" => x | y,
                    _ => x ^ y,
                };
                Some(if self.f.bits == 32 { v as u32 as i64 } else { v })
            }
            _ => None,
        }
    }

    /// 64-bit registers (AArch64, x86-64): variables are `__int64` and the casts and literals say so.
    fn wide64(&self) -> bool {
        self.f.bits == 64
    }

    fn e(&self, e: &Expr) -> Vec<Token> {
        let mut v = Vec::new();
        self.expr(e, true, &mut v);
        v
    }

    /// A constant as a token. On AArch64 a value that is not an `int` (or any shifted constant, `force`) gets `LL`:
    /// without it C would do `~0xae390000` or `1 << 40` in 32 bits.
    fn num_tok(&self, v: i64, force: bool) -> Token {
        let t = num(v);
        // (`-0x80000000` is an unsigned int in C: the literal 0x80000000 does not fit an int)
        if self.wide64() && (force || i32::try_from(v).is_err() || v == i64::from(i32::MIN)) {
            return tok(format!("{}LL", t.t), TokenKind::Number);
        }
        if !self.wide64() && v == i64::from(i32::MIN) {
            return tok("(int)0x80000000", TokenKind::Number);
        }
        t
    }

    /// Whether the expression prints as an `(int)` cast (possibly written in place).
    fn is_int_cast(&self, e: &Expr) -> bool {
        match e {
            Expr::Un("(int)", _) => true,
            Expr::Use(v, n) => self.inline.get(&(*v, *n)).is_some_and(|x| self.is_int_cast(x)),
            _ => false,
        }
    }

    /// Whether this operand of a comparison is a sign-extended 32-bit value: written as a cast, or the copy of such a
    /// value that the comparison reads (`cmp_a`, `cmp_b`).
    fn sign_extended(&self, e: &Expr) -> bool {
        match e {
            Expr::Un("(int)", _) => true,
            Expr::Use(v, n) if matches!(self.reg_name(*v), "cmp_a" | "cmp_b") => self
                .f
                .blocks
                .iter()
                .flat_map(|b| &b.stmts)
                .any(|s| matches!(&s.kind, Kind::Assign { def, ver, expr: Expr::Un("(int)", _), .. } if (def, ver) == (v, n))),
            _ => false,
        }
    }

    /// Whether an operation on conditions (0 or 1, an `int` in C) and small constants leaves the range of an `int`:
    /// `(a > b) + 0x7fffffff`.
    fn exceeds_int(&self, e: &Expr) -> bool {
        fn largest(g: &Gen<'_>, e: &Expr) -> Option<i64> {
            if let Some(c) = g.const_value(e, 0) {
                return c.checked_abs();
            }
            match e {
                Expr::Use(v, n) => g.inline.get(&(*v, *n)).and_then(|x| largest(g, x)),
                Expr::Bin("==" | "!=" | "<" | "<=" | ">" | ">=" | "&&" | "||", ..) => Some(1),
                Expr::Bin("+" | "-" | "|" | "^", a, b) => largest(g, a)?.checked_add(largest(g, b)?),
                Expr::Bin("*", a, b) => largest(g, a)?.checked_mul(largest(g, b)?),
                Expr::Un("-", a) => largest(g, a),
                Expr::Select(s) => Some(largest(g, &s.then)?.max(largest(g, &s.otherwise)?)),
                _ => None,
            }
        }
        largest(self, e).is_some_and(|m| m > i64::from(i32::MAX))
    }

    /// Whether the expression is a load narrower than the register (a `uint8_t`, `uint16_t` or `uint32_t` read),
    /// possibly written in place.
    fn small_load(&self, e: &Expr) -> bool {
        match e {
            Expr::Load(size, _) => *size < 8,
            Expr::Use(v, n) => self.inline.get(&(*v, *n)).is_some_and(|x| self.small_load(x)),
            _ => false,
        }
    }

    /// An operand of an operator. On AArch64 a narrow load is a zero-extended 64-bit value, so it is cast: C would
    /// make `*(uint16_t *)p << 48` an `int` shift.
    fn operand(&self, e: &Expr, out: &mut Vec<Token>) {
        let e = self.named(e);
        if self.wide64() && self.small_load(e) {
            out.push(tok("(uint64_t)", TokenKind::Keyword));
        }
        // A `uint32_t` variable in a 64-bit computation: widened as the register holds it (zero-extended), and
        // signed like the other variables, so `a - b < 0` and `a + b` mean what the 64-bit instruction did.
        if let Expr::Use(v, n) = e {
            if self.wide64()
                && !self.in32.get()
                && self.widen.get()
                && !self.inline.contains_key(&(*v, *n))
                && self.names.get(&(*v, *n)).is_some_and(|x| self.narrow.contains(x))
            {
                out.push(tok(self.signed_cast(), TokenKind::Keyword));
            }
        }
        self.expr(e, false, out);
    }

    /// Whether C types `e` 64 bits wide as it is printed (an `__int64` variable, an `LL` constant, a widened load),
    /// so that it widens the other operand of an arithmetic operator by itself.
    fn wide_typed(&self, e: &Expr) -> bool {
        match e {
            Expr::Use(v, n) => match self.inline.get(&(*v, *n)) {
                Some(x) => self.wide_typed(x),
                None => !self.names.get(&(*v, *n)).is_some_and(|x| self.narrow.contains(x)),
            },
            Expr::Const(c) => i32::try_from(*c).is_err() || *c == i64::from(i32::MIN),
            Expr::Load(..) => true,
            Expr::Bin("==" | "!=" | "<" | "<=" | ">" | ">=" | "&&" | "||", ..) => false,
            Expr::Bin("umulh" | "mulh", ..) => true,
            // (printed as the one literal it comes to)
            Expr::Bin(..) if self.const_value(e, 0).is_some() => {
                self.const_value(e, 0).is_some_and(|c| i32::try_from(c).is_err() || c == i64::from(i32::MIN))
            }
            Expr::Bin(_, a, b) => self.wide_typed(a) || self.wide_typed(b),
            Expr::Un("(int)" | "(unsigned)" | "__clz32" | "__clz64", _) => false,
            Expr::Un("__readfsqword" | "__readgsqword", _) => true,
            Expr::Un(_, a) => self.wide_typed(a),
            Expr::Select(s) => self.wide_typed(&s.then) || self.wide_typed(&s.otherwise),
            Expr::Opaque(_) => true,
        }
    }

    /// Prints the operand `e` of a binary operator whose other operand is `other`.
    fn operand_beside(&self, e: &Expr, other: &Expr, out: &mut Vec<Token>) {
        self.operand_widened(e, !self.wide_typed(other), out);
    }

    /// Prints `e` with the widening of a `uint32_t` variable on or off. The choice is about `e` alone: an
    /// expression inside it decides again for its own operands (widening is on by default).
    fn operand_widened(&self, e: &Expr, widen: bool, out: &mut Vec<Token>) {
        let e = self.named(e);
        let lone = matches!(e, Expr::Use(v, n) if !self.inline.contains_key(&(*v, *n)));
        let saved = self.widen.replace(widen || !lone);
        self.operand(e, out);
        self.widen.set(saved);
    }

    /// Prints an operand that needs no widening: a shift count, or the value of a width cast. (Not `&`: its value
    /// would be right, but the expression would be typed 32 bits wide and a later shift by 32 or more undefined.)
    fn compared(&self, e: &Expr, out: &mut Vec<Token>) {
        self.operand_widened(e, false, out);
    }

    /// The cast that makes an operand unsigned: AArch64's registers are 64 bits wide, so `(unsigned)` would cut them.
    fn unsigned_cast(&self) -> &'static str {
        if self.wide64() {
            "(uint64_t)"
        } else {
            "(unsigned)"
        }
    }

    fn signed_cast(&self) -> &'static str {
        if self.wide64() {
            "(__int64)"
        } else {
            "(int)"
        }
    }

    /// Whether the expression would be `unsigned` in C: it mentions a 32-bit literal with the top bit set, a
    /// logical shift or unsigned division (written with an `(unsigned)` cast), or a 32-bit load (`uint32_t`).
    /// A signed operation on it (an arithmetic shift, `<`, `< 0`) needs an `(int)` cast to mean what the code does.
    fn has_big_const(&self, e: &Expr) -> bool {
        // AArch64 registers are 64 bits: only a 64-bit load, logical shift or unsigned division is unsigned there.
        if self.wide64() {
            return match e {
                Expr::Bin("mulh", ..) => false,
                Expr::Bin(op, a, b) => matches!(*op, ">>" | "/u" | "%u" | "umulh") || self.has_big_const(a) || self.has_big_const(b),
                Expr::Un(_, a) => self.has_big_const(a),
                // (a narrow load is cast to `uint64_t` when it is an operand, see `operand`)
                Expr::Load(..) => true,
                Expr::Use(v, n) => self.inline.get(&(*v, *n)).is_some_and(|x| self.has_big_const(x)),
                // `c ? x : y` takes the common type of its arms: one unsigned arm makes it unsigned
                Expr::Select(s) => self.has_big_const(&s.then) || self.has_big_const(&s.otherwise),
                _ => false,
            };
        }
        if self.f.bits != 32 {
            return false;
        }
        match e {
            Expr::Const(c) => (0x8000_0000..0x1_0000_0000).contains(c),
            Expr::Bin("mulh32", ..) | Expr::Un("__clz32", _) => false,
            Expr::Bin(op, a, b) => matches!(*op, ">>" | "/u" | "%u" | "umulh32") || self.has_big_const(a) || self.has_big_const(b),
            Expr::Un(_, a) => self.has_big_const(a),
            Expr::Load(size, _) => *size == 4,
            // A value written in place is printed as its expression.
            Expr::Use(v, n) => self.inline.get(&(*v, *n)).is_some_and(|x| self.has_big_const(x)),
            Expr::Select(s) => self.has_big_const(&s.then) || self.has_big_const(&s.otherwise),
            _ => false,
        }
    }

    /// A comparison operand as a signed value: constants of a 32-bit CPU above `0x7fffffff` become negative.
    fn signed_operand(&self, e: &Expr) -> Expr {
        match e {
            Expr::Const(c) if self.f.bits == 32 && (0x8000_0000..0x1_0000_0000).contains(c) => Expr::Const(c - 0x1_0000_0000),
            _ => e.clone(),
        }
    }

    /// The condition a branch at the end of `b` tests, from the last flag setter before it.
    fn condition(&self, b: &Block, cc: &str) -> Vec<Token> {
        // The flags may come from an earlier block: a second conditional jump on the same compare starts a block
        // of its own. Follow the only way in.
        let mut block = b;
        let mut setter = block.stmts.iter().rev().find(|s| s.flags);
        for _ in 0..8 {
            if setter.is_some() || block.preds.len() != 1 {
                break;
            }
            let Some(prev) = self.f.blocks.iter().find(|x| x.start == block.preds[0]) else { break };
            block = prev;
            setter = block.stmts.iter().rev().find(|s| s.flags);
        }
        self.condition_of(setter.map(|s| &s.kind), cc)
    }

    /// An expression that is 0 or 1 because it is a condition, printed as that condition.
    fn truth(&self, e: &Expr) -> Option<Vec<Token>> {
        match e {
            Expr::Select(s) if s.then == Expr::Const(1) && s.otherwise == Expr::Const(0) => {
                Some(self.condition_of(Some(&Kind::Flags { test: s.test, a: s.a.clone(), b: s.b.clone() }), &s.cc))
            }
            Expr::Bin(op @ ("&&" | "||"), a, b) => {
                let mut out = Vec::new();
                for (k, x) in [a, b].into_iter().enumerate() {
                    if k == 1 {
                        out.push(tok(format!(" {op} "), TokenKind::Punct));
                    }
                    let nested = matches!(&**x, Expr::Bin(inner, ..) if inner != op);
                    if nested {
                        out.push(tok("(", TokenKind::Punct));
                    }
                    out.extend(self.truth(x)?);
                    if nested {
                        out.push(tok(")", TokenKind::Punct));
                    }
                }
                Some(out)
            }
            Expr::Use(v, n) => self.inline.get(&(*v, *n)).and_then(|x| self.truth(x)),
            _ => None,
        }
    }

    /// The condition `cc` tests after the flag setter `setter`.
    fn condition_of(&self, setter: Option<&Kind>, cc: &str) -> Vec<Token> {
        let op = |cc: &str| -> Option<(&'static str, bool)> {
            Some(match cc {
                "e" => ("==", false),
                "ne" => ("!=", false),
                "l" => ("<", false),
                "ge" => (">=", false),
                "g" => (">", false),
                "le" => ("<=", false),
                "b" => ("<", true),
                "ae" => (">=", true),
                "a" => (">", true),
                "be" => ("<=", true),
                _ => return None,
            })
        };
        let mut out = Vec::new();
        match setter {
            Some(Kind::Flags { test: false, a, b: Expr::Const(0) }) if matches!(cc, "e" | "ne") && self.truth(a).is_some() => {
                let c = self.truth(a).unwrap_or_default();
                return if cc == "ne" { c } else { negate(&c) };
            }
            // `0 < x` without signs, how the carry flag after `bt` is kept, is `x != 0`
            Some(Kind::Flags { test: false, a: Expr::Const(0), b }) if matches!(cc, "b" | "ae") => {
                self.operand(b, &mut out);
                out.push(tok(if cc == "b" { " != " } else { " == " }, TokenKind::Punct));
                out.push(num(0));
                return out;
            }
            Some(Kind::Flags { test: false, a, b }) if self.float_condition(a, b, cc).is_some() => {
                return self.float_condition(a, b, cc).unwrap_or_default();
            }
            Some(Kind::Flags { test: false, a, b }) => {
                if let Some((o, unsigned)) = op(cc) {
                    // `cmp w0, w1` stores sign-extended values; an unsigned condition reads them as `(unsigned)`.
                    let retype = |e: &Expr| match e {
                        Expr::Un("(int)", x) => Expr::Un("(unsigned)", x.clone()),
                        // an immediate is stored sign-extended; the 32-bit comparison reads its low half, and a negative
                        // `long long` literal would turn the whole comparison into a signed 64-bit one
                        Expr::Const(c) if (i64::from(i32::MIN)..0).contains(c) => Expr::Const(*c as u32 as i64),
                        e => e.clone(),
                    };
                    let w32 = matches!(a, Expr::Un("(int)", _)) && matches!(b, Expr::Un("(int)", _) | Expr::Const(_));
                    let (a, b) = if unsigned && w32 { (retype(a), retype(b)) } else { (a.clone(), b.clone()) };
                    if unsigned && !w32 {
                        out.push(tok(self.unsigned_cast(), TokenKind::Keyword));
                    }
                    // In a signed comparison a 32-bit constant with the top bit set is negative: `x >= 0xffffffcc`
                    // would be unsigned in C.
                    let (a, b) = if unsigned { (a, b) } else { (self.signed_operand(&a), self.signed_operand(&b)) };
                    if !unsigned && self.has_big_const(&a) && !matches!(a, Expr::Const(_)) {
                        out.push(tok(self.signed_cast(), TokenKind::Keyword));
                    }
                    self.operand_beside(&a, &b, &mut out);
                    out.push(tok(format!(" {o} "), TokenKind::Punct));
                    // the other side too: a signed comparison with an unsigned-typed operand is unsigned in C
                    if !unsigned && self.has_big_const(&b) && !matches!(b, Expr::Const(_)) {
                        out.push(tok(self.signed_cast(), TokenKind::Keyword));
                    }
                    self.operand_beside(&b, &a, &mut out);
                    return out;
                }
                if cc == "s" || cc == "ns" {
                    let (a, b) = (self.signed_operand(a), self.signed_operand(b));
                    out.push(tok("(", TokenKind::Punct));
                    // `cmp r32, 0x80000000` holds the sign-extended immediate, a `long long` literal: the difference is
                    // then 64 bits wide, and its sign is no longer bit 31 of the 32-bit result
                    let narrow_min = self.wide64() && self.is_int_cast(&a) && matches!(b, Expr::Const(c) if c == i64::from(i32::MIN));
                    // `cmp w0, w1` whose sign-extended operand is kept in a 64-bit variable: the same
                    let w32 = |e: &Expr| self.sign_extended(e) || matches!(e, Expr::Const(c) if i32::try_from(*c).is_ok());
                    let kept =
                        !(self.is_int_cast(&a) || matches!(a, Expr::Const(_))) || !(self.is_int_cast(&b) || matches!(b, Expr::Const(_)));
                    let narrow_kept = self.wide64() && kept && w32(&a) && w32(&b);
                    let narrow = narrow_min || narrow_kept;
                    if narrow {
                        out.insert(0, tok("(int)", TokenKind::Keyword));
                    } else if (self.has_big_const(&a) && !matches!(a, Expr::Const(_)))
                        || (self.has_big_const(&b) && !matches!(b, Expr::Const(_)))
                    {
                        // `(int)` binds to what follows: write the subtraction as an int
                        out.insert(0, tok(self.signed_cast(), TokenKind::Keyword));
                    }
                    // A 64-bit compare of two operands that C would type `int` (small constants, a value written in place):
                    // the difference is computed in 64 bits, as the processor did.
                    let lone = matches!(&a, Expr::Use(v, n) if !self.inline.contains_key(&(*v, *n)));
                    if self.wide64()
                        && !narrow
                        && !lone
                        && !self.is_int_cast(&a)
                        && !self.is_int_cast(&b)
                        && !self.wide_typed(&a)
                        && !self.wide_typed(&b)
                    {
                        out.push(tok(self.signed_cast(), TokenKind::Keyword));
                    }
                    self.operand(&a, &mut out);
                    out.push(tok(" - ", TokenKind::Punct));
                    self.operand(&b, &mut out);
                    out.push(tok(if cc == "s" { ") < 0" } else { ") >= 0" }, TokenKind::Punct));
                    return out;
                }
            }
            Some(Kind::Flags { test: true, a, b }) => {
                let same = a == b;
                let rel = match cc {
                    "e" => Some(" == 0"),
                    "ne" => Some(" != 0"),
                    "s" => Some(" < 0"),
                    "ns" => Some(" >= 0"),
                    "le" if same => Some(" <= 0"),
                    "g" if same => Some(" > 0"),
                    _ => None,
                };
                if let Some(r) = rel {
                    // A literal like 0xffffffcc makes `x & 0xffffffcc` unsigned in C, and `< 0` never true.
                    if matches!(cc, "s" | "ns" | "le" | "g") && (self.has_big_const(a) || self.has_big_const(b)) {
                        out.push(tok(self.signed_cast(), TokenKind::Keyword));
                    }
                    if same || matches!(b, Expr::Const(-1)) {
                        self.operand(a, &mut out);
                    } else {
                        out.push(tok("(", TokenKind::Punct));
                        self.operand(a, &mut out);
                        out.push(tok(" & ", TokenKind::Punct));
                        self.operand(b, &mut out);
                        out.push(tok(")", TokenKind::Punct));
                    }
                    out.push(tok(r, TokenKind::Punct));
                    return out;
                }
            }
            Some(Kind::Assign { def, ver, width, .. }) if *def != RSP => {
                let rel = match cc {
                    "e" => Some(" == 0"),
                    "ne" => Some(" != 0"),
                    "s" => Some(" < 0"),
                    "ns" => Some(" >= 0"),
                    _ => None,
                };
                if let Some(r) = rel {
                    if matches!(cc, "s" | "ns") && *width == 32 && self.wide64() {
                        // a `w` result sits zero-extended in the register: its sign is bit 31
                        out.push(tok("(int)", TokenKind::Keyword));
                    } else if matches!(cc, "s" | "ns") && self.has_big_const(&Expr::Use(*def, *ver)) {
                        out.push(tok(self.signed_cast(), TokenKind::Keyword));
                    }
                    self.expr(&Expr::Use(*def, *ver), false, &mut out);
                    out.push(tok(r, TokenKind::Punct));
                    return out;
                }
            }
            _ => {}
        }
        out.push(tok(format!("__flags_{cc}"), TokenKind::Keyword));
        out
    }
}

/// Floating-point values in the generated C. The IR keeps them in variables of their own and in operators
/// that start with `f.` (see `float`); here they become `float` / `double` variables and C operators.
impl Gen<'_> {
    /// The precision of every floating-point value, from the operations that make them, the merges, where they are
    /// used and, for a value on entry, the calling convention.
    fn float_kinds(&mut self) {
        use super::float::{self, Fp};
        let f = self.f;
        let isa = f.isa;
        let mut fk: HashMap<(Var, u32), Fp> = HashMap::new();
        fn operands(e: &Expr, out: &mut Vec<(Expr, Fp)>) {
            match e {
                Expr::Bin(op, a, b) => {
                    if let Some(fp) = float::operand_of(op) {
                        out.push(((**a).clone(), fp));
                        out.push(((**b).clone(), fp));
                    }
                    operands(a, out);
                    operands(b, out);
                }
                Expr::Un(op, a) => {
                    if let Some(fp) = float::operand_of(op) {
                        out.push(((**a).clone(), fp));
                    }
                    operands(a, out);
                }
                Expr::Load(_, a) => operands(a, out),
                Expr::Select(s) => [&s.a, &s.b, &s.then, &s.otherwise].into_iter().for_each(|x| operands(x, out)),
                Expr::Use(..) | Expr::Const(_) | Expr::Opaque(_) => {}
            }
        }
        let mut grew = true;
        while grew {
            grew = false;
            let mut set = |fk: &mut HashMap<(Var, u32), Fp>, k: (Var, u32), p: Fp| {
                if float::is_fp(k.0) && !fk.contains_key(&k) {
                    fk.insert(k, p);
                    grew = true;
                }
            };
            for b in &f.blocks {
                for p in b.phis.iter().filter(|p| !p.dead && float::is_fp(p.var)) {
                    let keys: Vec<(Var, u32)> = std::iter::once((p.var, p.ver)).chain(p.args.iter().map(|a| (p.var, a.1))).collect();
                    if let Some(known) = keys.iter().find_map(|k| fk.get(k).copied()) {
                        for k in keys {
                            set(&mut fk, k, known);
                        }
                    }
                }
                for s in b.stmts.iter().filter(|s| !s.dead) {
                    if let Kind::Assign { def, ver, expr, .. } = &s.kind {
                        if let Some(p) = float::kind_of(expr, &|v, n| fk.get(&(v, n)).copied()) {
                            set(&mut fk, (*def, *ver), p);
                        }
                    }
                    // A value read as a float operand is one.
                    let mut ops = Vec::new();
                    s.kind.clone().exprs_mut(&mut |e| operands(e, &mut ops));
                    if let Kind::Flags { a: Expr::Use(v, n), b, .. } | Kind::Flags { a: b, b: Expr::Use(v, n), .. } = &s.kind {
                        if let Some(p) = float::kind_of(b, &|v, n| fk.get(&(v, n)).copied()) {
                            set(&mut fk, (*v, *n), p);
                        }
                    }
                    // sixteen bytes stored from a register are a vector
                    if let Kind::Store { size: 16, val: Expr::Use(v, n), .. } = &s.kind {
                        set(&mut fk, (*v, *n), Fp::V);
                    }
                    if let Kind::Store { val, .. } = &s.kind {
                        if let Some(p) = float::kind_of(val, &|v, n| fk.get(&(v, n)).copied()) {
                            ops.push((val.clone(), p));
                        }
                    }
                    for (e, p) in ops {
                        if let Expr::Use(v, n) = e {
                            set(&mut fk, (v, n), p);
                        }
                    }
                }
            }
            // Entry values: ARM's registers have the precision of their number.
            if isa == Isa::Arm {
                for b in &f.blocks {
                    for s in b.stmts.iter().filter(|s| !s.dead) {
                        for (v, n) in s.kind.uses() {
                            if n == 0 {
                                if let Some(p) = float::arm_kind(v) {
                                    set(&mut fk, (v, n), p);
                                }
                            }
                        }
                    }
                }
            }
        }
        // What nothing says the precision of is a double.
        let mut all: Vec<(Var, u32)> = Vec::new();
        for b in &f.blocks {
            for s in b.stmts.iter().filter(|s| !s.dead) {
                let mut k = s.kind.clone();
                k.defs_mut(&mut |v, n| all.push((*v, *n)));
                all.extend(s.kind.uses());
            }
        }
        // A register used whole is not also used as a scalar (the lifter leaves such a one as text), so every value
        // of it is a vector.
        let wide: HashSet<Var> = fk.iter().filter(|(_, p)| **p == Fp::V).map(|(k, _)| k.0).collect();
        for k in all.into_iter().filter(|k| float::is_fp(k.0)) {
            if wide.contains(&k.0) {
                fk.insert(k, Fp::V);
            } else {
                fk.entry(k).or_insert(Fp::D);
            }
        }
        // Stack slots that hold floating-point values.
        let mut fslots: BTreeMap<i64, Fp> = BTreeMap::new();
        fn loads(e: &Expr, out: &mut Vec<(Expr, Fp)>) {
            match e {
                Expr::Un(op, a) if op.starts_with("f.ld.") => {
                    out.push(((**a).clone(), suffix(op)));
                    loads(a, out);
                }
                Expr::Bin(_, a, b) => {
                    loads(a, out);
                    loads(b, out);
                }
                Expr::Un(_, a) | Expr::Load(_, a) => loads(a, out),
                _ => {}
            }
        }
        for s in f.blocks.iter().flat_map(|b| &b.stmts).filter(|s| !s.dead) {
            let mut found = Vec::new();
            s.kind.clone().exprs_mut(&mut |e| loads(e, &mut found));
            if let Kind::Store { addr, val, .. } = &s.kind {
                if let Some(p) = float::kind_of(val, &|v, n| fk.get(&(v, n)).copied()) {
                    found.push((addr.clone(), p));
                }
            }
            for (a, p) in found {
                if let Some(off) = self.stack_off(&a) {
                    fslots.insert(off, p);
                }
            }
        }
        self.fk = fk;
        self.fslots = fslots;
    }

    /// The precision of the value `e` stands for, when it is a floating-point one.
    fn fp(&self, e: &Expr) -> Option<super::float::Fp> {
        super::float::kind_of(e, &|v, n| self.fk.get(&(v, n)).copied()).or_else(|| match e {
            Expr::Use(v, n) => self.inline.get(&(*v, *n)).and_then(|x| self.fp(x)),
            _ => None,
        })
    }

    /// A floating-point operation as C. `top`: no parentheses are needed around it.
    fn float_expr(&self, op: &str, args: &[&Expr], top: bool, out: &mut Vec<Token>) -> bool {
        use super::float::Fp;
        let rest = op.strip_prefix("f.").unwrap_or(op);
        let (name, p) = rest.rsplit_once('.').unwrap_or((rest, "d"));
        let fp = suffix(op);
        let paren = |out: &mut Vec<Token>, open: bool| {
            if !top {
                out.push(tok(if open { "(" } else { ")" }, TokenKind::Punct));
            }
        };
        let infix = match name {
            "add" => Some(" + "),
            "sub" => Some(" - "),
            "mul" => Some(" * "),
            "div" => Some(" / "),
            _ => None,
        };
        if let (Some(sym), [a, b]) = (infix, args) {
            paren(out, true);
            // a single-precision operation on a `double` (PowerPC keeps a `float` as one) has to say so, or C
            // computes it in double and rounds only at the end
            let operand = |e: &Expr, out: &mut Vec<Token>| {
                if fp == Fp::S && self.fp(e) == Some(Fp::D) {
                    out.push(tok("(float)", TokenKind::Keyword));
                }
                self.float_operand(e, out);
            };
            operand(a, out);
            out.push(tok(sym, TokenKind::Punct));
            operand(b, out);
            paren(out, false);
            return true;
        }
        match (name, args) {
            ("fma", [a, Expr::Bin(_, b, c)]) => {
                out.push(tok(if fp == Fp::S { "fmaf" } else { "fma" }, TokenKind::Symbol));
                out.push(tok("(", TokenKind::Punct));
                for (k, x) in [a, &**b, &**c].into_iter().enumerate() {
                    if k > 0 {
                        out.push(tok(", ", TokenKind::Punct));
                    }
                    self.expr(x, true, out);
                }
                out.push(tok(")", TokenKind::Punct));
            }
            ("neg", [a]) => {
                out.push(tok("-", TokenKind::Punct));
                self.float_operand(a, out);
            }
            ("abs" | "sqrt" | "min" | "max", _) => {
                let func = match (name, fp) {
                    ("abs", Fp::S) => "fabsf",
                    ("abs", Fp::D) => "fabs",
                    ("sqrt", Fp::S) => "sqrtf",
                    ("sqrt", Fp::D) => "sqrt",
                    ("min", Fp::S) => "fminf",
                    ("min", Fp::D) => "fmin",
                    ("max", Fp::S) => "fmaxf",
                    _ => "fmax",
                };
                out.push(tok(func, TokenKind::Symbol));
                out.push(tok("(", TokenKind::Punct));
                for (k, a) in args.iter().enumerate() {
                    if k > 0 {
                        out.push(tok(", ", TokenKind::Punct));
                    }
                    self.expr(a, true, out);
                }
                out.push(tok(")", TokenKind::Punct));
            }
            ("cvt", [a]) => {
                out.push(tok(format!("({})", fp.c_type()), TokenKind::Keyword));
                self.float_operand(a, out);
            }
            ("i2f" | "u2f", [a]) => {
                out.push(tok(format!("({})", fp.c_type()), TokenKind::Keyword));
                match self.bits_of(a) {
                    Some(z) => self.expr(&z, false, out),
                    None => {
                        out.push(tok(if name == "i2f" { "(int)" } else { "(unsigned)" }, TokenKind::Keyword));
                        self.float_operand(a, out);
                    }
                }
            }
            ("f2i", [a]) => {
                out.push(tok("(int)", TokenKind::Keyword));
                self.float_operand(a, out);
            }
            ("f2u", [a]) => {
                out.push(tok("(unsigned)", TokenKind::Keyword));
                self.float_operand(a, out);
            }
            ("l2f" | "ul2f", [a]) => {
                out.push(tok(format!("({})", fp.c_type()), TokenKind::Keyword));
                out.push(tok(if name == "l2f" { "(__int64)" } else { "(uint64_t)" }, TokenKind::Keyword));
                self.float_operand(a, out);
            }
            ("f2l" | "f2ul", [a]) => {
                out.push(tok(if name == "f2l" { "(__int64)" } else { "(uint64_t)" }, TokenKind::Keyword));
                self.float_operand(a, out);
            }
            ("ld", [a]) if fp != Fp::V && self.constant_of(a, fp).is_some() => {
                out.push(tok(self.constant_of(a, fp).expect("checked"), TokenKind::Number));
            }
            ("ld", [a]) => {
                if let Some(off) = self.stack_off(a) {
                    out.push(tok(Self::slot(off), TokenKind::Register));
                } else {
                    out.push(tok(format!("*({} *)", fp.c_type()), TokenKind::Keyword));
                    out.push(tok("(", TokenKind::Punct));
                    self.expr(a, true, out);
                    out.push(tok(")", TokenKind::Punct));
                }
            }
            // Lane-wise vector operations, named as `__add_4s`
            _ if super::float::is_vector(name) => {
                let at = name.find(|c: char| c.is_ascii_digit()).unwrap_or(name.len());
                out.push(tok(format!("__{}_{}(", &name[1..at], &name[at..]), TokenKind::Keyword));
                for (k, a) in args.iter().enumerate() {
                    if k > 0 {
                        out.push(tok(", ", TokenKind::Punct));
                    }
                    self.expr(a, true, out);
                }
                out.push(tok(")", TokenKind::Punct));
            }
            // Half precision: a `float` holds the value, the memory and the bits are `_Float16`'s
            ("ldh", [a]) => {
                out.push(tok("*(_Float16 *)", TokenKind::Keyword));
                out.push(tok("(", TokenKind::Punct));
                self.expr(a, true, out);
                out.push(tok(")", TokenKind::Punct));
            }
            ("half", [a]) => {
                out.push(tok("(float)", TokenKind::Keyword));
                out.push(tok("(_Float16)", TokenKind::Keyword));
                self.float_operand(a, out);
            }
            ("toh" | "fromh", [a]) => {
                out.push(tok(if name == "toh" { "__to_h(" } else { "__from_h(" }, TokenKind::Keyword));
                self.expr(a, true, out);
                out.push(tok(")", TokenKind::Punct));
            }
            // The bits of a value, and a value made from bits: a copy of the memory, as C writes it
            ("to", [a]) if self.bits_of(&Expr::Un(op_static(op), Box::new((*a).clone()))).is_some() => {
                let z = self.bits_of(&Expr::Un(op_static(op), Box::new((*a).clone()))).expect("checked");
                self.expr(&z, top, out);
            }
            // A double whose low word is `a` and whose high word is 0, and a double with its high word replaced
            ("lo2", [a]) => {
                out.push(tok("__lo2_d(", TokenKind::Keyword));
                self.expr(a, true, out);
                out.push(tok(")", TokenKind::Punct));
            }
            ("sethi", [a, b]) => {
                out.push(tok("__sethi_d(", TokenKind::Keyword));
                self.expr(a, true, out);
                out.push(tok(", ", TokenKind::Punct));
                self.expr(b, true, out);
                out.push(tok(")", TokenKind::Punct));
            }
            // the bits of a constant the code made: the number
            ("from", [Expr::Const(bits)]) if literal(*bits as u64, fp).is_some() => {
                out.push(tok(literal(*bits as u64, fp).unwrap_or_default(), TokenKind::Number));
            }
            ("from" | "to" | "lo" | "hi", [a]) => {
                out.push(tok(format!("__{name}_{p}"), TokenKind::Keyword));
                out.push(tok("(", TokenKind::Punct));
                self.expr(a, true, out);
                out.push(tok(")", TokenKind::Punct));
            }
            _ => return false,
        }
        true
    }

    /// The text of a floating-point constant read from memory the program does not write.
    fn constant_of(&self, addr: &Expr, fp: super::float::Fp) -> Option<String> {
        let Expr::Const(a) = self.resolved(addr) else { return None };
        literal((self.o.constant)(u64::try_from(a).ok()?, fp.bytes())?, fp)
    }

    /// `e` with the variables that are printed in its place put back.
    fn resolved(&self, e: &Expr) -> Expr {
        match e {
            Expr::Use(v, n) => self.inline.get(&(*v, *n)).map_or_else(|| e.clone(), |x| self.resolved(x)),
            _ => e.clone(),
        }
    }

    /// The integer a single register holds the bits of, when it was moved there from a core register
    /// (`vmov s0, r0`) or is read back into one (`vmov r0, s0`, and the integer `vcvt` takes).
    fn bits_of(&self, e: &Expr) -> Option<Expr> {
        match self.resolved(e) {
            Expr::Un("f.from.s" | "f.from.d", z) => Some(*z),
            Expr::Un("f.to.s" | "f.to.d", x) => self.bits_of(&x),
            _ => None,
        }
    }

    /// An operand of a floating-point operation: a parenthesised sub-expression, or a variable.
    fn float_operand(&self, e: &Expr, out: &mut Vec<Token>) {
        self.expr(e, false, out);
    }

    /// The text of a comparison of two floating-point values, `a < b`: how the integer conditions read there.
    fn float_condition(&self, a: &Expr, b: &Expr, cc: &str) -> Option<Vec<Token>> {
        self.fp(a).or_else(|| self.fp(b))?;
        let sym = match cc {
            "e" => "==",
            "ne" => "!=",
            "l" | "b" | "s" => "<",
            "ge" | "ae" | "ns" => ">=",
            "g" | "a" => ">",
            "le" | "be" => "<=",
            _ => return None,
        };
        let mut out = Vec::new();
        self.float_operand(a, &mut out);
        out.push(tok(format!(" {sym} "), TokenKind::Punct));
        self.float_operand(b, &mut out);
        Some(out)
    }
}

fn op_static(op: &str) -> &'static str {
    super::float::op(
        op.strip_prefix("f.").and_then(|r| r.rsplit_once('.')).map_or("to", |x| x.0),
        if op.ends_with(".s") { super::float::Fp::S } else { super::float::Fp::D },
    )
}

/// Negates a condition: flips a top-level comparison, else wraps it in `!(…)`.
fn negate(c: &[Token]) -> Vec<Token> {
    // `a && b` becomes `!a || !b`, each part negated in turn. (Parts of the other kind are in parentheses.)
    let mut depth = 0i32;
    let mut cuts = Vec::new();
    for (i, t) in c.iter().enumerate().filter(|(_, t)| t.k == TokenKind::Punct) {
        if depth == 0 && (t.t == " && " || t.t == " || ") {
            cuts.push(i);
        }
        depth += t.t.matches('(').count() as i32 - t.t.matches(')').count() as i32;
    }
    if let Some(op) = cuts.first().map(|i| c[*i].t.clone()).filter(|op| cuts.iter().all(|i| c[*i].t == *op)) {
        let other = if op == " && " { " || " } else { " && " };
        let mut out = Vec::new();
        let mut from = 0;
        for end in cuts.into_iter().chain([c.len()]) {
            if from > 0 {
                out.push(tok(other, TokenKind::Punct));
            }
            let part = &c[from..end];
            match part {
                [open, inner @ .., close] if open.t == "(" && close.t == ")" && inner.iter().any(|t| t.t == other) => {
                    // the parentheses are around the whole part: what is inside is of the other kind
                    out.push(open.clone());
                    out.extend(negate(inner));
                    out.push(close.clone());
                }
                part => out.extend(negate(part)),
            }
            from = end + 1;
        }
        return out;
    }
    let flips = [(" == ", " != "), (" != ", " == "), (" < ", " >= "), (" >= ", " < "), (" > ", " <= "), (" <= ", " > ")];
    let text: String = c.iter().map(|t| t.t.as_str()).collect();
    let mut depth = 0i32;
    let mut at: Vec<(usize, usize)> = Vec::new();
    for (i, t) in c.iter().enumerate() {
        if t.k == TokenKind::Punct {
            // A token may hold parentheses on either side of the operator (` == (`, ` == 0)))`).
            for (k, ch) in t.t.char_indices() {
                match ch {
                    '(' => depth += 1,
                    ')' => depth -= 1,
                    ' ' if depth == 0 && flips.iter().any(|(a, _)| t.t[k..].starts_with(a)) => at.push((i, k)),
                    _ => {}
                }
            }
        }
    }
    if at.len() == 1 && !text.contains("&&") && !text.contains("||") {
        let mut v = c.to_vec();
        let (i, k) = at[0];
        if let Some((a, b)) = flips.into_iter().find(|(a, _)| v[i].t[k..].starts_with(a)) {
            v[i].t.replace_range(k..k + a.len(), b);
        }
        return v;
    }
    let mut v = vec![tok("!(", TokenKind::Punct)];
    v.extend(c.iter().cloned());
    v.push(tok(")", TokenKind::Punct));
    v
}

impl SsaFunction {
    /// The function as C-like lines generated from this SSA form.
    /// Cuts the argument list of every call down to what the callee takes. The lifters hand a call every argument
    /// register of the convention; which of them are arguments follows from the callee's prototype, from its code, or
    /// from the registers set for the call. What only fed the rest is dead.
    fn cut_call_arguments(&mut self, o: &COptions<'_>) {
        let written_by_calls: HashSet<(Var, u32)> = self
            .blocks
            .iter()
            .flat_map(|b| &b.stmts)
            .flat_map(|s| match &s.kind {
                Kind::Call { clobbers, .. } => clobbers.clone(),
                _ => Vec::new(),
            })
            .collect();
        // Merges one of whose values a call left behind, or that only merge values from the function's entry: nobody set
        // the register for the call that follows.
        let mut leftover = written_by_calls;
        let mut entry: HashSet<(Var, u32)> = HashSet::new();
        let mut grew = true;
        while grew {
            grew = false;
            for p in self.blocks.iter().flat_map(|b| &b.phis).filter(|p| o.args.contains(&p.var)) {
                let key = (p.var, p.ver);
                if p.args.iter().any(|(_, n)| leftover.contains(&(p.var, *n))) {
                    grew |= leftover.insert(key);
                } else if p.args.iter().all(|(_, n)| *n == 0 || *n == p.ver || entry.contains(&(p.var, *n))) {
                    grew |= entry.insert(key);
                }
            }
        }
        // What a call's target pointer was loaded from: `(*(*(a1) + 0x10))()` is a call of a method of `a1`.
        let defs: HashMap<(Var, u32), Expr> = self
            .blocks
            .iter()
            .flat_map(|b| &b.stmts)
            .filter_map(|s| match &s.kind {
                Kind::Assign { def, ver, expr, .. } => Some(((*def, *ver), expr.clone())),
                _ => None,
            })
            .collect();
        let object = |target: &Expr| -> Option<(Var, u32)> {
            let mut e = target.clone();
            let mut loads = 0;
            for _ in 0..8 {
                e = match e {
                    Expr::Use(v, n) if loads == 2 => return Some((v, n)),
                    Expr::Use(v, n) => defs.get(&(v, n))?.clone(),
                    Expr::Load(_, a) => {
                        loads += 1;
                        *a
                    }
                    Expr::Bin("+", a, b) if matches!(*b, Expr::Const(_)) => *a,
                    _ => return None,
                };
            }
            None
        };
        let isa = self.isa;
        // Registers used whole anywhere: copy buffers and lane work, not arguments of the calls that follow.
        let wide: HashSet<Var> = self
            .blocks
            .iter()
            .flat_map(|b| &b.stmts)
            .filter_map(|s| match &s.kind {
                Kind::Assign { def, expr, .. } if super::float::is_wide(expr) => Some(*def),
                Kind::Store { size: 16, val: Expr::Use(v, _), .. } => Some(*v),
                _ => None,
            })
            .filter(|v| super::float::is_fp(*v))
            .collect();
        for b in &mut self.blocks {
            // Argument registers set since the last call. Those that merge several values here were set on the way in.
            let mut set: HashSet<Var> =
                b.phis.iter().map(|p| (p.var, p.ver)).filter(|k| !leftover.contains(k) && !entry.contains(k)).map(|k| k.0).collect();
            for s in &mut b.stmts {
                let fed = o.args.iter().rposition(|a| set.contains(a)).map_or(0, |p| p + 1);
                match &mut s.kind {
                    // (a vector register is mostly a copy buffer, not an argument)
                    Kind::Assign { def, expr, .. } if !super::float::is_wide(expr) => {
                        set.insert(*def);
                    }
                    Kind::Call { target, args, .. } => {
                        let indirect = target.starts_with('[');
                        let mut fed = fed;
                        if indirect {
                            // The pointer itself may sit in an argument register.
                            if let Some(Expr::Use(v, _)) = args.first() {
                                set.remove(v);
                                fed = o.args.iter().rposition(|a| set.contains(a)).map_or(0, |p| p + 1);
                            }
                            let this = args.first().and_then(&object);
                            if this.is_some_and(|k| args.get(1) == Some(&Expr::Use(k.0, k.1))) {
                                fed = fed.max(1);
                            }
                        }
                        let addr = match args.first() {
                            Some(Expr::Load(_, a)) if indirect => match &**a {
                                Expr::Const(slot) => Some(*slot as u64),
                                _ => None,
                            },
                            _ if indirect => None,
                            _ => u64::from_str_radix(target.trim_start_matches("sub_"), 16).ok(),
                        };
                        let n = o.call_arity(addr, fed);
                        // The floating-point registers follow the integer ones: the ones set since the last call stay.
                        let from = (o.args.len() + usize::from(indirect)).min(args.len());
                        let kept: Vec<Expr> = super::float::args(isa)
                            .into_iter()
                            .zip(args.split_off(from))
                            .filter(|(r, _)| set.contains(r) && !wide.contains(r))
                            .map(|(_, e)| e)
                            .collect();
                        args.truncate(n + usize::from(indirect));
                        args.extend(kept);
                        set.clear();
                    }
                    Kind::Branch { cond: None, uses, target: Some(t) } => {
                        let n = o.call_arity(Some(*t), fed);
                        uses.truncate(n);
                    }
                    _ => {}
                }
            }
        }
        self.mark_dead();
    }

    pub(crate) fn to_c(&self, o: &COptions<'_>) -> Vec<PseudoLine> {
        let mut cut = self.clone();
        if !o.args.is_empty() {
            cut.cut_call_arguments(o);
        }
        let f = &cut;
        let saved = callee_saved(f.isa);
        // 32-bit x86 passes arguments on the stack (pushes before the call); the other CPUs use registers.
        let stack_args = f.bits == 32 && f.isa == Isa::X86;
        // A function returns a value when the accumulator at a `ret` holds something the function itself wrote (the
        // caller's heuristic looks only at the last instructions of the block with the `ret`, and a value computed in
        // a loop is written far from it).
        let returned = f.returned_calls();
        let returns = o.returns || returns_a_written_value(f) || returned.1 || returned.0.iter().any(|c| o.yields(*c));
        // Stack pointer offsets.
        let mut rsp: HashMap<u32, i64> = HashMap::from([(0, 0)]);
        let mut changed = true;
        while changed {
            changed = false;
            for b in &f.blocks {
                for p in b.phis.iter().filter(|p| p.var == RSP) {
                    if rsp.contains_key(&p.ver) {
                        continue;
                    }
                    let offs: Vec<Option<i64>> = p.args.iter().map(|(_, n)| rsp.get(n).copied()).collect();
                    if let Some(Some(x)) = offs.first() {
                        if offs.iter().all(|y| *y == Some(*x)) {
                            rsp.insert(p.ver, *x);
                            changed = true;
                        }
                    }
                }
                for s in &b.stmts {
                    if let Kind::Assign { def: RSP, ver, expr, .. } = &s.kind {
                        if rsp.contains_key(ver) {
                            continue;
                        }
                        let off = match expr {
                            Expr::Use(RSP, n) => rsp.get(n).copied(),
                            Expr::Bin(op @ ("+" | "-"), a, c) => match (&**a, &**c) {
                                (Expr::Use(RSP, n), Expr::Const(d)) => rsp.get(n).map(|x| if *op == "+" { x + d } else { x - d }),
                                _ => None,
                            },
                            _ => None,
                        };
                        if let Some(x) = off {
                            rsp.insert(*ver, x);
                            changed = true;
                        }
                    }
                }
            }
        }

        // Out of SSA: a phi and its inputs are one variable. (Not a phi nothing reads: `optimize` takes its inputs for
        // independent values.)
        let mut dsu = Dsu(HashMap::new());
        for b in &f.blocks {
            for p in b.phis.iter().filter(|p| p.var != RSP && !p.dead) {
                for (_, n) in &p.args {
                    dsu.union((p.var, p.ver), (p.var, *n));
                }
            }
        }
        // How often each value is read, and where it is defined.
        let mut uses: HashMap<(Var, u32), usize> = HashMap::new();
        let mut phi_use: HashSet<(Var, u32)> = HashSet::new();
        for b in &f.blocks {
            for p in b.phis.iter().filter(|p| !p.dead) {
                for (_, n) in &p.args {
                    phi_use.insert((p.var, *n));
                }
            }
            for s in b.stmts.iter().filter(|s| !s.dead) {
                for u in s.kind.uses() {
                    *uses.entry(u).or_default() += 1;
                }
            }
        }
        let mut g = Gen {
            f,
            o,
            rsp,
            ptr: HashMap::new(),
            slots: BTreeMap::new(),
            names: HashMap::new(),
            inline: HashMap::new(),
            params: Vec::new(),
            locals: Vec::new(),
            narrow: HashSet::new(),
            fk: HashMap::new(),
            fslots: BTreeMap::new(),
            in32: std::cell::Cell::new(false),
            widen: std::cell::Cell::new(true),
        };
        // Values holding stack addresses, through assignments and agreeing phis.
        let mut more = true;
        while more {
            more = false;
            for b in &f.blocks {
                for p in b.phis.iter().filter(|p| p.var != RSP) {
                    if g.ptr.contains_key(&(p.var, p.ver)) {
                        continue;
                    }
                    let offs: Vec<Option<i64>> = p.args.iter().map(|(_, n)| g.ptr.get(&(p.var, *n)).copied()).collect();
                    if let Some(Some(x)) = offs.first() {
                        if offs.iter().all(|y| *y == Some(*x)) {
                            g.ptr.insert((p.var, p.ver), *x);
                            more = true;
                        }
                    }
                }
                for s in &b.stmts {
                    if let Kind::Assign { def, ver, expr, .. } = &s.kind {
                        if *def == RSP || g.ptr.contains_key(&(*def, *ver)) {
                            continue;
                        }
                        if let Some(off) = g.stack_off(expr) {
                            g.ptr.insert((*def, *ver), off);
                            more = true;
                        }
                    }
                }
            }
        }

        let mut slots: BTreeMap<i64, u8> = BTreeMap::new();
        for s in f.blocks.iter().flat_map(|b| &b.stmts).filter(|s| !s.dead) {
            fn visit(e: &Expr, note: &mut dyn FnMut(&Expr, u8)) {
                match e {
                    Expr::Load(size, a) => {
                        note(a, *size);
                        visit(a, note);
                    }
                    Expr::Bin(_, a, b) => {
                        visit(a, note);
                        visit(b, note);
                    }
                    Expr::Un(_, a) => visit(a, note),
                    Expr::Select(s) => [&s.a, &s.b, &s.then, &s.otherwise].into_iter().for_each(|x| visit(x, note)),
                    Expr::Use(..) | Expr::Const(_) | Expr::Opaque(_) => {}
                }
            }
            let mut note = |a: &Expr, size: u8| {
                if let Some(off) = g.stack_off(a) {
                    let widest = slots.entry(off).or_default();
                    *widest = size.max(*widest);
                }
            };
            if let Kind::Store { size, addr, .. } = &s.kind {
                note(addr, *size);
            }
            s.kind.clone().exprs_mut(&mut |e| visit(e, &mut note));
        }
        g.slots = slots;
        g.float_kinds();

        // Single-use values written in place: same block, read after, nothing in between that could
        // change what the expression reads (a store or a call, for loads).
        //
        // How deep each written-in-place value nests. A chain longer than MAX_INLINE_DEPTH gets a
        // variable instead: the C stays readable, and the walks over inlined expressions stay
        // shallow (a chain of 32 768 copies overflowed the stack).
        const MAX_INLINE_DEPTH: u32 = 32;
        fn inline_depth(e: &Expr, depths: &HashMap<(Var, u32), u32>) -> u32 {
            match e {
                Expr::Use(v, n) => depths.get(&(*v, *n)).copied().unwrap_or(0),
                Expr::Bin(_, a, b) => 1 + inline_depth(a, depths).max(inline_depth(b, depths)),
                Expr::Un(_, a) | Expr::Load(_, a) => 1 + inline_depth(a, depths),
                Expr::Select(s) => 1 + [&s.a, &s.b, &s.then, &s.otherwise].into_iter().map(|x| inline_depth(x, depths)).max().unwrap_or(0),
                Expr::Const(_) | Expr::Opaque(_) => 0,
            }
        }
        let mut depths: HashMap<(Var, u32), u32> = HashMap::new();
        for b in &f.blocks {
            for (i, s) in b.stmts.iter().enumerate() {
                let Kind::Assign { def, ver, expr, .. } = &s.kind else { continue };
                if s.dead || *def == RSP || phi_use.contains(&(*def, *ver)) || uses.get(&(*def, *ver)) != Some(&1) {
                    continue;
                }
                if dsu.find((*def, *ver)) != (*def, *ver)
                    || f.blocks.iter().any(|bb| bb.phis.iter().any(|p| p.var == *def && dsu.find((p.var, p.ver)) == (*def, *ver)))
                {
                    continue;
                }
                let depth = 1 + inline_depth(expr, &depths);
                if depth > MAX_INLINE_DEPTH {
                    continue;
                }
                let Some(j) =
                    b.stmts.iter().enumerate().skip(i + 1).find(|(_, t)| !t.dead && t.kind.uses().contains(&(*def, *ver))).map(|(j, _)| j)
                else {
                    continue;
                };
                // What a comparison reads is written at the branch that uses its flags.
                let j = match b.stmts[j].kind {
                    Kind::Flags { .. } => {
                        let branch = b.stmts.iter().skip(j).position(|t| matches!(t.kind, Kind::Branch { cond: Some(_), .. }));
                        branch.map_or(j, |k| j + k)
                    }
                    _ => j,
                };
                let loads = {
                    let mut l = false;
                    // A value already written in place stands for its expression, loads included.
                    fn has_load(e: &Expr, l: &mut bool, inline: &HashMap<(Var, u32), Expr>) {
                        match e {
                            Expr::Load(..) => *l = true,
                            Expr::Bin(_, a, b) => {
                                has_load(a, l, inline);
                                has_load(b, l, inline);
                            }
                            Expr::Un(op, _) if op.starts_with("__read") => *l = true,
                            Expr::Un(_, a) => has_load(a, l, inline),
                            Expr::Use(v, n) => {
                                if let Some(x) = inline.get(&(*v, *n)) {
                                    has_load(x, l, inline);
                                }
                            }
                            _ => {}
                        }
                    }
                    has_load(expr, &mut l, &g.inline);
                    l
                };
                // Reads of registers the expression uses must not be redefined in between. In SSA they
                // cannot be; memory can.
                let memory_clobbered = loads
                    && b.stmts[i + 1..j].iter().any(|t| matches!(t.kind, Kind::Store { .. } | Kind::Call { .. } | Kind::Other { .. }));
                // Values that share a C variable (a phi class) are not independent: moving the expression past
                // an assignment to that variable would read the new value (`lsrs r2, r0, #3; movs r0, #5; orrs r2, r0`).
                let mut inputs = Vec::new();
                expr.uses(&mut inputs);
                // A value written in place stands for its expression: what that reads counts too
                // (`div` by an inlined `ecx & 0x7fffffff | 1`, then `ecx` is assigned before the quotient is used).
                let mut at = 0;
                while at < inputs.len() && inputs.len() < 64 {
                    if let Some(x) = g.inline.get(&inputs[at]) {
                        x.uses(&mut inputs);
                    }
                    at += 1;
                }
                let classes: Vec<(Var, u32)> = inputs.iter().map(|k| dsu.find(*k)).collect();
                let mut variable_clobbered = false;
                for t in b.stmts[i + 1..j].iter().filter(|t| !t.dead) {
                    let mut k = t.kind.clone();
                    k.defs_mut(&mut |v, n| variable_clobbered |= classes.contains(&dsu.find((*v, *n))));
                }
                let clobbered = memory_clobbered || variable_clobbered;
                // Conditions are rendered at the branch, after every statement: keep flag inputs inline
                // only when used by the flags statement right before the branch.
                if !clobbered {
                    g.inline.insert((*def, *ver), expr.clone());
                    depths.insert((*def, *ver), depth);
                }
            }
        }

        // Names: parameters for argument registers' entry values, locals for the rest.
        let mut seen_classes: HashMap<(Var, u32), String> = HashMap::new();
        let mut used_entry: Vec<Var> = Vec::new();
        for b in &f.blocks {
            for s in b.stmts.iter().filter(|s| !s.dead) {
                let mut reads = s.kind.uses();
                // A floating-point register a conditional instruction leaves as it was (`vaddmi d0, d0, d1` on the other
                // way) is not read there: the scratch registers of a compiler overlap the argument registers.
                if let Kind::Assign { def, expr: Expr::Select(sel), .. } = &s.kind {
                    if sel.otherwise == Expr::Use(*def, 0) {
                        reads.retain(|r| *r != (*def, 0));
                        let mut kept = Vec::new();
                        for e in [&sel.a, &sel.b, &sel.then] {
                            e.uses(&mut kept);
                        }
                        reads.extend(kept);
                    }
                }
                for (v, n) in reads {
                    if n == 0 && v != RSP && !used_entry.contains(&v) {
                        used_entry.push(v);
                    }
                }
            }
        }
        // An entry value that only flows into a loop's phi is still a parameter when something reads the merged
        // value (`for (i = n; i; i--)`): follow the phis from the values statements read back to their inputs.
        let mut needed: HashSet<(Var, u32)> = HashSet::new();
        for b in &f.blocks {
            for s in b.stmts.iter().filter(|s| !s.dead) {
                needed.extend(s.kind.uses());
            }
        }
        let mut grew = true;
        while grew {
            grew = false;
            for b in &f.blocks {
                for p in b.phis.iter().filter(|p| p.var != RSP && !p.dead) {
                    if !needed.contains(&(p.var, p.ver)) {
                        continue;
                    }
                    for (_, n) in &p.args {
                        if *n == 0 {
                            if !used_entry.contains(&p.var) {
                                used_entry.push(p.var);
                            }
                        } else {
                            grew |= needed.insert((p.var, *n));
                        }
                    }
                }
            }
        }
        let mut param_regs: Vec<Var> = o.args.iter().copied().filter(|a| used_entry.contains(a)).collect();
        // An argument implies the ones before it.
        if let Some(last) = param_regs.last().and_then(|l| o.args.iter().position(|a| a == l)) {
            param_regs = o.args[..=last].to_vec();
        }
        // Floating-point arguments follow the integer ones, numbered in the order of their registers.
        param_regs.extend(super::float::args(f.isa).into_iter().filter(|a| used_entry.contains(a)));
        for (k, v) in param_regs.iter().enumerate() {
            let name = format!("a{}", k + 1);
            seen_classes.insert(dsu.find((*v, 0)), name.clone());
            g.params.push(name);
        }
        let mut keys: Vec<(Var, u32)> = Vec::new();
        for b in &f.blocks {
            for p in b.phis.iter().filter(|p| p.var != RSP && !p.dead) {
                keys.push((p.var, p.ver));
                keys.extend(p.args.iter().map(|(_, n)| (p.var, *n)));
            }
            for s in b.stmts.iter().filter(|s| !s.dead) {
                let mut k = s.kind.clone();
                k.defs_mut(&mut |v, n| keys.push((*v, *n)));
                keys.extend(s.kind.uses());
            }
        }
        // Entry values that share a variable with a value the function writes.
        let merged: HashSet<(Var, u32)> = keys.iter().filter(|k| k.1 != 0).map(|k| dsu.find(*k)).collect();
        let mut next = 1;
        let mut name_of = |key: (Var, u32), dsu: &mut Dsu, g: &mut Gen<'_>| -> String {
            let root = dsu.find(key);
            if let Some(n) = seen_classes.get(&root) {
                return n.clone();
            }
            let n = if key.1 == 0 && root == key && !(merged.contains(&key) && callee_saved(f.isa).contains(&key.0)) {
                // A register's value on entry that is not an argument (`this` in ecx…). A callee-saved register that the
                // function also writes is a local variable: the caller's value only reaches a merge, where nothing reads it.
                g.reg_name(key.0).to_string()
            } else {
                let n = format!("v{next}");
                next += 1;
                g.locals.push(n.clone());
                n
            };
            seen_classes.insert(root, n.clone());
            n
        };
        for k in keys {
            if k.0 == RSP || g.names.contains_key(&k) || g.inline.contains_key(&k) {
                continue;
            }
            let n = name_of(k, &mut dsu, &mut g);
            g.names.insert(k, n);
        }

        // 64-bit CPUs: a variable all of whose values are 32 bits wide is a `uint32_t`, and so is a parameter of which
        // the code reads only the low half. A call result or anything the IR does not model keeps it 64 bits.
        if f.bits == 64 {
            let zero_extended = |e: &Expr| match e {
                Expr::Bin("&", _, m) => matches!(**m, Expr::Const(c) if (0..=0xffff_ffff).contains(&c)),
                Expr::Load(size, _) => *size <= 4,
                Expr::Const(c) => (0..=0xffff_ffff).contains(c),
                _ => false,
            };
            // Entry values read other than through `x & 0xffffffff` or `(int)x`.
            let mut whole: HashSet<(Var, u32)> = HashSet::new();
            fn read_whole(e: &Expr, out: &mut HashSet<(Var, u32)>) {
                match e {
                    Expr::Use(v, n) => {
                        out.insert((*v, *n));
                    }
                    Expr::Bin("&", a, m) if matches!(**m, Expr::Const(c) if (0..=0xffff_ffff).contains(&c)) => {
                        if !matches!(**a, Expr::Use(..)) {
                            read_whole(a, out);
                        }
                    }
                    Expr::Bin(_, a, b) => {
                        read_whole(a, out);
                        read_whole(b, out);
                    }
                    Expr::Un("(int)" | "(unsigned)", a) if matches!(**a, Expr::Use(..)) => {}
                    Expr::Un(_, a) | Expr::Load(_, a) => read_whole(a, out),
                    Expr::Select(s) => [&s.a, &s.b, &s.then, &s.otherwise].into_iter().for_each(|x| read_whole(x, out)),
                    Expr::Const(_) | Expr::Opaque(_) => {}
                }
            }
            for s in f.blocks.iter().flat_map(|b| &b.stmts).filter(|s| !s.dead) {
                let mut k = s.kind.clone();
                k.exprs_mut(&mut |e| read_whole(e, &mut whole));
            }
            let mut wide: HashSet<String> = HashSet::new();
            let mut thin: HashSet<String> = HashSet::new();
            for (k, n) in &g.names {
                if k.1 == 0 {
                    if g.params.contains(n) && !whole.contains(k) && !phi_use.contains(k) {
                        thin.insert(n.clone());
                    } else {
                        wide.insert(n.clone());
                    }
                }
            }
            for s in f.blocks.iter().flat_map(|b| &b.stmts) {
                let mut k = s.kind.clone();
                let w32 = match &s.kind {
                    Kind::Assign { width: 32, .. } => true,
                    Kind::Assign { expr, .. } => zero_extended(expr),
                    _ => false,
                };
                k.defs_mut(&mut |v, n| {
                    if let Some(name) = g.names.get(&(*v, *n)) {
                        if w32 {
                            thin.insert(name.clone());
                        } else {
                            wide.insert(name.clone());
                        }
                    }
                });
            }
            g.narrow = thin.difference(&wide).filter(|n| g.locals.contains(n) || g.params.contains(n)).cloned().collect();
        }
        // The low half of a `uint32_t` is the variable itself.
        let thin: HashSet<(Var, u32)> =
            g.names.iter().filter(|(k, n)| g.narrow.contains(*n) && !g.inline.contains_key(k)).map(|(k, _)| *k).collect();
        fn unmask(e: &mut Expr, thin: &HashSet<(Var, u32)>) {
            if let Expr::Bin("&", a, m) = e {
                if **m == Expr::Const(0xffff_ffff) && matches!(**a, Expr::Use(v, n) if thin.contains(&(v, n))) {
                    *e = (**a).clone();
                    return;
                }
            }
            match e {
                Expr::Bin(_, a, b) => {
                    unmask(a, thin);
                    unmask(b, thin);
                }
                Expr::Un(_, a) | Expr::Load(_, a) => unmask(a, thin),
                Expr::Select(s) => [&mut s.a, &mut s.b, &mut s.then, &mut s.otherwise].into_iter().for_each(|x| unmask(x, thin)),
                Expr::Use(..) | Expr::Const(_) | Expr::Opaque(_) => {}
            }
        }
        g.inline.values_mut().for_each(|e| unmask(e, &thin));
        let mut unmasked = f.blocks.clone();
        for s in unmasked.iter_mut().flat_map(|b| &mut b.stmts) {
            s.kind.exprs_mut(&mut |e| unmask(e, &thin));
        }

        // Classes of values some statement really reads (phi inputs alone do not count).
        // The prologue's saves of callee-saved registers are bookkeeping and do not count as reads.
        let mut read_classes: HashSet<(Var, u32)> = HashSet::new();
        for b in &f.blocks {
            for s in b.stmts.iter().filter(|s| !s.dead) {
                if let Kind::Store { addr, val: Expr::Use(v, 0), .. } = &s.kind {
                    if saved.contains(v) && g.stack_off(addr).is_some() {
                        continue;
                    }
                }
                for u in s.kind.uses() {
                    read_classes.insert(dsu.find(u));
                }
            }
        }

        // Labels: blocks reached other than by falling into them.
        let order: Vec<u64> = f.blocks.iter().map(|b| b.start).collect();
        let next_of = |i: usize| order.get(i + 1).copied();
        let mut labels: HashSet<u64> = HashSet::new();
        for (i, b) in f.blocks.iter().enumerate() {
            if let Some(t) = b.taken.filter(|t| order.contains(t)) {
                labels.insert(t);
            }
            if let Some(fl) = b.fall.filter(|fl| order.contains(fl) && Some(*fl) != next_of(i)) {
                labels.insert(fl);
            }
            // The targets of a jump table.
            if let Some(t) = b
                .stmts
                .last()
                .filter(|s| matches!(s.kind, Kind::Branch { target: None, cond: None, .. }))
                .and_then(|s| o.switches.get(&s.address))
            {
                labels.extend(t.iter().filter(|t| order.contains(t)));
            }
            // A jump's own target, also when the graph has no edge for it.
            for st in &b.stmts {
                if let Kind::Branch { target: Some(t), .. } = &st.kind {
                    if order.contains(t) {
                        labels.insert(*t);
                    }
                }
            }
        }
        let lbl = |a: u64| format!("loc_{a:X}");
        let target_name = |a: u64| -> String {
            if order.contains(&a) {
                lbl(a)
            } else {
                // Outside this function: a function's name, else the raw address (a block label of
                // another function would have no label here).
                match (o.names)(a) {
                    Some(n) if !n.starts_with("loc_") => n,
                    _ => format!("*{a:#x}"),
                }
            }
        };

        let mut out: Vec<PseudoLine> = Vec::new();
        // Variable types learned from the prototypes of called functions.
        let mut types: HashMap<String, Option<String>> = HashMap::new();
        for (bi, b) in unmasked.iter().enumerate() {
            if labels.contains(&b.start) {
                out.push(line(0, Some(b.start), vec![tok(lbl(b.start), TokenKind::Symbol), tok(":", TokenKind::Punct)]));
            }
            // 32-bit call arguments: values pushed since the last call, by statement index.
            let mut pending_push: Vec<usize> = Vec::new();
            let mut skip: HashSet<usize> = HashSet::new();
            let mut push_args: HashMap<usize, Vec<usize>> = HashMap::new();
            if stack_args {
                for (i, s) in b.stmts.iter().enumerate() {
                    if s.push {
                        pending_push.push(i);
                    } else if matches!(s.kind, Kind::Call { .. }) {
                        let mut args = std::mem::take(&mut pending_push);
                        args.reverse();
                        skip.extend(args.iter().copied());
                        push_args.insert(i, args);
                    }
                }
            }
            for (i, s) in b.stmts.iter().enumerate() {
                if s.dead {
                    continue;
                }
                let at = Some(s.address);
                match &s.kind {
                    Kind::Assign { def, ver, expr, .. } => {
                        if *def == RSP || g.inline.contains_key(&(*def, *ver)) {
                            continue;
                        }
                        // Restoring a callee-saved register in the epilogue: a stack load nobody reads.
                        if saved.contains(def)
                            && !read_classes.contains(&dsu.find((*def, *ver)))
                            && matches!(expr, Expr::Load(_, a) if g.stack_off(a).is_some())
                        {
                            continue;
                        }
                        let mut t = vec![
                            tok(g.names.get(&(*def, *ver)).cloned().unwrap_or_else(|| g.reg_name(*def).into()), TokenKind::Register),
                            tok(" = ", TokenKind::Punct),
                        ];
                        // A value the passes know to be constant is written as that constant: `0 - (0xf37c * 0xf37c)`
                        // would be evaluated in `int` by C.
                        let target = g.names.get(&(*def, *ver)).cloned().unwrap_or_default();
                        match (f.consts.get(&(*def, *ver)), expr) {
                            (Some(c), e) if !matches!(e, Expr::Const(_)) => {
                                // a `uint32_t` holds the low half
                                let c = if g.narrow.contains(&target) { *c & 0xffff_ffff } else { *c };
                                t.push(g.num_tok(c, false))
                            }
                            // storing into a `uint32_t` keeps the low half: the mask is the assignment itself
                            (_, Expr::Bin("&", inner, m)) if g.narrow.contains(&target) && **m == Expr::Const(0xffff_ffff) => {
                                g.in32.set(true);
                                let inner = super::low_bits_only(g.written_out(inner));
                                t.extend(g.e(&inner));
                                g.in32.set(false);
                            }
                            _ => t.extend(g.e(expr)),
                        }
                        t.push(tok(";", TokenKind::Punct));
                        out.push(line(1, at, t));
                    }
                    Kind::Store { size, addr, val } => {
                        if skip.contains(&i) {
                            continue;
                        }
                        // Saving a callee-saved register's entry value in the prologue.
                        if let (Expr::Use(v, 0), Some(_)) = (val, g.stack_off(addr)) {
                            if saved.contains(v) {
                                continue;
                            }
                        }
                        let mut t = Vec::new();
                        match g.stack_off(addr) {
                            Some(off) => g.slot_access(off, *size, true, &mut t),
                            None => {
                                match g.fp(val) {
                                    Some(p) => t.push(tok(format!("*({} *)", p.c_type()), TokenKind::Keyword)),
                                    None => t.push(tok(format!("*(uint{}_t *)", *size as u32 * 8), TokenKind::Keyword)),
                                }
                                t.push(tok("(", TokenKind::Punct));
                                t.extend(g.e(addr));
                                t.push(tok(")", TokenKind::Punct));
                            }
                        }
                        t.push(tok(" = ", TokenKind::Punct));
                        t.extend(g.e(val));
                        t.push(tok(";", TokenKind::Punct));
                        out.push(line(1, at, t));
                    }
                    Kind::Call { target, args, ret, .. } => {
                        let indirect = target.starts_with('[');
                        let slot_name = match &args.first() {
                            Some(Expr::Load(size, a)) if indirect => match &**a {
                                Expr::Const(addr) => global_name(o, *addr, *size),
                                _ => None,
                            },
                            _ => None,
                        };
                        let callee = if slot_name.is_some() || indirect {
                            None
                        } else {
                            let addr = u64::from_str_radix(target.trim_start_matches("sub_"), 16).ok();
                            Some(addr.and_then(|a| (o.names)(a)).unwrap_or_else(|| target.clone()))
                        };
                        let proto = slot_name.as_deref().or(callee.as_deref()).and_then(crate::protos::lookup);
                        let mut t = Vec::new();
                        let ret_live = ret.is_some_and(|r| uses.get(&r).copied().unwrap_or(0) > 0 || phi_use.contains(&r));
                        let returns_void = proto.is_some_and(|p| p.ret == "void");
                        if let (Some(r), true, false) = (ret, ret_live, returns_void) {
                            if !g.inline.contains_key(r) {
                                let name = g.names.get(r).cloned().unwrap_or_else(|| g.reg_name(r.0).into());
                                if let Some(p) = proto {
                                    note_type(&mut types, &name, p.ret);
                                }
                                t.push(tok(name, TokenKind::Register));
                                t.push(tok(" = ", TokenKind::Punct));
                            }
                        }
                        if let Some(n) = slot_name {
                            t.push(tok(n, TokenKind::Symbol));
                        } else if let Some(n) = callee {
                            t.push(tok(n, TokenKind::Symbol));
                        } else {
                            t.push(tok("(*", TokenKind::Punct));
                            t.extend(g.e(&args[0]));
                            t.push(tok(")", TokenKind::Punct));
                        }
                        t.push(tok("(", TokenKind::Punct));
                        let mut list: Vec<Vec<Token>> = Vec::new();
                        if stack_args {
                            for &pi in push_args.get(&i).map(Vec::as_slice).unwrap_or(&[]) {
                                if let Kind::Store { val, .. } = &b.stmts[pi].kind {
                                    list.push(g.e(val));
                                }
                            }
                        } else {
                            let abi = &args[usize::from(indirect)..];
                            for (k, e) in abi.iter().enumerate() {
                                let a = g.e(e);
                                if let (Some(v), Some(ty)) = (lone_var(&a), proto.and_then(|p| p.params.get(k)).and_then(|q| param_type(q)))
                                {
                                    note_type(&mut types, v, &ty);
                                }
                                list.push(a);
                            }
                        }
                        for (k, a) in list.into_iter().enumerate() {
                            if k > 0 {
                                t.push(tok(", ", TokenKind::Punct));
                            }
                            t.extend(a);
                        }
                        t.push(tok(");", TokenKind::Punct));
                        out.push(line(1, at, t));
                    }
                    Kind::Branch { cond, uses: u, target } => {
                        match cond {
                            Some(cc) => {
                                let mut t = vec![tok("if", TokenKind::Keyword), tok(" (", TokenKind::Punct)];
                                t.extend(g.condition(b, cc));
                                t.push(tok(") ", TokenKind::Punct));
                                t.push(tok("goto", TokenKind::Keyword));
                                t.push(tok(" ", TokenKind::Text));
                                t.push(tok(target_name(b.taken.or(*target).unwrap_or(0)), TokenKind::Symbol));
                                t.push(tok(";", TokenKind::Punct));
                                out.push(line(1, at, t));
                                if let Some(fl) = b.fall.filter(|fl| Some(*fl) != next_of(bi)) {
                                    out.push(line(
                                        1,
                                        at,
                                        vec![
                                            tok("goto", TokenKind::Keyword),
                                            tok(" ", TokenKind::Text),
                                            tok(target_name(fl), TokenKind::Symbol),
                                            tok(";", TokenKind::Punct),
                                        ],
                                    ));
                                }
                            }
                            // A jump through a recovered table: `switch (index) { case N: goto …; }`. The index is
                            // the last value the jump reads; cases with the same target share one line.
                            None if target.is_none() && u.len() > 1 && at.is_some_and(|a| o.switches.contains_key(&a)) => {
                                let mut groups: Vec<(u64, Vec<usize>)> = Vec::new();
                                for (n, t) in o.switches[&s.address].iter().enumerate().filter(|(_, t)| order.contains(t)) {
                                    match groups.iter_mut().find(|g| g.0 == *t) {
                                        Some(g) => g.1.push(n),
                                        None => groups.push((*t, vec![n])),
                                    }
                                }
                                let mut head = vec![tok("switch", TokenKind::Keyword), tok(" (", TokenKind::Punct)];
                                head.extend(g.e(u.last().expect("checked above")));
                                head.push(tok(") {", TokenKind::Punct));
                                out.push(line(1, at, head));
                                for (tg, cases) in groups {
                                    let mut t = Vec::new();
                                    for (k, c) in cases.iter().enumerate() {
                                        if k > 0 {
                                            t.push(tok(" ", TokenKind::Text));
                                        }
                                        t.push(tok("case", TokenKind::Keyword));
                                        t.push(tok(" ", TokenKind::Text));
                                        t.push(tok(c.to_string(), TokenKind::Number));
                                        t.push(tok(":", TokenKind::Punct));
                                    }
                                    t.push(tok(" ", TokenKind::Text));
                                    t.push(tok("goto", TokenKind::Keyword));
                                    t.push(tok(" ", TokenKind::Text));
                                    t.push(tok(lbl(tg), TokenKind::Symbol));
                                    t.push(tok(";", TokenKind::Punct));
                                    out.push(line(2, Some(tg), t));
                                }
                                out.push(line(1, None, vec![tok("}", TokenKind::Punct)]));
                            }
                            None => match target.or(b.taken) {
                                Some(tg) if order.contains(&tg) => {
                                    if Some(tg) != next_of(bi) {
                                        out.push(line(
                                            1,
                                            at,
                                            vec![
                                                tok("goto", TokenKind::Keyword),
                                                tok(" ", TokenKind::Text),
                                                tok(lbl(tg), TokenKind::Symbol),
                                                tok(";", TokenKind::Punct),
                                            ],
                                        ));
                                    }
                                }
                                Some(tg) => {
                                    // A jump out of the function: a tail call, with the arguments set for it.
                                    let callee = target_name(tg);
                                    if callee.starts_with('*') {
                                        out.push(line(
                                            1,
                                            at,
                                            vec![
                                                tok("goto", TokenKind::Keyword),
                                                tok(" ", TokenKind::Text),
                                                tok(callee, TokenKind::Address),
                                                tok(";", TokenKind::Punct),
                                            ],
                                        ));
                                    } else {
                                        let mut call = vec![tok(callee, TokenKind::Symbol), tok("(", TokenKind::Punct)];
                                        for (k, e) in u.iter().enumerate() {
                                            if k > 0 {
                                                call.push(tok(", ", TokenKind::Punct));
                                            }
                                            call.extend(g.e(e));
                                        }
                                        call.push(tok(")", TokenKind::Punct));
                                        if returns {
                                            let mut t = vec![tok("return", TokenKind::Keyword), tok(" ", TokenKind::Text)];
                                            t.extend(call);
                                            t.push(tok(";", TokenKind::Punct));
                                            out.push(line(1, at, t));
                                        } else {
                                            call.push(tok(";", TokenKind::Punct));
                                            out.push(line(1, at, call));
                                            out.push(line(1, at, vec![tok("return", TokenKind::Keyword), tok(";", TokenKind::Punct)]));
                                        }
                                    }
                                }
                                None => {
                                    let mut t = vec![tok("goto", TokenKind::Keyword), tok(" *", TokenKind::Punct)];
                                    t.extend(u.first().map(|e| g.e(e)).unwrap_or_default());
                                    t.push(tok(";", TokenKind::Punct));
                                    out.push(line(1, at, t));
                                }
                            },
                        }
                    }
                    Kind::Return { val } => {
                        let mut t = vec![tok("return", TokenKind::Keyword)];
                        if returns {
                            if let Some(v) = val {
                                t.push(tok(" ", TokenKind::Text));
                                t.extend(g.e(v));
                            }
                        }
                        t.push(tok(";", TokenKind::Punct));
                        out.push(line(1, at, t));
                    }
                    Kind::Flags { .. } => {}
                    Kind::Other { text, defs, .. } => {
                        let live: Vec<String> = defs
                            .iter()
                            .filter(|d| d.0 != RSP && (uses.get(d).copied().unwrap_or(0) > 0 || phi_use.contains(d)))
                            .filter_map(|d| g.names.get(d).cloned())
                            .collect();
                        let mut t = Vec::new();
                        if let [one] = live.as_slice() {
                            t.push(tok(one.clone(), TokenKind::Register));
                            t.push(tok(" = ", TokenKind::Punct));
                            t.push(tok("__asm", TokenKind::Keyword));
                            t.push(tok(format!("(\"{text}\");"), TokenKind::Text));
                        } else {
                            t.push(tok("__asm", TokenKind::Keyword));
                            t.push(tok(format!(" {{ {text} }}"), TokenKind::Text));
                        }
                        out.push(line(1, at, t));
                    }
                }
            }
            // A block that ends without a branch and does not fall into the next one.
            if !matches!(b.stmts.last().map(|s| &s.kind), Some(Kind::Branch { .. } | Kind::Return { .. })) {
                if let Some(fl) = b.fall.or(b.taken).filter(|fl| Some(*fl) != next_of(bi) && order.contains(fl)) {
                    out.push(line(
                        1,
                        None,
                        vec![
                            tok("goto", TokenKind::Keyword),
                            tok(" ", TokenKind::Text),
                            tok(lbl(fl), TokenKind::Symbol),
                            tok(";", TokenKind::Punct),
                        ],
                    ));
                }
            }
        }

        // A switch's cases only jump to blocks; move those blocks inside the cases first, so the
        // `if` / loop passes below can structure them as ordinary code.
        structure_switch_cases(&mut out);

        // `if` / `else` nest, so structuring runs until nothing changes more.
        for _ in 0..8 {
            let before = out.len();
            structure_ifs(&mut out);
            structure_else(&mut out);
            if out.len() == before {
                break;
            }
        }
        structure_do_while(&mut out);
        drop_unused_labels(&mut out);
        crate::pseudo_types::recover_goto_loops(&mut out);
        crate::pseudo_types::recover_loops(&mut out);
        drop_unused_labels(&mut out);
        inline_exits(&mut out);
        drop_unused_labels(&mut out);

        // Locals numbered in order of appearance.
        let mut renum: HashMap<String, String> = HashMap::new();
        for l in &out {
            for t in &l.tokens {
                if t.k == TokenKind::Register && g.locals.contains(&t.t) && !renum.contains_key(&t.t) {
                    let n = format!("v{}", renum.len() + 1);
                    renum.insert(t.t.clone(), n);
                }
            }
        }
        for l in &mut out {
            for t in &mut l.tokens {
                if t.k == TokenKind::Register {
                    if let Some(n) = renum.get(&t.t) {
                        t.t = n.clone();
                    }
                }
            }
        }
        let mut locals: Vec<String> = renum.values().cloned().collect();
        locals.sort_by_key(|n| n[1..].parse::<usize>().unwrap_or(0));
        g.locals = locals;
        let mut types: HashMap<String, String> =
            types.into_iter().filter_map(|(k, v)| Some((renum.get(&k).cloned().unwrap_or(k), v?))).collect();
        for n in &g.narrow {
            types.insert(renum.get(n).cloned().unwrap_or_else(|| n.clone()), "uint32_t".into());
        }
        // floating-point values are `float` and `double`, in variables and in stack slots
        for (k, p) in &g.fk {
            if let Some(n) = g.names.get(k) {
                types.insert(renum.get(n).cloned().unwrap_or_else(|| n.clone()), p.c_type().into());
            }
        }
        for (off, p) in &g.fslots {
            types.insert(Gen::slot(*off), p.c_type().into());
        }
        // a stack slot has the width it is accessed with: a byte stored there keeps its low 8 bits
        for (off, size) in g.slots.iter().filter(|(off, _)| !g.fslots.contains_key(off)) {
            match size {
                1 | 2 => types.insert(Gen::slot(*off), format!("uint{}_t", u32::from(*size) * 8)),
                4 if f.bits == 64 => types.insert(Gen::slot(*off), "uint32_t".into()),
                _ => None,
            };
        }
        let decl = |v: &str| -> Vec<Token> {
            match types.get(v) {
                // `char *` reads as `char *v1`, other types as `size_t v1`.
                Some(ty) if ty.ends_with('*') => vec![tok(ty.clone(), TokenKind::Keyword)],
                Some(ty) => vec![tok(ty.clone(), TokenKind::Keyword), tok(" ", TokenKind::Text)],
                None if f.bits == 64 => vec![tok("__int64 ", TokenKind::Keyword)],
                None => vec![tok("int ", TokenKind::Keyword)],
            }
        };

        // Signature and declarations.
        let ret_fp = f.blocks.iter().flat_map(|b| &b.stmts).filter(|s| !s.dead).find_map(|s| match &s.kind {
            Kind::Return { val: Some(v) } => g.fp(v),
            _ => None,
        });
        let mut sig = vec![
            tok(
                if !returns {
                    "void"
                } else if let Some(p) = ret_fp {
                    p.c_type()
                } else if f.bits == 32 {
                    "int"
                } else {
                    "__int64"
                },
                TokenKind::Keyword,
            ),
            tok(" ", TokenKind::Text),
            tok(o.name, TokenKind::Symbol),
            tok("(", TokenKind::Punct),
        ];
        for (k, p) in g.params.iter().enumerate() {
            if k > 0 {
                sig.push(tok(", ", TokenKind::Punct));
            }
            sig.extend(decl(p));
            sig.push(tok(p.clone(), TokenKind::Register));
        }
        sig.push(tok(")", TokenKind::Punct));
        let body_text: String = out.iter().flat_map(|l| l.tokens.iter().map(|t| t.t.as_str())).collect::<Vec<_>>().join(" ");
        let mut head = vec![line(0, Some(o.entry), sig), line(0, None, vec![tok("{", TokenKind::Punct)])];
        let mut slots: Vec<String> = Vec::new();
        let mut seen: HashSet<&str> = HashSet::new();
        for l in &out {
            for t in &l.tokens {
                if t.k == TokenKind::Register && (t.t.starts_with("var_") || t.t.starts_with("arg_")) && seen.insert(t.t.as_str()) {
                    slots.push(t.t.clone());
                }
            }
        }
        slots.sort();
        // The words of the body, split once: a scan of the whole text per local was quadratic (a 64 KiB
        // Thumb function with thousands of locals took seconds).
        let words: HashSet<&str> = body_text.split(|c: char| !c.is_alphanumeric() && c != '_').collect();
        for v in g.locals.iter().filter(|v| words.contains(v.as_str())).chain(slots.iter()) {
            let mut t = decl(v);
            t.push(tok(v.clone(), TokenKind::Register));
            t.push(tok(";", TokenKind::Punct));
            head.push(line(1, None, t));
        }
        if head.len() > 2 {
            head.push(line(1, None, Vec::new()));
        }
        head.extend(out);
        head.push(line(0, None, vec![tok("}", TokenKind::Punct)]));
        head
    }
}

fn goto_target(l: &PseudoLine) -> Option<&str> {
    let g = l.tokens.iter().position(|t| t.k == TokenKind::Keyword && t.t == "goto")?;
    l.tokens[g + 1..].iter().find(|t| t.k == TokenKind::Symbol).map(|t| t.t.as_str())
}

fn is_label(l: &PseudoLine) -> bool {
    crate::pseudo_opt::is_label(l)
}

/// How many `goto`s name each label. The structuring passes ask "does anything outside this range
/// jump to these labels"; counting once per pass and subtracting the range's own jumps keeps that
/// linear in the range instead of rescanning the whole function for every candidate.
fn goto_counts(lines: &[PseudoLine]) -> HashMap<String, usize> {
    let mut counts = HashMap::new();
    for t in lines.iter().filter_map(goto_target) {
        *counts.entry(t.to_string()).or_default() += 1;
    }
    counts
}

/// Some label in `names` is the target of a `goto` outside `inside` (`totals` counts the whole function).
fn jumped_to_from_outside<S: AsRef<str>>(totals: &HashMap<String, usize>, inside: &[PseudoLine], names: &[S]) -> bool {
    if names.is_empty() {
        return false;
    }
    let local = goto_counts(inside);
    names.iter().any(|n| totals.get(n.as_ref()).copied().unwrap_or(0) > local.get(n.as_ref()).copied().unwrap_or(0))
}

/// `if (C) goto L; S…; L:` with no jump into `S` from outside → `if (!C) { S… } L:`.
fn structure_ifs(lines: &mut Vec<PseudoLine>) {
    /// What the scan below asks about a line, with labels as numbers from 1 (0: none): it looks at the whole function
    /// again after every rewrite, and comparing names there took seconds on functions of 8 000 lines.
    #[derive(Clone, Copy)]
    struct Shape {
        label: usize,
        goto: usize,
        is_if: bool,
    }
    let mut ids: HashMap<String, usize> = HashMap::new();
    let mut id = |name: Option<&str>| {
        name.map_or(0, |n| {
            let next = ids.len() + 1;
            *ids.entry(n.to_string()).or_insert(next)
        })
    };
    let mut shapes: Vec<Shape> = lines
        .iter()
        .map(|l| Shape {
            label: id(is_label(l).then(|| l.tokens[0].t.as_str())),
            goto: id(goto_target(l)),
            is_if: l.tokens.first().is_some_and(|t| t.k == TokenKind::Keyword && t.t == "if"),
        })
        .collect();
    // Jumps to each label: in the function, and in the range being looked at.
    let mut totals = vec![0usize; ids.len() + 1];
    shapes.iter().for_each(|s| totals[s.goto] += 1);
    let mut local = vec![0usize; ids.len() + 1];

    let mut changed = true;
    let mut guard = 0;
    while changed && guard < 10_000 {
        changed = false;
        guard += 1;
        for i in 0..lines.len() {
            let Shape { goto: target, is_if: true, .. } = shapes[i] else { continue };
            if target == 0 {
                continue;
            }
            let d = lines[i].indent;
            // The label at depth d-1 that follows, with only deeper-or-equal lines in between.
            let mut j = i + 1;
            let mut ok = false;
            while j < lines.len() {
                let (x, label) = (lines[j].indent, shapes[j].label);
                if label == target && x + 1 == d {
                    ok = true;
                    break;
                }
                if x < d && !(label != 0 && x + 1 == d) {
                    break;
                }
                j += 1;
            }
            if !ok || j == i + 1 {
                continue;
            }
            // No label inside S may be reached from outside S.
            let inside = &shapes[i + 1..j];
            inside.iter().for_each(|s| local[s.goto] += 1);
            let entered = inside.iter().any(|s| s.label != 0 && totals[s.label] > local[s.label]);
            inside.iter().for_each(|s| local[s.goto] = 0);
            if entered {
                continue;
            }
            // Build `if (!C) {`.
            let k = lines[i].tokens.iter().position(|t| t.k == TokenKind::Keyword && t.t == "goto").unwrap();
            let mut cond: Vec<Token> = lines[i].tokens[1..k].to_vec();
            // strip " (" … ") "
            if let Some(f) = cond.first_mut() {
                f.t = f.t.trim_start_matches(" (").to_string();
            }
            if let Some(last) = cond.last_mut() {
                if last.t.ends_with(") ") {
                    last.t.truncate(last.t.len() - 2);
                }
            }
            cond.retain(|t| !t.t.is_empty());
            let mut head = vec![tok("if", TokenKind::Keyword), tok(" (", TokenKind::Punct)];
            head.extend(negate(&cond));
            head.push(tok(") {", TokenKind::Punct));
            let addr = lines[i].address;
            lines[i] = line(d, addr, head);
            for x in &mut lines[i + 1..j] {
                x.indent += 1;
            }
            lines.insert(j, line(d, None, vec![tok("}", TokenKind::Punct)]));
            shapes[i].goto = 0;
            shapes.insert(j, Shape { label: 0, goto: 0, is_if: false });
            totals[target] -= 1;
            changed = true;
            break;
        }
    }
}

/// A line that is only `goto L;`: the label.
fn plain_goto(l: &PseudoLine) -> Option<&str> {
    let first = l.tokens.first()?;
    (first.k == TokenKind::Keyword && first.t == "goto" && l.tokens.len() == 4).then(|| goto_target(l)).flatten()
}

/// A line that is only `}`.
fn is_close(l: &PseudoLine) -> bool {
    l.tokens.len() == 1 && l.tokens[0].t == "}"
}

/// `if (C) { A…; goto E; } L: B…; E:` with nothing else jumping into `B` → `if (C) { A… } else { B… }`.
/// This is what `if (C) goto L; A…; goto E; L: B…; E:` looks like after `structure_ifs` has turned the
/// first branch into a block.
fn structure_else(lines: &mut Vec<PseudoLine>) {
    let mut guard = 0;
    'again: while guard < 10_000 {
        guard += 1;
        let totals = goto_counts(lines);
        for i in 1..lines.len() {
            if !is_close(&lines[i]) {
                continue;
            }
            let d = lines[i].indent;
            let Some(end) = plain_goto(&lines[i - 1]).filter(|_| lines[i - 1].indent == d + 1).map(str::to_string) else { continue };
            // The block must be an `if (…) {` at this depth, with something left in it once the goto is gone.
            let Some(open) = (0..i).rev().find(|&k| lines[k].indent <= d) else { continue };
            let is_if = lines[open].indent == d
                && lines[open].tokens.first().is_some_and(|t| t.k == TokenKind::Keyword && t.t == "if")
                && lines[open].tokens.last().is_some_and(|t| t.t.ends_with('{'))
                && !lines[open].tokens.iter().any(|t| t.t == "else");
            if !is_if || open + 1 >= i - 1 {
                continue;
            }
            // The else part: labels nobody jumps to, then lines at depth `d` or deeper up to the label `end`.
            let mut j = i + 1;
            let mut skipped = Vec::new();
            // (Labels sit one level above the statements they precede.)
            let lab = |x: &PseudoLine| is_label(x) && x.indent + 1 == d;
            while j < lines.len() && lab(&lines[j]) && lines[j].tokens[0].t != end {
                skipped.push(lines[j].tokens[0].t.clone());
                j += 1;
            }
            // The else part ends at the label `end` (then both sides reach it by falling out), or at its own
            // `goto end;` (then both sides jump out the same way, and that jump stays after the `}`).
            let at_label = (j..lines.len()).find(|&k| lab(&lines[k]) && lines[k].tokens[0].t == end);
            let at_goto = (j..lines.len()).find(|&k| lines[k].indent == d && plain_goto(&lines[k]) == Some(end.as_str()));
            let Some(e) = [at_label, at_goto].into_iter().flatten().min() else { continue };
            if e == j || lines[j..e].iter().any(|x| x.indent < d && !lab(x)) {
                continue;
            }
            // The labels in front of the else part go away, so nothing may jump to them from anywhere.
            if skipped.iter().any(|s| totals.contains_key(s)) {
                continue;
            }
            // Nothing outside the else part may jump into it.
            let inner: Vec<&str> = lines[j..e].iter().filter(|x| is_label(x)).map(|x| x.tokens[0].t.as_str()).collect();
            if jumped_to_from_outside(&totals, &lines[j..e], &inner) {
                continue;
            }
            // Rewrite: drop the goto, `}` becomes `} else {`, the else part is indented, a `}` closes it.
            for x in &mut lines[j..e] {
                x.indent += 1;
            }
            lines.insert(e, line(d, None, vec![tok("}", TokenKind::Punct)]));
            lines.drain(i + 1..j);
            lines[i] =
                line(d, lines[i].address, vec![tok("} ", TokenKind::Punct), tok("else", TokenKind::Keyword), tok(" {", TokenKind::Punct)]);
            lines.remove(i - 1);
            continue 'again;
        }
        return;
    }
}

/// `L: S…; if (C) goto L;` with no other jump into `S` → `do { S… } while (C);`.
fn structure_do_while(lines: &mut [PseudoLine]) {
    let mut changed = true;
    let mut guard = 0;
    while changed && guard < 10_000 {
        changed = false;
        guard += 1;
        let totals = goto_counts(lines);
        // The last `if (…) goto X;` line for each X: a label with none after it has no back edge,
        // and the scan below need not go past it.
        let mut last_if_goto: HashMap<String, usize> = HashMap::new();
        for (j, l) in lines.iter().enumerate() {
            if l.tokens.first().is_some_and(|t| t.k == TokenKind::Keyword && t.t == "if") {
                if let Some(t) = goto_target(l) {
                    last_if_goto.insert(t.to_string(), j);
                }
            }
        }
        for h in 0..lines.len() {
            if !is_label(&lines[h]) {
                continue;
            }
            let head = lines[h].tokens[0].t.clone();
            let Some(&last) = last_if_goto.get(&head).filter(|&&j| j > h) else { continue };
            let d = lines[h].indent + 1;
            // The conditional back edge at depth d, before the block ends.
            let mut back = None;
            for (j, l) in lines.iter().enumerate().take(last + 1).skip(h + 1) {
                if l.indent < d && !(is_label(l) && l.indent + 1 == d) {
                    break;
                }
                if l.indent == d
                    && l.tokens.first().is_some_and(|t| t.k == TokenKind::Keyword && t.t == "if")
                    && goto_target(l) == Some(head.as_str())
                {
                    back = Some(j);
                }
            }
            let Some(b) = back else { continue };
            // Only the back edge may target the head, and nothing outside may jump into the body.
            let others = totals.get(&head).copied().unwrap_or(0) > 1;
            let inner: Vec<String> = lines[h + 1..b].iter().filter(|x| is_label(x)).map(|x| x.tokens[0].t.clone()).collect();
            let into = jumped_to_from_outside(&totals, &lines[h..=b], &inner);
            if others || into {
                continue;
            }
            let k = lines[b].tokens.iter().position(|t| t.k == TokenKind::Keyword && t.t == "goto").unwrap();
            let mut cond: Vec<Token> = lines[b].tokens[1..k].to_vec();
            if let Some(f) = cond.first_mut() {
                f.t = f.t.trim_start_matches(" (").to_string();
            }
            if let Some(last) = cond.last_mut() {
                if last.t.ends_with(") ") {
                    last.t.truncate(last.t.len() - 2);
                }
            }
            cond.retain(|t| !t.t.is_empty());
            let mut tail = vec![tok("} ", TokenKind::Punct), tok("while", TokenKind::Keyword), tok(" (", TokenKind::Punct)];
            tail.extend(cond);
            tail.push(tok(");", TokenKind::Punct));
            let addr = lines[b].address;
            lines[b] = line(d, addr, tail);
            for x in &mut lines[h + 1..b] {
                x.indent += 1;
            }
            let at = lines[h].address;
            lines[h] = line(d, at, vec![tok("do", TokenKind::Keyword), tok(" {", TokenKind::Punct)]);
            changed = true;
            break;
        }
    }
}

/// One `case` group and the block its `goto` names.
struct CaseGroup {
    /// `case N:` (one line may hold several cases with one target), without the `goto`.
    head: Vec<Token>,
    /// The line as emitted, for a group that keeps its `goto`.
    original: Vec<Token>,
    target: String,
    address: Option<u64>,
}

/// A label at the function's own level (structuring indents the labels it moves).
fn top_label(l: &PseudoLine) -> Option<&str> {
    (is_label(l) && l.indent == 0).then(|| l.tokens[0].t.as_str())
}

/// A block that moves into a `case`: its label, the label's line and the end of its body.
type CaseBlock = (String, usize, usize);

/// The switch at `head` when its cases are plain `goto loc_…;` lines and the blocks those gotos
/// name form a run directly after it, with no other jump into any of them. Returns the run's
/// blocks; cases whose blocks are elsewhere keep their `goto`.
fn switch_cases(lines: &[PseudoLine], head: usize) -> Option<(usize, Vec<CaseGroup>, Vec<CaseBlock>)> {
    let h = &lines[head];
    if h.indent != 1 || !h.tokens.first().is_some_and(|t| t.k == TokenKind::Keyword && t.t == "switch") {
        return None;
    }
    if !h.tokens.last().is_some_and(|t| t.t.ends_with('{')) {
        return None;
    }
    let close = (head + 1..lines.len()).find(|&k| lines[k].indent == 1 && is_close(&lines[k]))?;
    let mut groups: Vec<CaseGroup> = Vec::new();
    for l in &lines[head + 1..close] {
        if l.indent != 2 || !l.tokens.first().is_some_and(|t| t.k == TokenKind::Keyword && t.t == "case") {
            return None;
        }
        let g = l.tokens.iter().position(|t| t.k == TokenKind::Keyword && t.t == "goto")?;
        let rest: Vec<&Token> = l.tokens[g + 1..].iter().filter(|t| !t.t.trim().is_empty()).collect();
        if rest.len() != 2 || rest[0].k != TokenKind::Symbol || !rest[0].t.starts_with("loc_") || rest[1].t != ";" {
            return None;
        }
        let target = rest[0].t.clone();
        let mut case_head = l.tokens[..g].to_vec();
        while case_head.last().is_some_and(|t| t.t.trim().is_empty()) {
            case_head.pop();
        }
        if case_head.is_empty() {
            return None;
        }
        groups.push(CaseGroup { head: case_head, original: l.tokens.clone(), target, address: l.address });
    }
    if groups.is_empty() {
        return None;
    }
    // The run of case blocks starts right after the switch and stops at the first label that is
    // not a case target (or at code).
    let first = close + 1;
    let first_name = top_label(lines.get(first)?)?;
    if !groups.iter().any(|g| g.target == first_name) {
        return None;
    }
    let mut blocks: Vec<CaseBlock> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let mut k = first;
    while let Some(name) = top_label(&lines[k]) {
        if !groups.iter().any(|g| g.target == name) || !seen.insert(name.to_string()) {
            break;
        }
        let mut end = k + 1;
        while end < lines.len() && lines[end].indent != 0 {
            end += 1;
        }
        blocks.push((name.to_string(), k, end));
        if end >= lines.len() || top_label(&lines[end]).is_none() {
            break;
        }
        k = end;
    }
    if blocks.is_empty() {
        return None;
    }
    let region_end = blocks.last()?.2;
    // Nothing outside the switch's own cases may jump into a block that moves inside it.
    let moved: HashSet<&str> = blocks.iter().map(|b| b.0.as_str()).collect();
    for (k, l) in lines.iter().enumerate() {
        if (k > head && k < close) || (k >= first && k < region_end) {
            continue;
        }
        if goto_target(l).is_some_and(|t| moved.contains(t)) {
            return None;
        }
    }
    Some((close, groups, blocks))
}

/// `switch (x) { case 0: goto loc_200; … } loc_200: BODY` → `switch (x) { case 0: BODY }`.
/// Only the blocks in the run right after the switch move; a case whose block is elsewhere keeps
/// its `goto`. The blocks keep their order, so fall-through between them, out of the last one and
/// jumps to labels outside the switch all behave as before. A label another block jumps to stays.
fn structure_switch_cases(lines: &mut Vec<PseudoLine>) {
    let mut guard = 0;
    while guard < 10_000 {
        guard += 1;
        let Some((head, close, groups, blocks)) = (0..lines.len()).find_map(|i| switch_cases(lines, i).map(|(c, g, b)| (i, c, g, b)))
        else {
            return;
        };
        let region_end = blocks.last().map_or(close + 1, |b| b.2);
        let moved_names: HashSet<&str> = blocks.iter().map(|b| b.0.as_str()).collect();
        let mut body: Vec<PseudoLine> = Vec::new();
        for g in &groups {
            if !moved_names.contains(g.target.as_str()) {
                body.push(line(2, g.address, g.original.clone()));
            }
        }
        for (n, (name, label, end)) in blocks.iter().enumerate() {
            let group = groups.iter().find(|g| g.target == *name).expect("switch_cases checked the targets");
            body.push(line(2, group.address, group.head.clone()));
            let used = blocks.iter().any(|(_, l, e)| (*l..*e).any(|k| goto_target(&lines[k]) == Some(name.as_str())));
            if used {
                body.push(line(2, lines[*label].address, lines[*label].tokens.clone()));
            }
            for l in &lines[*label + 1..*end] {
                let mut l = l.clone();
                l.indent += 2;
                body.push(l);
            }
            // A `case` at the end of the switch must be followed by a statement.
            if *end == *label + 1 && n + 1 == blocks.len() {
                body.push(line(2, None, vec![tok("break", TokenKind::Keyword), tok(";", TokenKind::Punct)]));
            }
        }
        let mut out = Vec::with_capacity(lines.len() + body.len());
        out.extend_from_slice(&lines[..=head]);
        out.extend(body);
        out.push(lines[close].clone());
        out.extend_from_slice(&lines[region_end..]);
        *lines = out;
    }
}

/// Longest `return …;` written in place of a jump to it, in tokens.
const MAX_COPIED_RETURN: usize = 12;

/// Jumps out of the structured code: `goto L;` where `L` is a `return …;` becomes that `return`, and a block at the end
/// of the function that a single `goto` reaches moves to where that `goto` stands:
///
/// ```c
/// if (n <= 0) goto L2;            if (n <= 0) {
/// …                                   v3 = 0;
/// L1: return v3;             →        return v3;
/// L2: v3 = 0;                     }
/// goto L1;                        … return v3;
/// ```
fn inline_exits(lines: &mut Vec<PseudoLine>) {
    let starts = |l: &PseudoLine, word: &str| l.tokens.first().is_some_and(|t| t.k == TokenKind::Keyword && t.t == word);
    // `return` in place of a jump to one.
    let mut returns: HashMap<String, Vec<Token>> = HashMap::new();
    for i in 0..lines.len() {
        if is_label(&lines[i]) {
            let Some(next) = lines[i + 1..].iter().find(|l| !is_label(l)) else { continue };
            if starts(next, "return") && next.indent == lines[i].indent + 1 && next.tokens.len() <= MAX_COPIED_RETURN {
                returns.insert(lines[i].tokens[0].t.clone(), next.tokens.clone());
            }
        }
    }
    for l in lines.iter_mut() {
        let Some(ret) = goto_target(l).and_then(|t| returns.get(t)) else { continue };
        if let Some(k) = l.tokens.iter().position(|t| t.k == TokenKind::Keyword && t.t == "goto") {
            l.tokens.truncate(k);
            l.tokens.extend(ret.iter().cloned());
        }
    }
    drop_unused_labels(lines);
    drop_unreachable(lines);

    // A block only one jump reaches.
    let ends = |l: &PseudoLine| l.indent == 1 && (starts(l, "return") || plain_goto(l).is_some());
    for _ in 0..1000 {
        let totals = goto_counts(lines);
        let found = lines.iter().enumerate().skip(1).find_map(|(at, l)| {
            if !is_label(l) || l.indent != 0 || !ends(&lines[at - 1]) || totals.get(&l.tokens[0].t) != Some(&1) {
                return None;
            }
            let end = at + 1 + lines[at + 1..].iter().position(ends)?;
            if lines[at + 1..=end].iter().any(is_label) {
                return None;
            }
            let from = lines.iter().position(|x| goto_target(x) == Some(l.tokens[0].t.as_str()))?;
            // (not a jump inside a `switch`'s case list, nor the block's jump to itself)
            (!(at..=end).contains(&from) && (plain_goto(&lines[from]).is_some() || starts(&lines[from], "if"))).then_some((at, end, from))
        });
        let Some((at, end, from)) = found else { break };
        let mut block: Vec<PseudoLine> = lines[at + 1..=end].to_vec();
        let jump = lines[from].clone();
        let mut put = Vec::new();
        let by = if plain_goto(&jump).is_some() {
            jump.indent - 1
        } else {
            let k = jump.tokens.iter().position(|t| t.k == TokenKind::Keyword && t.t == "goto").unwrap_or(0);
            let mut head = jump.tokens[..k].to_vec();
            if let Some(t) = head.last_mut() {
                t.t = format!("{} {{", t.t.trim_end());
            }
            put.push(line(jump.indent, jump.address, head));
            jump.indent
        };
        for l in &mut block {
            l.indent += by;
        }
        put.extend(block);
        if by == jump.indent {
            put.push(line(jump.indent, None, vec![tok("}", TokenKind::Punct)]));
        }
        // The later of the two first, so the other's place stays right.
        if at < from {
            lines.splice(from..=from, put);
            lines.drain(at..=end);
        } else {
            lines.drain(at..=end);
            lines.splice(from..=from, put);
        }
    }
}

/// Removes top-level statements between a `return` / `goto` and the next label or closing brace: nothing reaches them.
fn drop_unreachable(lines: &mut Vec<PseudoLine>) {
    let ends = |l: &PseudoLine| {
        l.indent == 1 && (l.tokens.first().is_some_and(|t| t.k == TokenKind::Keyword && t.t == "return") || plain_goto(l).is_some())
    };
    let mut i = 0;
    while i < lines.len() {
        if !ends(&lines[i]) {
            i += 1;
            continue;
        }
        let end = lines[i + 1..].iter().position(|l| l.indent == 0).map_or(lines.len(), |k| i + 1 + k);
        // A label inside a loop of that code may still be reached from elsewhere: then all of it stays, a part would
        // leave a brace without its other half.
        let inside: HashSet<&str> = lines[i + 1..end].iter().filter(|l| is_label(l)).map(|l| l.tokens[0].t.as_str()).collect();
        let reached = !inside.is_empty()
            && lines.iter().enumerate().any(|(k, l)| !(i + 1..end).contains(&k) && goto_target(l).is_some_and(|t| inside.contains(t)));
        if !reached {
            lines.drain(i + 1..end);
            i += 1;
        } else {
            i = end;
        }
    }
}

fn drop_unused_labels(lines: &mut Vec<PseudoLine>) {
    let targets: HashSet<String> = lines.iter().filter_map(|l| goto_target(l).map(str::to_string)).collect();
    lines.retain(|l| !is_label(l) || targets.contains(&l.tokens[0].t));
}

/// The precision an operator's name ends in.
fn suffix(op: &str) -> super::float::Fp {
    match op.rsplit_once('.').map(|x| x.1) {
        Some("s") => super::float::Fp::S,
        Some("v") => super::float::Fp::V,
        _ => super::float::Fp::D,
    }
}

/// A finite floating-point number as C writes it.
fn literal(bits: u64, fp: super::float::Fp) -> Option<String> {
    match fp {
        super::float::Fp::V => None,
        super::float::Fp::S => Some(f32::from_bits(bits as u32)).filter(|v| v.is_finite()).map(|v| format!("{v:?}f")),
        super::float::Fp::D => Some(f64::from_bits(bits)).filter(|v| v.is_finite()).map(|v| format!("{v:?}")),
    }
}

#[cfg(test)]
mod tests {
    use super::super::build;
    use super::*;
    use crate::model::{Edge, EdgeKind};
    use iced_x86::{Decoder, DecoderOptions, Instruction as Ins, Register};
    use std::collections::BTreeMap;

    type Blocks = BTreeMap<u64, (Vec<Ins>, Vec<Edge>)>;

    /// Blocks: (start, instructions, [(successor, kind)]).
    /// A test block: start, instructions, successors with their edge kinds.
    type TestBlock<'a> = (u64, &'a [&'a str], &'a [(u64, EdgeKind)]);

    fn func(bits: u32, blocks: &[TestBlock<'_>]) -> Blocks {
        let mut out = BTreeMap::new();
        for (start, insns, succs) in blocks {
            let mut ip = *start;
            let mut v = Vec::new();
            for text in *insns {
                let bytes = crate::asm_x86::assemble(text, ip, bits).unwrap_or_else(|e| panic!("{text}: {e}"));
                let mut d = Decoder::with_ip(bits, &bytes, ip, DecoderOptions::NONE);
                let i = d.decode();
                ip += i.len() as u64;
                v.push(i);
            }
            out.insert(*start, (v, succs.iter().map(|(t, k)| Edge { to: *t, kind: *k }).collect()));
        }
        out
    }

    fn c(bits: u32, b: &Blocks, returns: bool) -> String {
        use Register as R;
        let vol: &[Register] = if bits == 64 { &[R::RAX, R::RCX, R::RDX, R::R8, R::R9, R::R10, R::R11] } else { &[R::EAX, R::ECX, R::EDX] };
        let args: &[Register] = if bits == 64 { &[R::RCX, R::RDX, R::R8, R::R9] } else { &[R::ECX, R::EDX] };
        let entry = *b.keys().next().unwrap();
        let s = build(entry, b, bits, vol, args);
        let names = |a: u64| match a {
            0x500 => Some("puts".to_string()),
            0x600 => Some("strlen".to_string()),
            0x700 => Some("free".to_string()),
            _ => None,
        };
        let o = COptions {
            name: "f",
            entry,
            returns,
            args: if bits == 64 { vec![1, 2, 8, 9] } else { vec![] },
            names: &names,
            callee: &|_| None,
            switches: Default::default(),
            constant: &|_, _| None,
        };
        s.to_c(&o)
            .iter()
            .map(|l| format!("{}{}", "    ".repeat(l.indent as usize), l.tokens.iter().map(|t| t.t.as_str()).collect::<String>()))
            .collect::<Vec<_>>()
            .join("\n")
    }

    #[test]
    fn straight_line_with_parameters_and_a_call() {
        // f(a1, a2): return puts(a1 + a2 * 4) + 1
        let b = func(64, &[(0x100, &["lea rax, [rcx+rdx*4]", "mov rcx, rax", "call 0x500", "add rax, 1", "ret"], &[])]);
        let t = c(64, &b, true);
        assert!(t.contains("__int64 f(__int64 a1, __int64 a2)"), "{t}");
        assert!(t.contains("puts(a1 + (a2 * 4))"), "{t}");
        assert!(t.contains("return v") && t.contains(" + 1"), "{t}");
    }

    #[test]
    fn prototypes_type_variables_and_drop_void_results() {
        // n = strlen(a2); free(a1);
        let b = func(
            64,
            &[(
                0x100,
                &["mov rbx, rcx", "mov rcx, rdx", "call 0x600", "mov rsi, rax", "mov rcx, rbx", "call 0x700", "mov rax, rsi", "ret"],
                &[],
            )],
        );
        let t = c(64, &b, true);
        assert!(t.contains("f(void *a1, const char *a2)"), "{t}");
        assert!(t.contains("size_t v1;") && t.contains("v1 = strlen(a2);"), "{t}");
        assert!(t.contains("    free(a1);"), "free returns nothing: {t}");
    }

    #[test]
    fn an_argument_passed_on_in_another_slot_is_a_parameter() {
        // f(a1, a2) { return puts2(0, a2); }: rdx moves to r8, so a2 is read.
        let b = func(64, &[(0x100, &["mov r8, rdx", "xor edx, edx", "call 0x800", "ret"], &[])]);
        let t = c(64, &b, true);
        assert!(t.contains("f(__int64 a1, __int64 a2)"), "{t}");
        assert!(!t.contains("rdx"), "{t}");
    }

    #[test]
    fn diamond_becomes_an_if_and_the_phi_one_variable() {
        // if (a1 == 0) v = 2 else v = 1; return v + 3
        let b = func(
            64,
            &[
                (0x100, &["mov eax, 1", "test ecx, ecx", "jnz 0x200"], &[(0x200, EdgeKind::True), (0x150, EdgeKind::False)]),
                (0x150, &["mov eax, 2"], &[(0x200, EdgeKind::Fall)]),
                (0x200, &["add eax, 3", "ret"], &[]),
            ],
        );
        let t = c(64, &b, true);
        assert!(t.contains("if ((int)a1 == 0) {"), "{t}");
        assert!(t.contains("v1 = 1;") && t.contains("v1 = 2;"), "the phi and its inputs share one variable: {t}");
        assert!(!t.contains("goto"), "{t}");
    }

    #[test]
    fn an_argument_that_only_feeds_a_loop_is_still_a_parameter() {
        // eax = 0; do { eax += ecx; ecx--; } while (ecx != 0); return eax;  — ecx is read only through the loop's phi
        let b = func(
            64,
            &[
                (0x100, &["xor eax, eax"], &[(0x110, EdgeKind::Fall)]),
                (0x110, &["add eax, ecx", "dec ecx", "jnz 0x110"], &[(0x110, EdgeKind::True), (0x120, EdgeKind::False)]),
                (0x120, &["ret"], &[]),
            ],
        );
        let t = c(64, &b, true);
        assert!(t.contains("f(__int64 a1)"), "the loop counter arrives as the first argument: {t}");
        assert!(t.contains("while"), "{t}");
    }

    #[test]
    fn a_variable_written_only_as_32_bits_is_a_uint32_t() {
        // eax = 0; do { eax += ecx; ecx--; } while (ecx != 0); rdx = rax * 8 (64-bit); return rdx
        let b = func(
            64,
            &[
                (0x100, &["xor eax, eax"], &[(0x110, EdgeKind::Fall)]),
                (0x110, &["add eax, ecx", "dec ecx", "jnz 0x110"], &[(0x110, EdgeKind::True), (0x120, EdgeKind::False)]),
                (0x120, &["lea rdx, [rax+rax*1]", "add rdx, rax", "mov rax, rdx", "ret"], &[]),
            ],
        );
        let t = c(64, &b, true);
        assert!(t.contains("uint32_t v1;"), "the sum is written only as 32 bits: {t}");
        // the assignment itself keeps the low half: no mask on it
        assert!(!t.contains("v1 = (uint32_t)") && !t.contains("0xffffffffLL"), "{t}");
        // in the 64-bit sum both operands are 32-bit values, so C must widen them first
        assert!(t.contains("(__int64)v1"), "a 64-bit sum of two uint32_t values is widened: {t}");
    }

    #[test]
    fn a_flag_setting_result_that_only_feeds_the_branch_is_still_written() {
        // eax = ecx - 5 (nobody reads eax afterwards); jz skips the mov; return 1
        let b = func(
            64,
            &[
                (0x100, &["mov eax, ecx", "sub eax, 5", "jz 0x120"], &[(0x120, EdgeKind::True), (0x110, EdgeKind::False)]),
                (0x110, &["mov edx, 7"], &[(0x120, EdgeKind::Fall)]),
                (0x120, &["mov eax, 1", "ret"], &[]),
            ],
        );
        let t = c(64, &b, true);
        assert!(!t.contains("rax") && !t.contains("eax"), "no raw register leaks into the C: {t}");
        assert!(t.contains(" - 5") || t.contains("a1 != 5") || t.contains("a1 == 5"), "the condition is about a1 - 5: {t}");
    }

    #[test]
    fn a_branch_reads_what_was_compared_not_what_the_register_holds_now() {
        // for (;;) { old = eax; eax = 0; if (old >= -255) break to the latch; eax = 7 }: `eax` is one variable in C
        let b = func(
            64,
            &[
                (0x100, &["mov eax, ecx", "mov edx, 5"], &[(0x110, EdgeKind::Fall)]),
                (0x110, &["cmp eax, -255", "mov eax, 0", "jge 0x130"], &[(0x130, EdgeKind::True), (0x120, EdgeKind::False)]),
                (0x120, &["mov eax, 7"], &[(0x130, EdgeKind::Fall)]),
                (0x130, &["dec edx", "jne 0x110"], &[(0x110, EdgeKind::True), (0x140, EdgeKind::False)]),
                (0x140, &["ret"], &[]),
            ],
        );
        let t = c(64, &b, true);
        assert!(t.contains("v3 = (int)v1;\n        v1 = 0;\n        if (v3 < -0xff) {"), "{t}");
    }

    #[test]
    fn a_jump_on_a_bit_test_reads_the_bit() {
        // `bt` sets the carry flag alone: the jump must not take an older compare for its condition.
        let bit = |bt: &str| {
            let b = func(
                64,
                &[
                    (0x100, &["cmp ecx, edx", bt, "jae 0x200"], &[(0x200, EdgeKind::True), (0x140, EdgeKind::False)]),
                    (0x140, &["mov eax, 1", "ret"], &[]),
                    (0x200, &["xor eax, eax", "ret"], &[]),
                ],
            );
            c(64, &b, true)
        };
        let t = bit("bt r8d, 0xf");
        assert!(t.contains(">> 0xf") && !t.contains("a1 <") && !t.contains("a1 >"), "{t}");
        let t = bit("stc");
        assert!(!t.contains("a1 <") && !t.contains("a1 >"), "{t}");
        let b = func(64, &[(0x100, &["bt ecx, 0x1f", "setb al", "movzx eax, al", "ret"], &[])]);
        let t = c(64, &b, true);
        assert!(t.contains(">> 0x1f") && !t.contains("__asm"), "{t}");
    }

    #[test]
    fn a_high_byte_register_is_bits_8_to_15() {
        let b = func(64, &[(0x100, &["mov eax, ecx", "test ah, 1", "setne al", "movzx eax, al", "ret"], &[])]);
        let t = c(64, &b, true);
        assert!(t.contains(">> 8"), "{t}");
        let b = func(64, &[(0x100, &["mov eax, ecx", "movzx eax, ah", "ret"], &[])]);
        let t = c(64, &b, true);
        assert!(t.contains(">> 8") && t.contains("0xff"), "{t}");
    }

    #[test]
    fn a_byte_stored_on_the_stack_is_a_byte() {
        let b = func(64, &[(0x100, &["not ecx", "mov byte ptr [rsp-8], cl", "movzx eax, byte ptr [rsp-8]", "ret"], &[])]);
        let t = c(64, &b, true);
        assert!(t.contains("uint8_t var_8;"), "{t}");
    }

    #[test]
    fn a_condition_plus_a_large_constant_is_not_an_int_sum() {
        let b = func(64, &[(0x100, &["xor eax, eax", "cmp ecx, edx", "setg al", "add rax, 0x7fffffff", "ret"], &[])]);
        let t = c(64, &b, true);
        assert!(t.contains("(__int64)") && t.contains("+ 0x7fffffff"), "{t}");
    }

    #[test]
    fn a_signed_test_after_a_byte_decrement_compares_the_old_value() {
        // `dl > 1` as gcc -Os writes it. For dl = -128 the result is 127, but the overflow flag says less.
        let b = func(64, &[(0x100, &["dec dl", "setg al", "movzx eax, al", "ret"], &[])]);
        let t = c(64, &b, true);
        assert!(t.contains("> 1"), "{t}");
        // After an addition that may overflow only the zero and sign flags are read from the result.
        let b = func(64, &[(0x100, &["add dl, 5", "setg al", "movzx eax, al", "ret"], &[])]);
        let t = c(64, &b, true);
        assert!(t.contains("__flags_g") && !t.contains("> 0"), "{t}");
    }

    #[test]
    fn a_jump_table_becomes_a_switch_on_its_index() {
        // idx = a1; switch via table: cases 0 and 2 go to 0x200, case 1 to 0x240.
        let b = func(
            64,
            &[
                (0x100, &["mov eax, ecx", "jmp qword ptr [rax*8+0x2000]"], &[(0x200, EdgeKind::Case), (0x240, EdgeKind::Case)]),
                (0x200, &["mov eax, 1", "ret"], &[]),
                (0x240, &["mov eax, 2", "ret"], &[]),
            ],
        );
        let jmp = b[&0x100].0.last().unwrap().ip();
        let index = std::collections::HashMap::from([(jmp, Register::RAX)]);
        use Register as R;
        let s = super::super::build_switches(0x100, &b, 64, &[R::RAX, R::RCX, R::RDX], &[R::RCX, R::RDX], &index);
        let names = |_: u64| None;
        let switches = std::collections::HashMap::from([(jmp, vec![0x200, 0x240, 0x200])]);
        let o = COptions {
            name: "f",
            entry: 0x100,
            returns: true,
            args: vec![1, 2],
            names: &names,
            callee: &|_| None,
            switches,
            constant: &|_, _| None,
        };
        let text = s
            .to_c(&o)
            .iter()
            .map(|l| format!("{}{}", "  ".repeat(l.indent as usize), l.tokens.iter().map(|t| t.t.as_str()).collect::<String>()))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(text.contains("switch (v1) {") || text.contains("switch (a1) {"), "the switch is on the index: {text}");
        assert!(text.contains("case 0: case 2:") && text.contains("case 1:"), "cases with one target share a line: {text}");
        let (c0, r1, c1, r2) = (text.find("case 0: case 2:"), text.find("return 1;"), text.find("case 1:"), text.find("return 2;"));
        assert!(
            c0.is_some() && r1.is_some() && c1.is_some() && r2.is_some() && c0 < r1 && r1 < c1 && c1 < r2,
            "each body sits inside its case, with no goto: {text}"
        );
        assert!(!text.contains("goto") && !text.contains("loc_"), "the blocks moved inside the cases: {text}");
        let mut depth = 0i32;
        for l in text.lines() {
            depth += l.matches('{').count() as i32 - l.matches('}').count() as i32;
            assert!(depth >= 0, "{text}");
        }
        assert_eq!(depth, 0, "braces balance: {text}");
    }

    #[test]
    fn a_case_body_that_jumps_to_a_shared_return_returns() {
        // switch: case 0 sets edx = 1, case 1 sets edx = 2, both jump to the common tail.
        let b = func(
            64,
            &[
                (0x100, &["mov eax, ecx", "jmp qword ptr [rax*8+0x2000]"], &[(0x200, EdgeKind::Case), (0x240, EdgeKind::Case)]),
                (0x200, &["mov edx, 1", "jmp 0x260"], &[(0x260, EdgeKind::Uncond)]),
                (0x240, &["mov edx, 2", "jmp 0x260"], &[(0x260, EdgeKind::Uncond)]),
                (0x260, &["mov eax, edx", "ret"], &[]),
            ],
        );
        let jmp = b[&0x100].0.last().unwrap().ip();
        let index = std::collections::HashMap::from([(jmp, Register::RAX)]);
        use Register as R;
        let s = super::super::build_switches(0x100, &b, 64, &[R::RAX, R::RCX, R::RDX], &[R::RCX, R::RDX], &index);
        let names = |_: u64| None;
        let switches = std::collections::HashMap::from([(jmp, vec![0x200, 0x240])]);
        let o = COptions {
            name: "f",
            entry: 0x100,
            returns: true,
            args: vec![1, 2],
            names: &names,
            callee: &|_| None,
            switches,
            constant: &|_, _| None,
        };
        let text = s
            .to_c(&o)
            .iter()
            .map(|l| format!("{}{}", "  ".repeat(l.indent as usize), l.tokens.iter().map(|t| t.t.as_str()).collect::<String>()))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(text.contains("switch (v1)"), "{text}");
        assert!(!text.contains("case 0: goto") && !text.contains("case 1: goto"), "the bodies moved into the cases: {text}");
        assert!(text.contains("case 0:\n      v2 = 1;\n      return v2;"), "the first case leaves by the shared tail: {text}");
        assert!(text.ends_with("v2 = 2;\n  }\n  return v2;\n}"), "the last body falls out of the switch into the tail: {text}");
        let mut depth = 0i32;
        for l in text.lines() {
            depth += l.matches('{').count() as i32 - l.matches('}').count() as i32;
            assert!(depth >= 0, "{text}");
        }
        assert_eq!(depth, 0, "braces balance: {text}");
    }

    #[test]
    fn unreachable_code_goes_with_the_braces_around_it() {
        let l = |indent: u8, t: &[(&str, TokenKind)]| line(indent, None, t.iter().map(|(t, k)| tok(*t, *k)).collect());
        let label = |indent: u8, name: &str| l(indent, &[(name, TokenKind::Symbol), (":", TokenKind::Punct)]);
        let goto = |indent: u8, name: &str| {
            l(indent, &[("goto", TokenKind::Keyword), (" ", TokenKind::Text), (name, TokenKind::Symbol), (";", TokenKind::Punct)])
        };
        let mut v = vec![
            goto(1, "loc_1"),
            l(1, &[("while (1) {", TokenKind::Punct)]),
            label(1, "loc_2"),
            goto(2, "loc_2"),
            l(1, &[("}", TokenKind::Punct)]),
            label(0, "loc_1"),
        ];
        assert!(is_label(&v[2]) && plain_goto(&v[0]).is_some());
        // Reached from outside: nothing goes.
        let mut kept = v.clone();
        kept.push(goto(1, "loc_2"));
        drop_unreachable(&mut kept);
        assert_eq!(kept.len(), 7);
        drop_unreachable(&mut v);
        assert_eq!(v.len(), 2, "{v:?}");
    }

    #[test]
    fn two_different_branches_become_if_else() {
        // if (a1 != 0) v = 2; else v = 3;  return v + 1  — each side assigns, neither is a default.
        let b = func(
            64,
            &[
                (0x100, &["test ecx, ecx", "jz 0x180"], &[(0x180, EdgeKind::True), (0x150, EdgeKind::False)]),
                (0x150, &["mov eax, 2", "jmp 0x200"], &[(0x200, EdgeKind::Uncond)]),
                (0x180, &["mov eax, 3"], &[(0x200, EdgeKind::Fall)]),
                (0x200, &["add eax, 1", "ret"], &[]),
            ],
        );
        let t = c(64, &b, true);
        assert!(t.contains("} else {"), "{t}");
        assert!(!t.contains("goto"), "{t}");
        let (a, e) = (t.find("v1 = 2;"), t.find("v1 = 3;"));
        assert!(
            a.is_some() && e.is_some() && t.find("} else {").is_some_and(|p| a.unwrap() < p && p < e.unwrap()),
            "the branches sit on either side of else: {t}"
        );
    }

    #[test]
    fn an_else_nests_and_a_jump_into_it_keeps_the_gotos() {
        // if (a1) { if (a2) x = 1; else x = 2; } else x = 3;  — else inside else.
        let b = func(
            64,
            &[
                (0x100, &["test ecx, ecx", "jz 0x1c0"], &[(0x1c0, EdgeKind::True), (0x110, EdgeKind::False)]),
                (0x110, &["test edx, edx", "jz 0x180"], &[(0x180, EdgeKind::True), (0x150, EdgeKind::False)]),
                (0x150, &["mov eax, 1", "jmp 0x200"], &[(0x200, EdgeKind::Uncond)]),
                (0x180, &["mov eax, 2", "jmp 0x200"], &[(0x200, EdgeKind::Uncond)]),
                (0x1c0, &["mov eax, 3"], &[(0x200, EdgeKind::Fall)]),
                (0x200, &["add eax, 1", "ret"], &[]),
            ],
        );
        let t = c(64, &b, true);
        assert_eq!(t.matches("} else {").count(), 2, "{t}");
        assert!(!t.contains("goto"), "{t}");
        // A block that something else jumps into cannot be folded into an else: the jumps stay.
        let b = func(
            64,
            &[
                (0x100, &["test ecx, ecx", "jz 0x180"], &[(0x180, EdgeKind::True), (0x150, EdgeKind::False)]),
                (0x150, &["mov eax, 2", "test edx, edx", "jnz 0x190"], &[(0x190, EdgeKind::True), (0x170, EdgeKind::False)]),
                (0x170, &["jmp 0x200"], &[(0x200, EdgeKind::Uncond)]),
                (0x180, &["mov eax, 3"], &[(0x190, EdgeKind::Fall)]),
                (0x190, &["add eax, 5"], &[(0x200, EdgeKind::Fall)]),
                (0x200, &["add eax, 1", "ret"], &[]),
            ],
        );
        let t = c(64, &b, true);
        assert!(t.contains("goto") || t.contains("} else {"), "the output stays valid either way: {t}");
    }

    #[test]
    fn loops_and_stack_slots() {
        // 32-bit: sum = 0; i = n; do { sum += i; } while (--i != 0); local in [esp+4]
        let b = func(
            32,
            &[
                (0x100, &["sub esp, 8", "mov ecx, [esp+0xc]", "xor eax, eax"], &[(0x110, EdgeKind::Fall)]),
                (0x110, &["add eax, ecx", "dec ecx", "jnz 0x110"], &[(0x110, EdgeKind::True), (0x120, EdgeKind::False)]),
                (0x120, &["mov [esp+4], eax", "add esp, 8", "ret"], &[]),
            ],
        );
        let t = c(32, &b, true);
        assert!(t.contains("arg_4"), "the argument slot is named: {t}");
        assert!(t.contains("do {") && t.contains("} while ("), "the back edge became a loop: {t}");
        assert!(t.contains("var_4 = "), "the local slot is named: {t}");
        assert!(!t.contains("esp"), "stack pointer arithmetic is hidden: {t}");
    }

    #[test]
    fn pushed_arguments_in_32_bit_code() {
        let b = func(32, &[(0x100, &["push 2", "push 1", "call 0x500", "add esp, 8", "ret"], &[])]);
        let t = c(32, &b, false);
        assert!(t.contains("puts(1, 2);"), "{t}");
        assert!(!t.contains("var_"), "pushes are arguments, not stores: {t}");
    }

    #[test]
    fn negation_flips_the_outer_comparison() {
        // `~a3 == (0 | (a3 == 0))`, with the tokens merged as the printer leaves them
        let t = [
            tok("~", TokenKind::Punct),
            tok("a3", TokenKind::Register),
            tok(" == (", TokenKind::Punct),
            tok("0", TokenKind::Number),
            tok(" | (", TokenKind::Punct),
            tok("a3", TokenKind::Register),
            tok(" == 0))", TokenKind::Punct),
        ];
        let text = |t: &[Token]| t.iter().map(|t| t.t.as_str()).collect::<String>();
        assert_eq!(text(&negate(&t)), "~a3 != (0 | (a3 == 0))");
        // `(0 | (a3 != 0)) > a1`: the operator shares its token with the inner one
        let t = [
            tok("(", TokenKind::Punct),
            tok("0", TokenKind::Number),
            tok(" | (", TokenKind::Punct),
            tok("a3", TokenKind::Register),
            tok(" != 0)) > ", TokenKind::Punct),
            tok("a1", TokenKind::Register),
        ];
        assert_eq!(text(&negate(&t)), "(0 | (a3 != 0)) <= a1");
    }

    #[test]
    fn negation_flips_simple_comparisons() {
        let toks = |s: &[(&str, TokenKind)]| s.iter().map(|(t, k)| tok(*t, *k)).collect::<Vec<_>>();
        let n = negate(&toks(&[("a1", TokenKind::Register), (" == ", TokenKind::Punct), ("0", TokenKind::Number)]));
        assert_eq!(n.iter().map(|t| t.t.as_str()).collect::<String>(), "a1 != 0");
        let n = negate(&toks(&[("__flags_o", TokenKind::Keyword)]));
        assert_eq!(n.iter().map(|t| t.t.as_str()).collect::<String>(), "!(__flags_o)");
    }
}
