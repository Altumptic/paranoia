//! PowerPC (32- and 64-bit) lifting into the SSA IR.
//!
//! `r3` is variable 0 and `r1`, the stack pointer, is variable 4 (`r4` takes 1 and `r0` takes 3). `lr`, `ctr` and the
//! carry are variables too. Each of the eight condition fields is a pair of hidden variables with the operands of
//! the compare that set it; whether that compare was signed is followed through the blocks, because a branch on
//! `lt` means `<` on signed or on unsigned values depending on it.

use crate::switch::Switch;
use std::collections::{BTreeMap, HashMap};

use super::a64::{sign_extend, sx32, zx32};
use super::float::{self, Fp};
use super::lower::{
    assign, bin, choose, jump_if, lower, plus, reaching, rotl, text_of, truth, un, use_of, Compared, Cond, Item, Items, CARRY, TEMP,
};
use super::{build_lifted, Expr, Isa, Kind, SsaFunction, Var, RSP};
use crate::model::Edge;
use crate::ppc::{Insn, Op};

const LR: Var = 34;
const CTR: Var = 35;
/// The operands of the compare that set condition field `n`: variables `40 + 2n` and `41 + 2n`.
const CR: Var = 40;

/// Argument registers `r3`–`r10`, as variables.
pub(crate) const ARGS: [Var; 8] = [0, 1, 5, 6, 7, 8, 9, 10];

/// The registers a call may change besides `r3`: `r0`, `r4`–`r12`.
const CLOBBERED: [u8; 10] = [0, 4, 5, 6, 7, 8, 9, 10, 11, 12];

/// `r14`–`r31`, `lr`, and the 64-bit ABI's table pointer `r2`: what a function saves.
pub(super) const SAVED: &[Var] = &[2, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, LR];

/// The variable of register `n`: `r3` ↔ 0, `r1` ↔ 4.
fn var(n: u8) -> Var {
    match n {
        3 => 0,
        0 => 3,
        1 => RSP,
        4 => 1,
        n => n,
    }
}

const NAMES: [&str; 32] = [
    "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15", "r16", "r17", "r18", "r19",
    "r20", "r21", "r22", "r23", "r24", "r25", "r26", "r27", "r28", "r29", "r30", "r31",
];
const CR_NAMES: [&str; 16] =
    ["cr0a", "cr0b", "cr1a", "cr1b", "cr2a", "cr2b", "cr3a", "cr3b", "cr4a", "cr4b", "cr5a", "cr5b", "cr6a", "cr6b", "cr7a", "cr7b"];

pub(super) fn name(v: Var) -> &'static str {
    match v {
        LR => "lr",
        CTR => "ctr",
        CARRY => "ca",
        0 => "r3",
        1 => "r4",
        3 => "r0",
        RSP => "r1",
        v if v < 32 => NAMES[usize::from(v)],
        v => v.checked_sub(CR).and_then(|k| CR_NAMES.get(usize::from(k))).copied().unwrap_or("r?"),
    }
}

/// Decoded blocks of a function: start → (instructions with their addresses, edges).
pub(crate) type Blocks = BTreeMap<u64, (Vec<(u64, Insn)>, Vec<Edge>)>;

type Fields = [Compared; 8];

fn reg(n: u8) -> Expr {
    use_of(var(n))
}

/// The base of an address: `r0` there means the number 0.
fn base(n: u8) -> Expr {
    if n == 0 {
        Expr::Const(0)
    } else {
        reg(n)
    }
}

/// The 32-bit mask with bits `mb` to `me` set, counted from the top; it wraps when `mb` is past `me`.
fn mask32(mb: i64, me: i64) -> i64 {
    let from = 0xffff_ffffu32 >> (mb & 31);
    let to = 0xffff_ffffu32 << (31 - (me & 31));
    i64::from(if mb <= me { from & to } else { from | to })
}

fn is_const(e: &Expr, v: i64) -> bool {
    matches!(e, Expr::Const(c) if *c == v)
}

struct Lifter {
    wide: bool,
}

impl Lifter {
    fn width(&self) -> u8 {
        if self.wide {
            64
        } else {
            32
        }
    }

    fn def(&self, rd: u8, e: Expr) -> Vec<Kind> {
        vec![assign(var(rd), self.width(), e)]
    }

    fn sx(&self, e: Expr) -> Expr {
        if self.wide {
            sx32(e)
        } else {
            e
        }
    }

    fn zx(&self, e: Expr) -> Expr {
        if self.wide {
            zx32(e)
        } else {
            e
        }
    }

    fn set_field(&self, n: u8, a: Expr, b: Expr) -> Vec<Kind> {
        vec![assign(CR + 2 * n, self.width(), a), assign(CR + 2 * n + 1, self.width(), b)]
    }

    /// The condition `lt` / `gt` / `eq` / `so` (or its opposite) of field `n`.
    fn field(&self, n: u8, name: &str, fields: &Fields) -> Cond {
        let (a, b) = (use_of(CR + 2 * n), use_of(CR + 2 * n + 1));
        let cc = match (name, fields[usize::from(n)]) {
            ("eq", s) if s != Compared::Unknown => "e",
            ("ne", s) if s != Compared::Unknown => "ne",
            ("lt", Compared::Signed) => "l",
            ("ge", Compared::Signed) => "ge",
            ("gt", Compared::Signed) => "g",
            ("le", Compared::Signed) => "le",
            ("lt", Compared::Unsigned) => "b",
            ("ge", Compared::Unsigned) => "ae",
            ("gt", Compared::Unsigned) => "a",
            ("le", Compared::Unsigned) => "be",
            _ => {
                // A field nothing modelled set (a floating-point compare): the condition is only named.
                let (not, name) = match name {
                    "ge" => ("not_", "lt"),
                    "le" => ("not_", "gt"),
                    "ne" => ("not_", "eq"),
                    "ns" => ("not_", "so"),
                    other => ("", other),
                };
                return Cond { cc: format!("{not}cr{n}_{name}"), a: Expr::Const(0), b: Expr::Const(0) };
            }
        };
        Cond { cc: cc.into(), a, b }
    }

    fn generic(&self, i: &Insn) -> Vec<Kind> {
        let m = i.mnemonic.as_str();
        let reads_first = m.starts_with("st")
            || m.starts_with("mt")
            || m.starts_with("dc")
            || m.starts_with("ic")
            || m.starts_with("tw")
            || m.starts_with("td")
            || m.starts_with("cmp");
        let (mut reads, mut writes) = (Vec::new(), Vec::new());
        for (k, op) in i.ops.iter().enumerate() {
            match *op {
                Op::Reg(r) if k == 0 && !reads_first => writes.push(var(r)),
                Op::Reg(r) => reads.push(var(r)),
                Op::Mem(_, r) if r != 0 => reads.push(var(r)),
                _ => {}
            }
        }
        // An update form (`lfdu`, `stwux`) also moves its base register.
        if m.trim_end_matches('x').ends_with('u') {
            if let Some(Op::Mem(_, r) | Op::Reg(r)) = i.ops.get(1) {
                writes.push(var(*r));
            }
        }
        writes.dedup();
        vec![text_of(text(i), reads, writes)]
    }

    fn call(&self, target: String, through: Option<Expr>) -> Kind {
        let args =
            through.into_iter().chain(ARGS.iter().map(|v| use_of(*v))).chain(float::args(Isa::Ppc).into_iter().map(use_of)).collect();
        let clobbers = CLOBBERED
            .iter()
            .map(|r| (var(*r), 0))
            .chain([(LR, 0), (CTR, 0), (CARRY, 0)])
            .chain(float::volatile(Isa::Ppc).into_iter().map(|v| (v, 0)))
            .collect();
        Kind::Call { target, args, ret: Some((0, 0)), clobbers }
    }

    fn load(&self, m: &str, addr: Expr) -> Option<Expr> {
        let l = |size| Expr::Load(size, Box::new(addr.clone()));
        Some(match m {
            "lbz" => l(1),
            "lhz" => l(2),
            "lha" => sign_extend(l(2), 16, self.width()),
            "lwz" => l(4),
            "lwa" => sx32(l(4)),
            "ld" => l(8),
            _ => return None,
        })
    }

    fn store_size(m: &str) -> Option<u8> {
        Some(match m {
            "stb" => 1,
            "sth" => 2,
            "stw" => 4,
            "std" => 8,
            _ => return None,
        })
    }

    /// Jumps, calls and returns, with the condition they run under.
    fn flow(&self, i: &Insn, fields: &Fields) -> Option<(Vec<Kind>, Option<Cond>)> {
        let m = i.mnemonic.as_str();
        let jump = |target| Kind::Branch { cond: None, uses: Vec::new(), target };
        let indirect = || Kind::Branch {
            cond: None,
            uses: std::iter::once(use_of(CTR)).chain(ARGS.iter().map(|v| use_of(*v))).collect(),
            target: None,
        };
        let back = || Kind::Return { val: Some(use_of(0)) };
        let done = |k: Kind| Some((vec![k], None));
        match m {
            "b" | "ba" => return done(jump(i.target)),
            "bl" | "bla" => return done(self.call(format!("sub_{:X}", i.target?), None)),
            "blr" => return done(back()),
            "bctr" => return done(indirect()),
            "bctrl" => return done(self.call("[ctr]".into(), Some(use_of(CTR)))),
            "blrl" => return done(self.call("[lr]".into(), Some(use_of(LR)))),
            // reads the program counter into `lr`
            "bcl" => return Some((vec![assign(LR, self.width(), Expr::Const(i.target? as i64))], None)),
            "bdnz" | "bdz" => {
                let mut k = vec![assign(CTR, self.width(), bin("-", use_of(CTR), Expr::Const(1)))];
                let c = Cond { cc: if m == "bdnz" { "ne" } else { "e" }.into(), a: use_of(CTR), b: Expr::Const(0) };
                k.extend(jump_if(c, i.target));
                return Some((k, None));
            }
            _ => {}
        }
        let name = m.strip_prefix('b')?.get(..2)?;
        if !matches!(name, "lt" | "gt" | "eq" | "so" | "ge" | "le" | "ne" | "ns") {
            return None;
        }
        let n = match i.ops.first() {
            Some(Op::Cr(n)) => *n,
            _ => 0,
        };
        let c = self.field(n, name, fields);
        Some(match &m[3..] {
            "" | "a" => (jump_if(c, i.target).to_vec(), None),
            "l" | "la" => (vec![self.call(format!("sub_{:X}", i.target?), None)], Some(c)),
            "lr" => (vec![back()], Some(c)),
            "ctr" => (vec![indirect()], Some(c)),
            "ctrl" => (vec![self.call("[ctr]".into(), Some(use_of(CTR)))], Some(c)),
            _ => return None,
        })
    }

    /// Scalar floating point. Every register holds a double; `fadds` and the like round their result to single, so
    /// their results are typed `float` and the loads `lfs` too.
    fn fp(&self, i: &Insn, fields: &mut Fields) -> Option<Vec<Kind>> {
        use Op::{Cr, FReg, Mem, Reg};
        let f = |n: u8| float::FPBASE + n;
        let u = |n: u8| use_of(f(n));
        let set = |n: u8, e: Expr| vec![assign(f(n), 64, e)];
        let m = i.mnemonic.strip_suffix('.').unwrap_or(&i.mnemonic);
        let (name, p) = match m.strip_suffix('s') {
            Some(n) if matches!(n, "fadd" | "fsub" | "fmul" | "fdiv" | "fsqrt" | "fmadd" | "fmsub" | "fnmadd" | "fnmsub") => (n, Fp::S),
            _ => (m, Fp::D),
        };
        let bin_op = |n: &str, a: Expr, b: Expr| Expr::Bin(float::op(n, p), Box::new(a), Box::new(b));
        match (name, i.ops.as_slice()) {
            ("lfs" | "lfd", [FReg(rd), Mem(off, b)]) => {
                Some(set(*rd, un(float::op("ld", if name == "lfs" { Fp::S } else { Fp::D }), plus(base(*b), *off))))
            }
            ("lfsx" | "lfdx", [FReg(rd), Reg(a), Reg(b)]) => {
                Some(set(*rd, un(float::op("ld", if name == "lfsx" { Fp::S } else { Fp::D }), bin("+", base(*a), reg(*b)))))
            }
            ("stfs" | "stfd", [FReg(rs), Mem(off, b)]) => {
                Some(vec![Kind::Store { size: if name == "stfs" { 4 } else { 8 }, addr: plus(base(*b), *off), val: u(*rs) }])
            }
            ("stfsx" | "stfdx", [FReg(rs), Reg(a), Reg(b)]) => {
                Some(vec![Kind::Store { size: if name == "stfsx" { 4 } else { 8 }, addr: bin("+", base(*a), reg(*b)), val: u(*rs) }])
            }
            ("fadd" | "fsub" | "fmul" | "fdiv", [FReg(d), FReg(a), FReg(b)]) => Some(set(*d, bin_op(&name[1..], u(*a), u(*b)))),
            ("fsqrt", [FReg(d), FReg(b)]) => Some(set(*d, un(float::op("sqrt", p), u(*b)))),
            // a * c ± b, as `fmadd d, a, c, b`
            ("fmadd" | "fmsub" | "fnmadd" | "fnmsub", [FReg(d), FReg(a), FReg(c), FReg(b)]) => {
                let addend = if matches!(name, "fmadd" | "fnmadd") { u(*b) } else { un(float::op("neg", p), u(*b)) };
                let sum = float::fma(p, u(*a), u(*c), addend);
                Some(set(*d, if name.starts_with("fn") { un(float::op("neg", p), sum) } else { sum }))
            }
            // conversions: a floating-point register holds the bits of the integer on one side
            ("fctiwz" | "fctiwuz" | "fctidz" | "fctiduz", [FReg(d), FReg(b)]) => {
                let to = match name {
                    "fctiwz" => "f2i",
                    "fctiwuz" => "f2u",
                    "fctidz" => "f2l",
                    _ => "f2ul",
                };
                Some(set(*d, un(float::op("from", Fp::D), un(float::op(to, Fp::D), u(*b)))))
            }
            ("fcfid" | "fcfidu" | "fcfids" | "fcfidus", [FReg(d), FReg(b)]) => {
                let from = if name.starts_with("fcfidu") { "ul2f" } else { "l2f" };
                let to = if name.ends_with('s') { Fp::S } else { Fp::D };
                Some(set(*d, un(float::op(from, to), un(float::op("to", Fp::D), u(*b)))))
            }
            ("lfiwax" | "lfiwzx", [FReg(rd), Reg(a), Reg(b)]) => {
                let word = Expr::Load(4, Box::new(bin("+", base(*a), reg(*b))));
                let value = if name == "lfiwax" { sx32(word) } else { zx32(word) };
                Some(set(*rd, un(float::op("from", Fp::D), value)))
            }
            ("stfiwx", [FReg(rs), Reg(a), Reg(b)]) => {
                Some(vec![Kind::Store { size: 4, addr: bin("+", base(*a), reg(*b)), val: un(float::op("to", Fp::D), u(*rs)) }])
            }
            ("mtvsrwa" | "mtvsrwz" | "mtvsrd", [Op::Vs(v), Reg(a)]) if *v < 32 => {
                let value = match name {
                    "mtvsrwa" => sx32(reg(*a)),
                    "mtvsrwz" => zx32(reg(*a)),
                    _ => reg(*a),
                };
                Some(set(*v, un(float::op("from", Fp::D), value)))
            }
            ("mfvsrd", [Reg(a), Op::Vs(v)]) if *v < 32 => Some(self.def(*a, un(float::op("to", Fp::D), u(*v)))),
            ("mfvsrwz", [Reg(a), Op::Vs(v)]) if *v < 32 => Some(self.def(*a, zx32(un(float::op("to", Fp::D), u(*v))))),
            ("fmr", [FReg(d), FReg(b)]) => Some(set(*d, u(*b))),
            ("fneg" | "fabs", [FReg(d), FReg(b)]) => Some(set(*d, un(float::op(&name[1..], Fp::D), u(*b)))),
            ("frsp", [FReg(d), FReg(b)]) => Some(set(*d, un(float::op("cvt", Fp::S), u(*b)))),
            ("fcmpu" | "fcmpo", [Cr(n), FReg(a), FReg(b)]) => {
                fields[usize::from(*n)] = Compared::Signed;
                Some(self.set_field(*n, u(*a), u(*b)))
            }
            _ => None,
        }
    }

    /// Lifts an instruction that is not a jump. `fields` is updated by compares and record forms (`add.`).
    fn lift(&self, i: &Insn, fields: &mut Fields) -> Vec<Kind> {
        use Op::{Cr, Imm, Reg};
        let m = i.mnemonic.as_str();
        if let Some(k) = self.fp(i, fields) {
            return k;
        }
        // compares
        if let Some(kind) = m.strip_prefix("cmp") {
            let (n, ops) = match i.ops.as_slice() {
                [Cr(n), rest @ ..] => (*n, rest),
                all => (0, all),
            };
            let (a, b) = match ops {
                [Reg(a), Reg(b)] => (reg(*a), reg(*b)),
                [Reg(a), Imm(v)] => (reg(*a), Expr::Const(*v)),
                _ => return self.generic(i),
            };
            // sign-extended 32-bit values compare the same way as unsigned ones do in 32 bits
            let (a, b) = if kind.contains('w') { (self.sx(a), self.sx(b)) } else { (a, b) };
            if !matches!(kind, "w" | "wi" | "d" | "di" | "lw" | "lwi" | "ld" | "ldi") {
                return self.generic(i);
            }
            fields[usize::from(n)] = if kind.starts_with('l') { Compared::Unsigned } else { Compared::Signed };
            return self.set_field(n, a, b);
        }
        match (m, i.ops.as_slice()) {
            ("mcrf", [Cr(d), Cr(s)]) => {
                fields[usize::from(*d)] = fields[usize::from(*s)];
                return self.set_field(*d, use_of(CR + 2 * s), use_of(CR + 2 * s + 1));
            }
            // `crclr 6` before a call says whether a variadic function gets floating-point arguments.
            ("crclr" | "crset", [Imm(6)]) => {
                fields[1] = Compared::Unknown;
                return Vec::new();
            }
            _ if m.starts_with("cr") => {
                if let Some(Imm(bit)) = i.ops.first() {
                    fields[(*bit as usize >> 2) & 7] = Compared::Unknown;
                }
                return self.generic(i);
            }
            ("mtcrf" | "mtocrf", _) => {
                *fields = [Compared::Unknown; 8];
                return self.generic(i);
            }
            _ => {}
        }
        if let (true, Some(Cr(n))) = (m.starts_with("fcmp"), i.ops.first()) {
            fields[usize::from(*n)] = Compared::Unknown;
        } else if m.starts_with("fcmp") || m.starts_with("vcmp") {
            *fields = [Compared::Unknown; 8];
        }
        let (plain, record) = match m.strip_suffix('.') {
            Some(p) => (p, true),
            None => (m, false),
        };
        if matches!(m, "nop" | "isync" | "lwsync" | "sync" | "eieio" | "dcbt" | "dcbtst") {
            return Vec::new();
        }
        let mut kinds = self.value(plain, i).unwrap_or_else(|| self.generic(i));
        if record {
            let modelled = match (kinds.last(), i.ops.first()) {
                (Some(Kind::Other { .. }), _) => None,
                (_, Some(Reg(rd))) => Some(*rd),
                _ => None,
            };
            match modelled {
                Some(rd) => {
                    kinds.extend(self.set_field(0, reg(rd), Expr::Const(0)));
                    fields[0] = Compared::Signed;
                }
                None => fields[0] = Compared::Unknown,
            }
        }
        kinds
    }

    /// The instruction `m` as assignments and stores.
    fn value(&self, m: &str, i: &Insn) -> Option<Vec<Kind>> {
        use Op::{Imm, Mem, Reg};
        let carry = |e: Expr| assign(CARRY, self.width(), e);
        // The carry of an addition: its result is below an operand.
        let add_carry = |a: &Expr, b: &Expr| truth("b", bin("+", a.clone(), b.clone()), a.clone());
        let ca = || use_of(CARRY);
        let unknown = || Expr::Opaque("__carry".into());
        // the carry of an arithmetic right shift: the value is negative and a bit that was set is lost
        let shift_carry = |a: &Expr, n: i64| {
            if n == 0 {
                return Expr::Const(0);
            }
            let lost = truth("ne", bin("&", a.clone(), Expr::Const(((1i128 << n) - 1) as i64)), Expr::Const(0));
            choose(&Cond { cc: "l".into(), a: a.clone(), b: Expr::Const(0) }, lost, Expr::Const(0))
        };
        Some(match (m, i.ops.as_slice()) {
            ("li" | "lis", [Reg(rd), Imm(v)]) => self.def(*rd, Expr::Const(if m == "lis" { v << 16 } else { *v })),
            ("addi", [Reg(rd), Reg(ra), Imm(v)]) => self.def(*rd, plus(reg(*ra), *v)),
            ("addis", [Reg(rd), Reg(ra), Imm(v)]) => self.def(*rd, plus(reg(*ra), v << 16)),
            ("mr", [Reg(ra), Reg(rs)]) => self.def(*ra, reg(*rs)),
            ("not", [Reg(ra), Reg(rs)]) => self.def(*ra, un("~", reg(*rs))),
            ("neg", [Reg(rd), Reg(ra)]) => self.def(*rd, un("-", reg(*ra))),
            ("mulli", [Reg(rd), Reg(ra), Imm(v)]) => self.def(*rd, bin("*", reg(*ra), Expr::Const(*v))),
            ("addic", [Reg(rd), Reg(ra), Imm(v)]) => {
                let (a, b) = (reg(*ra), Expr::Const(*v));
                let mut k = vec![carry(add_carry(&a, &b))];
                k.extend(self.def(*rd, plus(a, *v)));
                k
            }
            ("subfic", [Reg(rd), Reg(ra), Imm(v)]) => {
                let (a, b) = (reg(*ra), Expr::Const(*v));
                let mut k = vec![carry(truth("ae", b.clone(), a.clone()))];
                k.extend(self.def(*rd, bin("-", b, a)));
                k
            }
            ("ori" | "oris" | "xori" | "xoris" | "andi" | "andis", [Reg(ra), Reg(rs), Imm(v)]) => {
                let v = Expr::Const(if m.ends_with("is") { v << 16 } else { *v });
                let a = reg(*rs);
                self.def(
                    *ra,
                    match &m[..2] {
                        "or" if is_const(&v, 0) => a,
                        "or" => bin("|", a, v),
                        "xo" => bin("^", a, v),
                        _ => bin("&", a, v),
                    },
                )
            }
            ("and" | "andc" | "or" | "nor" | "xor" | "eqv" | "nand" | "orc", [Reg(ra), Reg(rs), Reg(rb)]) => {
                let (a, b) = (reg(*rs), reg(*rb));
                self.def(
                    *ra,
                    match m {
                        "and" => bin("&", a, b),
                        "andc" => bin("&", a, un("~", b)),
                        "or" => bin("|", a, b),
                        "nor" => un("~", bin("|", a, b)),
                        "xor" => bin("^", a, b),
                        "eqv" => un("~", bin("^", a, b)),
                        "nand" => un("~", bin("&", a, b)),
                        _ => bin("|", a, un("~", b)),
                    },
                )
            }
            ("extsb", [Reg(ra), Reg(rs)]) => self.def(*ra, sign_extend(reg(*rs), 8, self.width())),
            ("extsh", [Reg(ra), Reg(rs)]) => self.def(*ra, sign_extend(reg(*rs), 16, self.width())),
            ("extsw", [Reg(ra), Reg(rs)]) => self.def(*ra, self.sx(reg(*rs))),
            ("cntlzw", [Reg(ra), Reg(rs)]) => self.def(*ra, un("__clz32", reg(*rs))),
            ("cntlzd", [Reg(ra), Reg(rs)]) => self.def(*ra, un("__clz64", reg(*rs))),
            ("slwi", [Reg(ra), Reg(rs), Imm(n)]) if *n > 0 => self.def(*ra, self.zx(bin("<<", reg(*rs), Expr::Const(*n)))),
            ("srwi", [Reg(ra), Reg(rs), Imm(n)]) => self.def(*ra, bin(">>", self.zx(reg(*rs)), Expr::Const(*n))),
            // (`slwi` by 0 and `clrlwi` by 0 keep the low 32 bits)
            ("slwi", [Reg(ra), Reg(rs), _]) => self.def(*ra, self.zx(reg(*rs))),
            ("clrlwi", [Reg(ra), Reg(rs), Imm(n)]) => {
                self.def(*ra, if *n == 0 { self.zx(reg(*rs)) } else { bin("&", reg(*rs), Expr::Const(mask32(*n, 31))) })
            }
            ("rotlwi", [Reg(ra), Reg(rs), Imm(n)]) => self.def(*ra, self.zx(rotl(self.zx(reg(*rs)), *n as u32, 32))),
            ("rlwinm", [Reg(ra), Reg(rs), Imm(sh), Imm(mb), Imm(me)]) if mb <= me || !self.wide => {
                self.def(*ra, self.rotate_and_mask(reg(*rs), *sh, mask32(*mb, *me)))
            }
            ("rlwimi", [Reg(ra), Reg(rs), Imm(sh), Imm(mb), Imm(me)]) if mb <= me || !self.wide => {
                let mask = mask32(*mb, *me);
                let keep = bin("&", reg(*ra), Expr::Const(if self.wide { !mask } else { i64::from(!mask as u32) }));
                self.def(*ra, bin("|", keep, self.rotate_and_mask(reg(*rs), *sh, mask)))
            }
            ("rlwnm", [Reg(ra), Reg(rs), Reg(rb), Imm(0), Imm(31)]) => {
                let x = self.zx(reg(*rs));
                let up = bin("<<", x.clone(), bin("&", reg(*rb), Expr::Const(31)));
                let down = bin(">>", x, bin("&", un("-", reg(*rb)), Expr::Const(31)));
                self.def(*ra, self.zx(bin("|", up, down)))
            }
            ("rldicl", [Reg(ra), Reg(rs), Imm(sh), Imm(mb)]) => {
                let (x, kept) = (reg(*rs), 64 - mb);
                let low = |e: Expr| if kept == 64 { e } else { bin("&", e, Expr::Const(((1u128 << kept) - 1) as i64)) };
                self.def(
                    *ra,
                    match *sh {
                        0 => low(x),
                        s if s == kept => bin(">>", x, Expr::Const(64 - s)),
                        s if s > kept => low(bin(">>", x, Expr::Const(64 - s))),
                        s => low(rotl(x, s as u32, 64)),
                    },
                )
            }
            ("rldicr", [Reg(ra), Reg(rs), Imm(sh), Imm(me)]) if me + sh <= 63 => {
                let x = if *sh == 0 { reg(*rs) } else { bin("<<", reg(*rs), Expr::Const(*sh)) };
                let below = 63 - me;
                self.def(*ra, if below <= *sh { x } else { bin("&", x, Expr::Const(!(((1u128 << below) - 1) as i64))) })
            }
            ("rldic", [Reg(ra), Reg(rs), Imm(sh), Imm(mb)]) => {
                let x = if *sh == 0 { reg(*rs) } else { bin("<<", reg(*rs), Expr::Const(*sh)) };
                self.def(*ra, if *mb == 0 { x } else { bin("&", x, Expr::Const(((1u128 << (64 - mb)) - 1) as i64)) })
            }
            ("rldimi", [Reg(ra), Reg(rs), Imm(sh), Imm(mb)]) => {
                let (from, to) = (u64::MAX >> mb, u64::MAX << sh);
                // the field runs from bit `mb` to bit `63 - sh`; past the end it wraps around
                let (mask, x) = if mb + sh <= 63 {
                    (from & to, if *sh == 0 { reg(*rs) } else { bin("<<", reg(*rs), Expr::Const(*sh)) })
                } else {
                    (from | to, rotl(reg(*rs), *sh as u32, 64))
                };
                let mask = mask as i64;
                self.def(*ra, bin("|", bin("&", reg(*ra), Expr::Const(!mask)), bin("&", x, Expr::Const(mask))))
            }
            ("srawi" | "sradi", [Reg(ra), Reg(rs), Imm(n)]) => {
                let a = if m == "srawi" { self.sx(reg(*rs)) } else { reg(*rs) };
                let mut k = vec![carry(shift_carry(&a, *n))];
                k.extend(self.def(*ra, if *n == 0 { a } else { bin(">>s", a, Expr::Const(*n)) }));
                k
            }
            ("slw", [Reg(ra), Reg(rs), Reg(rb)]) if self.wide => {
                self.def(*ra, zx32(bin("<<", zx32(reg(*rs)), bin("&", reg(*rb), Expr::Const(63)))))
            }
            ("srw", [Reg(ra), Reg(rs), Reg(rb)]) if self.wide => {
                self.def(*ra, bin(">>", zx32(reg(*rs)), bin("&", reg(*rb), Expr::Const(63))))
            }
            ("sraw", [Reg(ra), Reg(rs), Reg(rb)]) if self.wide => {
                let mut k = self.def(*ra, bin(">>s", sx32(reg(*rs)), bin("&", reg(*rb), Expr::Const(63))));
                k.push(carry(unknown()));
                k
            }
            ("slw" | "sld" | "srw" | "srd", [Reg(ra), Reg(rs), Reg(rb)]) => {
                self.def(*ra, bin(if m.starts_with("sl") { "<<" } else { ">>" }, reg(*rs), reg(*rb)))
            }
            ("sraw" | "srad", [Reg(ra), Reg(rs), Reg(rb)]) => {
                let mut k = self.def(*ra, bin(">>s", reg(*rs), reg(*rb)));
                k.push(carry(unknown()));
                k
            }
            ("addze" | "addme" | "subfze" | "subfme", [Reg(rd), Reg(ra)]) => {
                let a = reg(*ra);
                let (e, out) = match m {
                    "addze" => (bin("+", a.clone(), ca()), add_carry(&a, &ca())),
                    "addme" => (bin("-", bin("+", a, ca()), Expr::Const(1)), unknown()),
                    "subfze" => (bin("+", un("~", a), ca()), unknown()),
                    _ => (bin("-", bin("+", un("~", a), ca()), Expr::Const(1)), unknown()),
                };
                // the new carry is worked out from the old one, and assigned last
                let mut k = vec![assign(TEMP, self.width(), out)];
                k.extend(self.def(*rd, e));
                k.push(carry(use_of(TEMP)));
                k
            }
            ("isel", _) => return None,
            (_, [Reg(rd), Reg(ra), Reg(rb)]) if m.starts_with(['l', 's']) && m.ends_with('x') => {
                let (name, update) = match m[..m.len() - 1].strip_suffix('u') {
                    Some(n) => (n, true),
                    None => (&m[..m.len() - 1], false),
                };
                let addr = if *ra == 0 { reg(*rb) } else { bin("+", reg(*ra), reg(*rb)) };
                self.access(name, *rd, addr, update.then_some(*ra))?
            }
            (_, [Reg(rd), Reg(ra), Reg(rb)]) => {
                let (a, b) = (reg(*ra), reg(*rb));
                let e = match m {
                    "add" => bin("+", a, b),
                    "subf" => bin("-", b, a),
                    "addc" => {
                        let mut k = vec![carry(add_carry(&a, &b))];
                        k.extend(self.def(*rd, bin("+", a, b)));
                        return Some(k);
                    }
                    "subfc" => {
                        let mut k = vec![carry(truth("ae", b.clone(), a.clone()))];
                        k.extend(self.def(*rd, bin("-", b, a)));
                        return Some(k);
                    }
                    "adde" | "subfe" => {
                        let e = match m {
                            "adde" => bin("+", bin("+", a, b), ca()),
                            // `subfe r, x, x` is the carry minus one
                            _ if ra == rb => bin("-", ca(), Expr::Const(1)),
                            _ => bin("-", bin("+", bin("-", b, a), ca()), Expr::Const(1)),
                        };
                        // (the carry of `subfe r, x, x` stays what it was)
                        let mut k = self.def(*rd, e);
                        if m == "adde" || ra != rb {
                            k.push(carry(unknown()));
                        }
                        return Some(k);
                    }
                    "mullw" => bin("*", self.sx(a), self.sx(b)),
                    "mulld" => bin("*", a, b),
                    "mulhw" if self.wide => bin(">>s", bin("*", sx32(a), sx32(b)), Expr::Const(32)),
                    "mulhwu" if self.wide => bin(">>", bin("*", zx32(a), zx32(b)), Expr::Const(32)),
                    "mulhw" => bin("mulh32", a, b),
                    "mulhwu" => bin("umulh32", a, b),
                    "mulhd" => bin("mulh", a, b),
                    "mulhdu" => bin("umulh", a, b),
                    "divw" => bin("/", self.sx(a), self.sx(b)),
                    "divwu" => bin("/u", self.zx(a), self.zx(b)),
                    "divd" => bin("/", a, b),
                    "divdu" => bin("/u", a, b),
                    _ => return None,
                };
                self.def(*rd, e)
            }
            ("mflr", [Reg(rd)]) => self.def(*rd, use_of(LR)),
            ("mfctr", [Reg(rd)]) => self.def(*rd, use_of(CTR)),
            ("mtlr", [Reg(rs)]) => vec![assign(LR, self.width(), reg(*rs))],
            ("mtctr", [Reg(rs)]) => vec![assign(CTR, self.width(), reg(*rs))],
            ("lmw" | "stmw", [Reg(first), Mem(off, b)]) => (*first..32)
                .enumerate()
                .map(|(k, r)| {
                    let addr = plus(base(*b), off + 4 * k as i64);
                    if m == "lmw" {
                        assign(var(r), self.width(), Expr::Load(4, Box::new(addr)))
                    } else {
                        Kind::Store { size: 4, addr, val: reg(r) }
                    }
                })
                .collect(),
            (_, [Reg(rd), Mem(off, b)]) => {
                let (name, update) = match m.strip_suffix('u') {
                    Some(n) => (n, true),
                    None => (m, false),
                };
                self.access(name, *rd, plus(base(*b), *off), update.then_some(*b))?
            }
            _ => return None,
        })
    }

    /// A load or store of `rd`, with the base register `update` moved to the address when there is one.
    fn access(&self, m: &str, rd: u8, addr: Expr, update: Option<u8>) -> Option<Vec<Kind>> {
        let moved = |r: u8| assign(var(r), self.width(), addr.clone());
        if let Some(size) = Self::store_size(m) {
            // `stwu r1, -32(r1)` makes the frame. The link to the caller's frame it stores is bookkeeping.
            if rd == 1 && update == Some(1) {
                return Some(vec![moved(1)]);
            }
            let mut k = vec![Kind::Store { size, addr: addr.clone(), val: reg(rd) }];
            k.extend(update.map(moved));
            return Some(k);
        }
        let e = self.load(m, addr.clone())?;
        let mut k = vec![assign(var(rd), self.width(), e)];
        k.extend(update.filter(|r| *r != rd).map(moved));
        Some(k)
    }

    /// `x` rotated left by `sh` in 32 bits, and masked: written as one shift when the mask takes bits from one side only.
    fn rotate_and_mask(&self, x: Expr, sh: i64, mask: i64) -> Expr {
        let m = Expr::Const(mask);
        if sh == 0 {
            return bin("&", x, m);
        }
        let below = (1i64 << sh) - 1;
        if mask & below == 0 {
            bin("&", bin("<<", x, Expr::Const(sh)), m)
        } else if mask & !below == 0 {
            bin("&", bin(">>", self.zx(x), Expr::Const(32 - sh)), m)
        } else {
            bin("&", rotl(self.zx(x), sh as u32, 32), m)
        }
    }
}

fn text(i: &Insn) -> String {
    let ops: Vec<String> = i
        .ops
        .iter()
        .map(|o| match o {
            Op::Reg(n) => format!("r{n}"),
            Op::FReg(n) => format!("f{n}"),
            Op::Cr(n) => format!("cr{n}"),
            Op::Imm(v) => v.to_string(),
            Op::Mem(off, b) => format!("{off}(r{b})"),
            Op::Addr(a) => format!("{a:#x}"),
            Op::Spr(n) => crate::ppc::spr_name(*n).map_or_else(|| n.to_string(), str::to_string),
            Op::Vr(n) => format!("v{n}"),
            Op::Vs(n) => format!("vs{n}"),
        })
        .collect();
    format!("{} {}", i.mnemonic, ops.join(", ")).trim_end().to_string()
}

/// Builds the SSA form of a PowerPC function from its decoded blocks.
pub(crate) fn build(entry: u64, blocks: &Blocks, wide: bool, tables: &[Switch]) -> SsaFunction {
    let lifter = Lifter { wide };
    let after_call = |f: &mut Fields| {
        // a call keeps cr2–cr4
        for n in [0, 1, 5, 6, 7] {
            f[n] = Compared::Unknown;
        }
    };
    let walk = |at: u64, mut fields: Fields, mut each: Option<&mut Vec<Item>>| -> Fields {
        let insns = &blocks[&at].0;
        let mut k = 0;
        while k < insns.len() {
            let (address, i) = &insns[k];
            let (mut kinds, under) = match lifter.flow(i, &fields) {
                Some(f) => {
                    if matches!(f.0.last(), Some(Kind::Call { .. })) {
                        after_call(&mut fields);
                    }
                    f
                }
                None => match (i.mnemonic.as_str(), i.ops.as_slice()) {
                    ("isel", [Op::Reg(rd), Op::Reg(ra), Op::Reg(rb), Op::Imm(bit)]) => {
                        let c = lifter.field((*bit >> 2) as u8 & 7, ["lt", "gt", "eq", "so"][(*bit & 3) as usize], &fields);
                        (lifter.def(*rd, choose(&c, base(*ra), reg(*rb))), None)
                    }
                    _ => (lifter.lift(i, &mut fields), None),
                },
            };
            // `srawi t, a, n` + `addze d, t` is a signed division by a power of two.
            if let (Some((_, z)), Some(Kind::Assign { def: t, expr: Expr::Bin(">>s", a, n), .. })) = (insns.get(k + 1), kinds.last()) {
                if let (("addze", [Op::Reg(rd), Op::Reg(rt)]), Expr::Const(n)) = ((z.mnemonic.as_str(), z.ops.as_slice()), &**n) {
                    if var(*rt) == *t && *n < 62 && matches!(i.mnemonic.as_str(), "srawi" | "sradi") {
                        let quotient = bin("/", (**a).clone(), Expr::Const(1i64 << n));
                        kinds.insert(0, assign(TEMP, lifter.width(), quotient));
                        kinds.push(assign(var(*rd), lifter.width(), use_of(TEMP)));
                        kinds.push(assign(CARRY, lifter.width(), Expr::Opaque("__carry".into())));
                        k += 1;
                    }
                }
            }
            if let Some(out) = each.as_deref_mut() {
                out.push(Item { address: *address, next: address + 4, kinds, under });
            }
            k += 1;
        }
        fields
    };
    let edges: HashMap<u64, Vec<u64>> =
        blocks.iter().map(|(s, (_, e))| (*s, e.iter().map(|e| e.to).filter(|t| blocks.contains_key(t)).collect())).collect();
    let states = if blocks.contains_key(&entry) { reaching::<8>(entry, &edges, |b, f| walk(b, f, None)) } else { HashMap::new() };
    let mut items = Items::new();
    for (start, (_, e)) in blocks {
        let mut list = Vec::new();
        walk(*start, states.get(start).copied().unwrap_or([Compared::Unknown; 8]), Some(&mut list));
        items.insert(*start, (list, e.clone()));
    }
    float::float_returns(&mut items, 0, &float::rets(Isa::Ppc));
    float::float_call_results(&mut items, Isa::Ppc, 0);
    super::lower::apply_tables(&mut items, &super::lower::lifted_tables(tables, var), &ARGS, if wide { 64 } else { 32 });
    build_lifted(entry, lower(items), if wide { 64 } else { 32 }, Isa::Ppc, &ARGS)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn c_of(words: &[u32]) -> String {
        let insns: Vec<(u64, Insn)> = words
            .iter()
            .enumerate()
            .map(|(k, w)| (0x1000 + 4 * k as u64, crate::ppc::decode_word(*w, 0x1000 + 4 * k as u64, false).expect("decodes")))
            .collect();
        let f = build(0x1000, &Blocks::from([(0x1000, (insns, Vec::new()))]), false, &[]);
        let names = |_: u64| None;
        let o = super::super::COptions {
            name: "f",
            entry: 0x1000,
            returns: false,
            args: ARGS.to_vec(),
            names: &names,
            callee: &|_| None,
            switches: Default::default(),
            constant: &|_, _| None,
        };
        f.to_c(&o).iter().map(|l| l.tokens.iter().map(|t| t.t.as_str()).collect::<String>()).collect::<Vec<_>>().join("\n")
    }

    const BLR: u32 = 0x4e80_0020;

    #[test]
    fn double_arithmetic_and_return() {
        // fadd f1, f1, f2; fmul f1, f1, f2; blr
        let c = c_of(&[0xfc21_102a, 0xfc21_00b2, BLR]);
        assert!(c.contains("double f(double a1, double a2)") && c.contains("return (a1 + a2) * a2;"), "{c}");
    }

    #[test]
    fn a_double_compare_and_branch() {
        use crate::model::EdgeKind;
        // fcmpu cr0, f1, f2; ble +8; fmr f1, f2; blr
        let word = |w: u32, at: u64| (at, crate::ppc::decode_word(w, at, false).expect("decodes"));
        let edge = |to, kind| Edge { to, kind };
        let blocks = Blocks::from([
            (
                0x1000,
                (
                    vec![word(0xfc01_1000, 0x1000), word(0x4081_0008, 0x1004)],
                    vec![edge(0x100c, EdgeKind::True), edge(0x1008, EdgeKind::False)],
                ),
            ),
            (0x1008, (vec![word(0xfc20_1090, 0x1008)], vec![edge(0x100c, EdgeKind::Fall)])),
            (0x100c, (vec![word(BLR, 0x100c)], Vec::new())),
        ]);
        let f = build(0x1000, &blocks, false, &[]);
        let names = |_: u64| None;
        let o = super::super::COptions {
            name: "f",
            entry: 0x1000,
            returns: false,
            args: ARGS.to_vec(),
            names: &names,
            callee: &|_| None,
            switches: Default::default(),
            constant: &|_, _| None,
        };
        let c = f.to_c(&o).iter().map(|l| l.tokens.iter().map(|t| t.t.as_str()).collect::<String>()).collect::<Vec<_>>().join("\n");
        assert!(c.contains("if (a1 > a2)") && c.contains("a1 = a2;") && c.contains("return a1;"), "{c}");
    }
}
