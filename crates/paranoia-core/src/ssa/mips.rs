//! MIPS (32- and 64-bit) lifting into the SSA IR.
//!
//! `v0` is variable 0 and `sp` variable 4 (`a0`, register 4, takes 2); `zero` is the constant 0. `hi` and `lo` are
//! variables of their own.
//!
//! **Delay slots.** The instruction after a branch runs before the branch takes effect but after its compare, so it
//! is lifted between the two. A branch-likely (`beql`) runs its delay slot only when it is taken: the slot becomes a
//! block of its own on that way.

use crate::switch::Switch;
use std::collections::{BTreeMap, HashMap};

use super::a64::{sign_extend, sx32, zx32};
use super::float::{self, Fp};
use super::lower::{
    assign, bin, choose, invert, jump_if, lower, plus, rotl, text_of, truth, un, use_of, Cond, Item, Items, FLAG_A, FLAG_B,
};
use super::{build_lifted, Expr, Isa, Kind, SsaFunction, Var, RSP};
use crate::mips::{Effect, Insn, Op};
use crate::model::{Edge, EdgeKind};

const HI: Var = 34;
const LO: Var = 35;
/// The floating-point condition code, the result of the last `c.cond.fmt`.
const FCC: Var = 36;
const RA: u8 = 31;

/// Argument registers of the 32-bit ABI (`a0`–`a3`; the rest are on the stack) and of the 64-bit one.
const ARGS: [Var; 8] = [2, 5, 6, 7, 8, 9, 10, 11];

pub(crate) fn args(wide: bool) -> &'static [Var] {
    if wide {
        &ARGS
    } else {
        &ARGS[..4]
    }
}

/// The registers a call may change besides `v0`: `at`, `v1`, `a0`–`a3`, `t0`–`t9`, `ra`.
const CLOBBERED: [u8; 17] = [1, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 24, 25, 31];

/// `s0`–`s7`, `gp`, `fp`, `ra`: what a function saves in its prologue.
pub(super) const SAVED: &[Var] = &[16, 17, 18, 19, 20, 21, 22, 23, 28, 30, 31];

/// The variable of register `n`: `v0` ↔ 0, `sp` ↔ 4, `a0` → 2. (`zero` is never a variable.)
fn var(n: u8) -> Var {
    match n {
        2 => 0,
        29 => RSP,
        4 => 2,
        n => n,
    }
}

pub(super) fn name(v: Var) -> &'static str {
    match v {
        HI => "hi",
        LO => "lo",
        0 => "v0",
        RSP => "sp",
        2 => "a0",
        v => crate::mips::REGS.get(usize::from(v)).copied().unwrap_or("?"),
    }
}

/// Decoded blocks of a function: start → (instructions with their addresses, edges).
pub(crate) type Blocks = BTreeMap<u64, (Vec<(u64, Insn)>, Vec<Edge>)>;

fn reg(n: u8) -> Expr {
    if n == 0 {
        Expr::Const(0)
    } else {
        use_of(var(n))
    }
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
        if rd == 0 {
            return Vec::new();
        }
        vec![assign(var(rd), self.width(), e)]
    }

    /// A 32-bit result: sign-extended in a 64-bit register.
    fn word(&self, e: Expr) -> Expr {
        if self.wide {
            sx32(e)
        } else {
            e
        }
    }

    fn unsigned_word(&self, e: Expr) -> Expr {
        if self.wide {
            zx32(e)
        } else {
            e
        }
    }

    fn generic(&self, i: &Insn) -> Vec<Kind> {
        let m = i.mnemonic.as_str();
        let reads_first = (m.starts_with('s') && matches!(i.effect, Effect::Mem(0, ..) | Effect::None))
            || matches!(m, "mtc1" | "dmtc1" | "ctc1" | "mtc0" | "madd" | "maddu" | "msub" | "msubu")
            || (m.starts_with('t') && !m.starts_with("trunc"));
        let (mut reads, mut writes) = (Vec::new(), Vec::new());
        for (k, op) in i.ops.iter().enumerate() {
            match *op {
                Op::Reg(r) if r != 0 && k == 0 && !reads_first => writes.push(var(r)),
                Op::Reg(r) | Op::Mem(_, r) if r != 0 => reads.push(var(r)),
                _ => {}
            }
        }
        if m.starts_with("madd") || m.starts_with("msub") {
            writes.extend([HI, LO]);
        }
        vec![text_of(text(i), reads, writes)]
    }

    fn call(&self, target: String, through: Option<Expr>) -> Kind {
        let args = through
            .into_iter()
            .chain(args(self.wide).iter().map(|v| use_of(*v)))
            .chain(float::args(Isa::Mips).into_iter().map(use_of))
            .collect();
        let clobbers = CLOBBERED
            .iter()
            .map(|r| (var(*r), 0))
            .chain([(HI, 0), (LO, 0), (FCC, 0)])
            .chain(float::volatile(Isa::Mips).into_iter().map(|v| (v, 0)))
            .collect();
        Kind::Call { target, args, ret: Some((0, 0)), clobbers }
    }

    /// The compare of a conditional branch.
    fn condition(i: &Insn) -> Option<Cond> {
        let m = i.mnemonic.trim_end_matches('l');
        let (a, b) = match i.ops.as_slice() {
            [Op::Reg(a), Op::Reg(b), Op::Addr(_)] => (reg(*a), reg(*b)),
            [Op::Reg(a), Op::Addr(_)] => (reg(*a), Expr::Const(0)),
            // the result of a floating-point compare
            [Op::Addr(_)] if m == "bc1t" || m == "bc1f" => {
                return Some(Cond { cc: if m == "bc1t" { "ne" } else { "e" }.into(), a: use_of(FCC), b: Expr::Const(0) });
            }
            _ => return None,
        };
        let cc = match m {
            "beq" | "beqz" => "e",
            "bne" | "bnez" => "ne",
            "bltz" => "l",
            "bgez" => "ge",
            "blez" => "le",
            "bgtz" => "g",
            _ => return None,
        };
        Some(Cond { cc: cc.into(), a, b })
    }

    /// Scalar floating point: loads and stores, arithmetic, conversions, moves to and from the integer registers
    /// and the compares that `bc1t` / `bc1f` branch on. (Doubles are one variable, not the pair of registers of the
    /// 32-bit ABI; a double built with two `mtc1` stays text.)
    fn fp(&self, i: &Insn) -> Option<Vec<Kind>> {
        use Op::{FReg, Mem, Reg};
        let f = |n: u8| float::FPBASE + n;
        let u = |n: u8| use_of(f(n));
        let set = |n: u8, e: Expr| vec![assign(f(n), 64, e)];
        let m = i.mnemonic.as_str();
        let prec = |c: &str| match c {
            "s" => Some(Fp::S),
            "d" => Some(Fp::D),
            _ => None,
        };
        let parts: Vec<&str> = m.split('.').collect();
        match (parts.as_slice(), i.ops.as_slice()) {
            (["lwc1" | "ldc1"], [FReg(rt), Mem(off, base)]) => {
                let p = if m == "lwc1" { Fp::S } else { Fp::D };
                Some(set(*rt, un(float::op("ld", p), plus(reg(*base), *off))))
            }
            (["swc1" | "sdc1"], [FReg(rt), Mem(off, base)]) => {
                Some(vec![Kind::Store { size: if m == "swc1" { 4 } else { 8 }, addr: plus(reg(*base), *off), val: u(*rt) }])
            }
            (["add" | "sub" | "mul" | "div", fmt], [FReg(fd), FReg(fs), FReg(ft)]) => {
                Some(set(*fd, Expr::Bin(float::op(parts[0], prec(fmt)?), Box::new(u(*fs)), Box::new(u(*ft)))))
            }
            // `madd.d fd, fr, fs, ft` and its relatives: the product is rounded, then added to or taken from `fr`
            (["madd" | "msub" | "nmadd" | "nmsub", fmt], [FReg(fd), FReg(fr), FReg(fs), FReg(ft)]) => {
                let fp = prec(fmt)?;
                let product = Expr::Bin(float::op("mul", fp), Box::new(u(*fs)), Box::new(u(*ft)));
                let (name, a, b) = match parts[0] {
                    "madd" | "nmadd" => ("add", product, u(*fr)),
                    "msub" => ("sub", product, u(*fr)),
                    _ => ("sub", u(*fr), product),
                };
                let sum = Expr::Bin(float::op(name, fp), Box::new(a), Box::new(b));
                Some(set(*fd, if parts[0] == "nmadd" { un(float::op("neg", fp), sum) } else { sum }))
            }
            // conditional moves: one condition code is modelled (`$fcc0`), the one `c.cond.fmt` sets
            (["movt" | "movf", fmt], [FReg(fd), FReg(fs), Op::Imm(0)]) => {
                prec(fmt)?;
                let c = Cond { cc: if parts[0] == "movt" { "ne" } else { "e" }.into(), a: use_of(FCC), b: Expr::Const(0) };
                Some(set(*fd, choose(&c, u(*fs), u(*fd))))
            }
            (["movz" | "movn", fmt], [FReg(fd), FReg(fs), Reg(rt)]) => {
                prec(fmt)?;
                let c = Cond { cc: if parts[0] == "movz" { "e" } else { "ne" }.into(), a: reg(*rt), b: Expr::Const(0) };
                Some(set(*fd, choose(&c, u(*fs), u(*fd))))
            }
            (["sqrt" | "abs" | "neg", fmt], [FReg(fd), FReg(fs)]) => Some(set(*fd, un(float::op(parts[0], prec(fmt)?), u(*fs)))),
            (["mov", fmt], [FReg(fd), FReg(fs)]) => {
                prec(fmt)?;
                Some(set(*fd, u(*fs)))
            }
            // `cvt.d.s`, `cvt.s.d`: between the two precisions
            (["cvt", to @ ("s" | "d"), from @ ("s" | "d")], [FReg(fd), FReg(fs)]) if to != from => {
                Some(set(*fd, un(float::op("cvt", prec(to)?), u(*fs))))
            }
            // `cvt.d.w`: the source register holds an integer
            (["cvt", to @ ("s" | "d"), "w"], [FReg(fd), FReg(fs)]) => {
                Some(set(*fd, un(float::op("i2f", prec(to)?), un(float::op("to", Fp::S), u(*fs)))))
            }
            // `trunc.w.d`, `cvt.w.d`: the result is an integer in the register
            (["trunc" | "cvt", "w", fmt], [FReg(fd), FReg(fs)]) => {
                let int = un(float::op("f2i", prec(fmt)?), u(*fs));
                Some(set(*fd, un(float::op("from", Fp::S), int)))
            }
            (["c", cond @ ("eq" | "lt" | "le"), fmt], [FReg(fs), FReg(ft)]) => {
                prec(fmt)?;
                let cc = match *cond {
                    "eq" => "e",
                    "lt" => "l",
                    _ => "le",
                };
                Some(vec![assign(FCC, 32, truth(cc, u(*fs), u(*ft)))])
            }
            (["mfc1"], [Reg(rt), FReg(fs)]) => Some(self.def(*rt, self.word(un(float::op("to", Fp::S), u(*fs))))),
            (["mtc1"], [Reg(rt), FReg(fs)]) => Some(set(*fs, un(float::op("from", Fp::S), reg(*rt)))),
            // the high word of a double (a 32-bit FPU keeps one in the odd register of a pair, the model keeps one variable)
            (["mfhc1"], [Reg(rt), FReg(fs)]) => Some(self.def(*rt, self.word(un(float::op("hi", Fp::D), u(*fs))))),
            (["mthc1"], [Reg(rt), FReg(fs)]) => Some(set(*fs, Expr::Bin(float::op("sethi", Fp::D), Box::new(u(*fs)), Box::new(reg(*rt))))),
            _ => None,
        }
    }

    /// Lifts an instruction that is not a jump.
    fn lift(&self, i: &Insn) -> Vec<Kind> {
        use Op::{Imm, Mem, Reg};
        if let Some(k) = self.fp(i) {
            return k;
        }
        let m = i.mnemonic.as_str();
        let bits: i64 = i64::from(self.width());
        let count = |e: Expr, w: i64| match e {
            Expr::Const(c) => Expr::Const(c & (w - 1)),
            e => bin("&", e, Expr::Const(w - 1)),
        };
        match (m, i.ops.as_slice()) {
            ("nop" | "ssnop" | "sync" | "pref" | "cache", _) => Vec::new(),
            // The check for a zero divisor compilers put after a division.
            ("teq", [Reg(_), Reg(0)]) => Vec::new(),
            ("li", [Reg(rd), Imm(v)]) => self.def(*rd, Expr::Const(*v)),
            ("lui", [Reg(rd), _]) => match i.effect {
                Effect::SetAddr(_, v) => self.def(*rd, Expr::Const(v as i64)),
                _ => self.generic(i),
            },
            ("move", [Reg(rd), Reg(rs)]) => self.def(*rd, reg(*rs)),
            ("not", [Reg(rd), Reg(rs)]) => self.def(*rd, un("~", reg(*rs))),
            ("negu", [Reg(rd), Reg(rs)]) => self.def(*rd, self.word(un("-", reg(*rs)))),
            ("seb", [Reg(rd), Reg(rs)]) => self.def(*rd, sign_extend(reg(*rs), 8, self.width())),
            ("seh", [Reg(rd), Reg(rs)]) => self.def(*rd, sign_extend(reg(*rs), 16, self.width())),
            ("wsbh", [Reg(rd), Reg(rs)]) => {
                let x = reg(*rs);
                let up = bin("<<", bin("&", x.clone(), Expr::Const(0x00ff_00ff)), Expr::Const(8));
                let down = bin("&", bin(">>", x, Expr::Const(8)), Expr::Const(0x00ff_00ff));
                self.def(*rd, self.word(bin("|", up, down)))
            }
            ("clz", [Reg(rd), Reg(rs)]) => self.def(*rd, un("__clz32", reg(*rs))),
            ("ext", [Reg(rd), Reg(rs), Imm(lsb), Imm(size)]) if (1..=32).contains(size) && lsb + size <= 32 => {
                let x = self.unsigned_word(reg(*rs));
                let x = if *lsb == 0 { x } else { bin(">>", x, Expr::Const(*lsb)) };
                self.def(*rd, if *size == 32 { x } else { bin("&", x, Expr::Const((1 << size) - 1)) })
            }
            ("ins", [Reg(rd), Reg(rs), Imm(lsb), Imm(size)]) if (1..=31).contains(size) && lsb + size <= 32 => {
                let mask = ((1i64 << size) - 1) << lsb;
                let keep = bin("&", reg(*rd), Expr::Const(if self.wide { !mask } else { i64::from(!mask as u32) }));
                let field = if *lsb == 0 { reg(*rs) } else { bin("<<", reg(*rs), Expr::Const(*lsb)) };
                self.def(*rd, self.word(bin("|", keep, bin("&", field, Expr::Const(mask)))))
            }
            ("sll" | "sllv" | "srl" | "srlv" | "sra" | "srav" | "rotr", [Reg(rd), Reg(rt), by]) => {
                let by = match by {
                    Imm(v) => Expr::Const(*v),
                    Reg(r) => reg(*r),
                    _ => return self.generic(i),
                };
                let e = match (m, &by) {
                    ("sll" | "sllv", Expr::Const(0)) => self.word(reg(*rt)),
                    ("sll" | "sllv", _) => self.word(bin("<<", reg(*rt), count(by, 32))),
                    ("srl" | "srlv", _) => self.word(bin(">>", self.unsigned_word(reg(*rt)), count(by, 32))),
                    ("sra" | "srav", _) => bin(">>s", self.word(reg(*rt)), count(by, 32)),
                    (_, Expr::Const(n)) => self.word(rotl(self.unsigned_word(reg(*rt)), (32 - *n as u32) % 32, 32)),
                    _ => return self.generic(i),
                };
                self.def(*rd, e)
            }
            ("dsll" | "dsrl" | "dsra" | "dsll32" | "dsrl32" | "dsra32", [Reg(rd), Reg(rt), Imm(v)]) => {
                let by = Expr::Const(if m.ends_with("32") { v + 32 } else { *v });
                let op = match &m[..4] {
                    "dsll" => "<<",
                    "dsrl" => ">>",
                    _ => ">>s",
                };
                self.def(*rd, bin(op, reg(*rt), by))
            }
            ("dsllv" | "dsrlv" | "dsrav", [Reg(rd), Reg(rt), Reg(rs)]) => {
                let op = match m {
                    "dsllv" => "<<",
                    "dsrlv" => ">>",
                    _ => ">>s",
                };
                self.def(*rd, bin(op, reg(*rt), count(reg(*rs), 64)))
            }
            ("movz" | "movn", [Reg(rd), Reg(rs), Reg(rt)]) => {
                let c = Cond { cc: if m == "movz" { "e" } else { "ne" }.into(), a: reg(*rt), b: Expr::Const(0) };
                self.def(*rd, choose(&c, reg(*rs), reg(*rd)))
            }
            ("mult" | "multu" | "dmult" | "dmultu", [Reg(a), Reg(b)]) => {
                let (a, b) = (reg(*a), reg(*b));
                let (lo, hi) = match m {
                    "mult" | "multu" if self.wide => {
                        let x = |e| if m == "mult" { sx32(e) } else { zx32(e) };
                        let product = bin("*", x(a.clone()), x(b.clone()));
                        (sx32(bin("*", a, b)), bin(">>s", product, Expr::Const(32)))
                    }
                    "mult" => (bin("*", a.clone(), b.clone()), bin("mulh32", a, b)),
                    "multu" => (bin("*", a.clone(), b.clone()), bin("umulh32", a, b)),
                    "dmult" => (bin("*", a.clone(), b.clone()), bin("mulh", a, b)),
                    _ => (bin("*", a.clone(), b.clone()), bin("umulh", a, b)),
                };
                vec![assign(LO, self.width(), lo), assign(HI, self.width(), hi)]
            }
            ("div" | "divu" | "ddiv" | "ddivu", [Reg(a), Reg(b)]) => {
                let (a, b) = (reg(*a), reg(*b));
                let (a, b) = match m {
                    "div" => (self.word(a), self.word(b)),
                    "divu" => (self.unsigned_word(a), self.unsigned_word(b)),
                    _ => (a, b),
                };
                let (q, r) = if m.ends_with('u') { ("/u", "%u") } else { ("/", "%") };
                let cut = |e| if m.starts_with('d') && !m.starts_with("dd") { self.word(e) } else { e };
                vec![assign(LO, self.width(), cut(bin(q, a.clone(), b.clone()))), assign(HI, self.width(), cut(bin(r, a, b)))]
            }
            ("mfhi", [Reg(rd)]) => self.def(*rd, use_of(HI)),
            ("mflo", [Reg(rd)]) => self.def(*rd, use_of(LO)),
            ("mthi", [Reg(rs)]) => vec![assign(HI, self.width(), reg(*rs))],
            ("mtlo", [Reg(rs)]) => vec![assign(LO, self.width(), reg(*rs))],
            (_, [Reg(rd), Reg(rs), last @ (Reg(_) | Imm(_))]) => {
                let b = match last {
                    Reg(r) => reg(*r),
                    Imm(v) => Expr::Const(*v),
                    _ => unreachable!("matched above"),
                };
                let a = reg(*rs);
                let e = match (m, &b) {
                    ("addi" | "addiu", Expr::Const(v)) => self.word(plus(a, *v)),
                    // on MIPS64 the stack pointer moves by `daddiu`
                    ("daddi" | "daddiu", Expr::Const(v)) => plus(a, *v),
                    ("add" | "addu", _) => self.word(bin("+", a, b)),
                    ("sub" | "subu", _) => self.word(bin("-", a, b)),
                    ("dadd" | "daddu", _) => bin("+", a, b),
                    ("dsub" | "dsubu", _) => bin("-", a, b),
                    ("mul", _) => self.word(bin("*", a, b)),
                    ("and" | "andi", _) => bin("&", a, b),
                    ("or" | "ori", _) => bin("|", a, b),
                    ("xor" | "xori", _) => bin("^", a, b),
                    ("nor", _) => un("~", bin("|", a, b)),
                    ("slt" | "slti", _) => truth("l", a, b),
                    ("sltu" | "sltiu", _) => truth("b", a, b),
                    _ => return self.generic(i),
                };
                self.def(*rd, e)
            }
            ("lb" | "lbu" | "lh" | "lhu" | "lw" | "lwu" | "ld", [Reg(rd), Mem(off, base)]) => {
                let size = match &m[..2] {
                    "lb" => 1,
                    "lh" => 2,
                    "lw" => 4,
                    _ => 8,
                };
                let load = Expr::Load(size, Box::new(plus(reg(*base), *off)));
                let e = match m {
                    "lb" | "lh" => sign_extend(load, size * 8, bits as u8),
                    "lw" => self.word(load),
                    _ => load,
                };
                self.def(*rd, e)
            }
            ("sb" | "sh" | "sw" | "sd", [Reg(rs), Mem(off, base)]) => {
                let size = match m {
                    "sb" => 1,
                    "sh" => 2,
                    "sw" => 4,
                    _ => 8,
                };
                vec![Kind::Store { size, addr: plus(reg(*base), *off), val: reg(*rs) }]
            }
            _ => self.generic(i),
        }
    }

    /// The statement a jump or call ends in, after its delay slot. `None` for one the IR has no form for.
    fn leave(&self, i: &Insn, known: Option<u64>) -> Option<Kind> {
        use Op::{Addr, Reg};
        Some(match (i.mnemonic.as_str(), i.ops.as_slice()) {
            ("b" | "j", [Addr(t)]) => Kind::Branch { cond: None, uses: Vec::new(), target: Some(*t) },
            ("jal" | "bal", [Addr(t)]) => self.call(format!("sub_{t:X}"), None),
            ("jr", [Reg(RA)]) => Kind::Return { val: Some(use_of(0)) },
            ("jr", [Reg(r)]) => {
                let uses = match known {
                    Some(_) => Vec::new(),
                    None => std::iter::once(reg(*r)).chain(args(self.wide).iter().map(|v| use_of(*v))).collect(),
                };
                Kind::Branch { cond: None, uses, target: known }
            }
            ("jalr", [Reg(r)]) => match known {
                Some(t) => self.call(format!("sub_{t:X}"), None),
                None => self.call(format!("[{}]", crate::mips::REGS[usize::from(*r)]), Some(reg(*r))),
            },
            _ => return None,
        })
    }
}

fn text(i: &Insn) -> String {
    let r = |n: u8| crate::mips::REGS[usize::from(n)];
    let ops: Vec<String> = i
        .ops
        .iter()
        .map(|o| match o {
            Op::Reg(n) => r(*n).to_string(),
            Op::FReg(n) => format!("f{n}"),
            Op::Imm(v) => v.to_string(),
            Op::Mem(off, b) => format!("{off}({})", r(*b)),
            Op::Addr(a) => format!("{a:#x}"),
            Op::Cop0(n) => format!("${n}"),
        })
        .collect();
    format!("{} {}", i.mnemonic, ops.join(", ")).trim_end().to_string()
}

/// Builds the SSA form of a MIPS function from its decoded blocks. `None` when a branch and its delay slot are in
/// different blocks (something jumps into the slot), or a jump has no form in the IR.
pub(crate) fn build(entry: u64, blocks: &Blocks, wide: bool, tables: &[Switch]) -> Option<SsaFunction> {
    let lifter = Lifter { wide };
    let mut items = Items::new();
    for (start, (insns, edges)) in blocks {
        let mut address: HashMap<u8, u64> = HashMap::new();
        let mut list: Vec<Item> = Vec::new();
        let mut edges = edges.clone();
        let mut slot_block = None;
        let mut k = 0;
        while k < insns.len() {
            let (at, i) = &insns[k];
            let item = |kinds: Vec<Kind>, address: u64| Item { address, next: address + 4, kinds, under: None };
            if !i.delay_slot {
                list.push(item(lifter.lift(i), *at));
                track(&mut address, i);
                k += 1;
                continue;
            }
            let (slot_at, slot) = insns.get(k + 1)?;
            if slot.delay_slot {
                return None;
            }
            let known = match (i.mnemonic.as_str(), i.ops.last()) {
                ("jr" | "jalr", Some(Op::Reg(r))) => address.get(r).copied(),
                _ => None,
            };
            let slot_kinds = lifter.lift(slot);
            let last = k + 2 >= insns.len();
            if let Some(c) = Lifter::condition(i) {
                let target = i.target?;
                if !last {
                    return None;
                }
                if i.mnemonic.ends_with('l') {
                    // `beql`: the slot runs on the taken way only
                    let next = slot_at + 4;
                    let skip = Cond { cc: invert(&c.cc), ..c };
                    list.push(item(jump_if(skip, Some(next)).to_vec(), *at));
                    edges = vec![Edge { to: next, kind: EdgeKind::True }, Edge { to: *slot_at, kind: EdgeKind::False }];
                    let mut kinds = slot_kinds;
                    kinds.push(Kind::Branch { cond: None, uses: Vec::new(), target: Some(target) });
                    slot_block = Some((*slot_at, (vec![item(kinds, *slot_at)], vec![Edge { to: target, kind: EdgeKind::Uncond }])));
                } else {
                    // the compare reads its registers before the slot changes them
                    let w = lifter.width();
                    list.push(item(vec![assign(FLAG_A, w, c.a), assign(FLAG_B, w, c.b)], *at));
                    list.push(item(slot_kinds, *slot_at));
                    list.push(item(jump_if(Cond::flags(&c.cc), Some(target)).to_vec(), *at));
                }
            } else {
                let mut leave = lifter.leave(i, known)?;
                // a jump through a register reads it before the slot runs
                let through = match &mut leave {
                    Kind::Branch { uses, target: None, .. } => uses.first_mut(),
                    Kind::Call { target, args, .. } if target.starts_with('[') => args.first_mut(),
                    _ => None,
                };
                if let Some(e) = through {
                    let e = std::mem::replace(e, use_of(FLAG_A));
                    list.push(item(vec![assign(FLAG_A, lifter.width(), e)], *at));
                }
                list.push(item(slot_kinds, *slot_at));
                list.push(item(vec![leave], *at));
                address.clear();
            }
            k += 2;
        }
        pair_halves(&mut list);
        items.insert(*start, (list, edges));
        if let Some((at, b)) = slot_block {
            if blocks.contains_key(&at) {
                return None;
            }
            items.insert(at, b);
        }
    }
    float::float_returns(&mut items, 0, &float::rets(Isa::Mips));
    float::float_call_results(&mut items, Isa::Mips, 0);
    super::lower::apply_tables(&mut items, &super::lower::lifted_tables(tables, var), args(wide), if wide { 64 } else { 32 });
    Some(build_lifted(entry, lower(items), if wide { 64 } else { 32 }, Isa::Mips, args(wide)))
}

/// A double handled in halves (`mfc1` + `mfhc1` to read the two words, `mtc1` + `mthc1` to write them) is a double: a
/// word move that has its other half next to it, with no write of the register in between, is the low word of the
/// double. A register the code reuses for something else keeps its plain moves.
fn pair_halves(list: &mut [Item]) {
    let at: Vec<(usize, usize)> = list.iter().enumerate().flat_map(|(i, it)| (0..it.kinds.len()).map(move |k| (i, k))).collect();
    let kind = |list: &[Item], p: usize| list[at[p].0].kinds[at[p].1].clone();
    let writes = |k: &Kind, v: Var| matches!(k, Kind::Assign { def, .. } if *def == v);
    for p in 0..at.len() {
        match kind(list, p) {
            // mtc1 rt, fs: the low word of fs; mthc1 rt, fs follows
            Kind::Assign { def, expr: Expr::Un("f.from.s", x), ver, width } => {
                let mut found = false;
                for q in p + 1..at.len() {
                    let k = kind(list, q);
                    if matches!(&k, Kind::Assign { def: d, expr: Expr::Bin("f.sethi.d", ..), .. } if *d == def) {
                        found = true;
                        break;
                    }
                    if writes(&k, def) || k.uses().iter().any(|(v, _)| *v == def) {
                        break;
                    }
                }
                if found {
                    list[at[p].0].kinds[at[p].1] = Kind::Assign { def, expr: Expr::Un("f.lo2.d", x), ver, width };
                }
            }
            // mfc1 rt, fs: the low word of fs; mfhc1 of the same fs is next to it
            Kind::Assign { def, expr: Expr::Un("f.to.s", x), ver, width } => {
                let Expr::Use(src, _) = *x else { continue };
                let is_hi =
                    |k: &Kind| matches!(k, Kind::Assign { expr: Expr::Un("f.hi.d", y), .. } if matches!(**y, Expr::Use(v, _) if v == src));
                let mut found = false;
                for q in (0..p).rev() {
                    let k = kind(list, q);
                    if is_hi(&k) {
                        found = true;
                        break;
                    }
                    if writes(&k, src) {
                        break;
                    }
                }
                if !found {
                    for q in p + 1..at.len() {
                        let k = kind(list, q);
                        if is_hi(&k) {
                            found = true;
                            break;
                        }
                        if writes(&k, src) {
                            break;
                        }
                    }
                }
                if found {
                    list[at[p].0].kinds[at[p].1] = Kind::Assign { def, expr: Expr::Un("f.lo.d", x), ver, width };
                }
            }
            _ => {}
        }
    }
}

/// Follows addresses built in the block (`lui`, then `addiu`).
fn track(address: &mut HashMap<u8, u64>, i: &Insn) {
    match i.effect {
        Effect::SetAddr(rd, v) => {
            address.insert(rd, v);
        }
        Effect::AddImm(rd, rs, v) => match address.get(&rs).copied() {
            Some(a) => {
                address.insert(rd, a.wrapping_add(v as u64));
            }
            None => {
                address.remove(&rd);
            }
        },
        Effect::Write(rd) | Effect::Mem(rd, ..) => {
            address.remove(&rd);
        }
        Effect::None => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn c_of(words: &[u32]) -> String {
        let insns: Vec<(u64, Insn)> = words
            .iter()
            .enumerate()
            .map(|(k, w)| (0x1000 + 4 * k as u64, crate::mips::decode_word(*w, 0x1000 + 4 * k as u64, false).expect("decodes")))
            .collect();
        let f = build(0x1000, &Blocks::from([(0x1000, (insns, Vec::new()))]), false, &[]).expect("builds");
        let names = |_: u64| None;
        let o = super::super::COptions {
            name: "f",
            entry: 0x1000,
            returns: false,
            args: args(false).to_vec(),
            names: &names,
            callee: &|_| None,
            switches: Default::default(),
            constant: &|_, _| None,
        };
        f.to_c(&o).iter().map(|l| l.tokens.iter().map(|t| t.t.as_str()).collect::<String>()).collect::<Vec<_>>().join("\n")
    }

    const JR_RA: u32 = 0x03e0_0008;

    #[test]
    fn double_arithmetic_and_return() {
        // add.d f0, f12, f14; mul.d f0, f0, f14; jr ra; nop
        let c = c_of(&[0x462e_6000, 0x462e_0002, JR_RA, 0]);
        assert!(c.contains("double f(double a1, double a2)") && c.contains("return (a1 + a2) * a2;"), "{c}");
    }

    #[test]
    fn a_double_compare_and_branch() {
        // c.lt.d f12, f14; bc1t +; nop; mov.d f12, f14; mov.d f0, f12; jr ra; nop
        let word = |w: u32, at: u64| (at, crate::mips::decode_word(w, at, false).expect("decodes"));
        let edge = |to, kind| Edge { to, kind };
        let a = vec![word(0x462e_603c, 0x1000), word(0x4501_0002, 0x1004), word(0, 0x1008)];
        let b = vec![word(0x4620_7306, 0x100c)];
        let c = vec![word(0x4620_6006, 0x1010), word(JR_RA, 0x1014), word(0, 0x1018)];
        let blocks = Blocks::from([
            (0x1000, (a, vec![edge(0x1010, EdgeKind::True), edge(0x100c, EdgeKind::False)])),
            (0x100c, (b, vec![edge(0x1010, EdgeKind::Fall)])),
            (0x1010, (c, Vec::new())),
        ]);
        let f = build(0x1000, &blocks, false, &[]).expect("builds");
        let names = |_: u64| None;
        let o = super::super::COptions {
            name: "f",
            entry: 0x1000,
            returns: false,
            args: args(false).to_vec(),
            names: &names,
            callee: &|_| None,
            switches: Default::default(),
            constant: &|_, _| None,
        };
        let c = f.to_c(&o).iter().map(|l| l.tokens.iter().map(|t| t.t.as_str()).collect::<String>()).collect::<Vec<_>>().join("\n");
        assert!(c.contains("double f(double a1, double a2)") && c.contains("if (a1 >= a2)") && c.contains("a1 = a2;"), "{c}");
    }
}
