//! RISC-V (RV32 / RV64) lifting into the SSA IR.
//!
//! `a0` is variable 0 and `sp` variable 4, so the passes and the C generator need no cases of their own; `zero`
//! is the constant 0. RISC-V has no flags: a branch carries its own compare. On RV64 the `w` instructions keep a
//! 32-bit result sign-extended, and that is how they are written (`(int)(a + b)`).

use std::collections::{BTreeMap, HashMap};

use super::a64::{sign_extend, sx32, zx32};
use super::lower::{assign, bin, jump_if, lower, plus, text_of, truth, un, use_of, Cond, Item, Items};
use super::{build_lifted, Expr, Isa, Kind, SsaFunction, Var, RSP};
use crate::model::Edge;
use crate::riscv::{Effect, Insn, Op};

const A0: u8 = 10;
const SP: u8 = 2;
const RA: u8 = 1;

/// Argument registers `a0`–`a7`, as variables.
pub(crate) const ARGS: [Var; 8] = [0, 11, 12, 13, 14, 15, 16, 17];

/// The registers a call may change besides `a0`: `ra`, `t0`–`t6`, `a1`–`a7`.
const CLOBBERED: [u8; 15] = [1, 5, 6, 7, 11, 12, 13, 14, 15, 16, 17, 28, 29, 30, 31];

/// `ra` and `s0`–`s11`: what a function saves in its prologue.
pub(super) const SAVED: &[Var] = &[1, 8, 9, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27];

/// The variable of register `n`: `a0` ↔ 0, `sp` ↔ 4, and `tp` (register 4) takes 10.
fn var(n: u8) -> Var {
    match n {
        A0 => 0,
        SP => RSP,
        4 => 10,
        n => n,
    }
}

pub(super) fn name(v: Var) -> &'static str {
    let n = match v {
        0 => A0,
        RSP => SP,
        10 => 4,
        v => v,
    };
    crate::riscv::REGS.get(usize::from(n)).copied().unwrap_or("x?")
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
    fn def(&self, rd: u8, e: Expr) -> Vec<Kind> {
        // a write to `zero` is discarded
        if rd == 0 {
            return Vec::new();
        }
        vec![assign(var(rd), if self.wide { 64 } else { 32 }, e)]
    }

    fn generic(&self, i: &Insn) -> Vec<Kind> {
        let store = i.mnemonic.starts_with('s') && matches!(i.effect, Effect::Mem(0, ..) | Effect::None);
        let (mut reads, mut writes) = (Vec::new(), Vec::new());
        for (k, op) in i.ops.iter().enumerate() {
            match *op {
                Op::Reg(r) if r != 0 && k == 0 && !store => writes.push(var(r)),
                Op::Reg(r) | Op::Mem(_, r) if r != 0 => reads.push(var(r)),
                _ => {}
            }
        }
        vec![text_of(text(i), reads, writes)]
    }

    fn call(&self, target: String, through: Option<Expr>) -> Vec<Kind> {
        let args = through.into_iter().chain(ARGS.iter().map(|v| use_of(*v))).collect();
        vec![Kind::Call { target, args, ret: Some((0, 0)), clobbers: CLOBBERED.iter().map(|r| (var(*r), 0)).collect() }]
    }

    /// Lifts one instruction. `known` is the address a jump through a register goes to, when the block says.
    fn lift(&self, i: &Insn, known: Option<u64>) -> Vec<Kind> {
        use Op::{Addr, Imm, Mem, Reg};
        let bits: i64 = if self.wide { 64 } else { 32 };
        let count = |e: Expr, w: i64| match e {
            Expr::Const(c) => Expr::Const(c & (w - 1)),
            e => bin("&", e, Expr::Const(w - 1)),
        };
        let m = i.mnemonic.as_str();
        // `op rd, rs1, rs2` and `op rd, rs1, imm`
        if let [Reg(rd), Reg(rs1), last @ (Reg(_) | Imm(_))] = i.ops.as_slice() {
            let b = match last {
                Reg(r) => reg(*r),
                Imm(v) => Expr::Const(*v),
                _ => return self.generic(i),
            };
            let a = reg(*rs1);
            let e = match m {
                "add" => bin("+", a, b),
                "addi" => {
                    let Expr::Const(v) = b else { return self.generic(i) };
                    plus(a, v)
                }
                "sub" => bin("-", a, b),
                "and" | "andi" => bin("&", a, b),
                "or" | "ori" => bin("|", a, b),
                "xor" | "xori" => bin("^", a, b),
                "sll" | "slli" => bin("<<", a, count(b, bits)),
                "srl" | "srli" => bin(">>", a, count(b, bits)),
                "sra" | "srai" => bin(">>s", a, count(b, bits)),
                "slt" | "slti" => truth("l", a, b),
                "sltu" | "sltiu" => truth("b", a, b),
                "mul" => bin("*", a, b),
                "mulh" => bin(if self.wide { "mulh" } else { "mulh32" }, a, b),
                "mulhu" => bin(if self.wide { "umulh" } else { "umulh32" }, a, b),
                "div" => bin("/", a, b),
                "divu" => bin("/u", a, b),
                "rem" => bin("%", a, b),
                "remu" => bin("%u", a, b),
                "addw" => sx32(bin("+", a, b)),
                "addiw" => {
                    let Expr::Const(v) = b else { return self.generic(i) };
                    sx32(plus(a, v))
                }
                "subw" => sx32(bin("-", a, b)),
                "mulw" => sx32(bin("*", a, b)),
                "sllw" | "slliw" => sx32(bin("<<", a, count(b, 32))),
                "srlw" | "srliw" => sx32(bin(">>", zx32(a), count(b, 32))),
                "sraw" | "sraiw" => bin(">>s", sx32(a), count(b, 32)),
                "divw" => sx32(bin("/", sx32(a), sx32(b))),
                "divuw" => sx32(bin("/u", zx32(a), zx32(b))),
                "remw" => sx32(bin("%", sx32(a), sx32(b))),
                "remuw" => sx32(bin("%u", zx32(a), zx32(b))),
                _ => return self.generic(i),
            };
            return self.def(*rd, e);
        }
        match (m, i.ops.as_slice()) {
            ("nop" | "fence" | "fence.i", _) => Vec::new(),
            ("li", [Reg(rd), Imm(v)]) => self.def(*rd, Expr::Const(*v)),
            ("lui" | "auipc", [Reg(rd), _]) => match i.effect {
                Effect::SetAddr(_, v) => self.def(*rd, Expr::Const(if self.wide { v as i64 } else { i64::from(v as i32) })),
                _ => self.generic(i),
            },
            ("mv", [Reg(rd), Reg(rs)]) => self.def(*rd, reg(*rs)),
            ("not", [Reg(rd), Reg(rs)]) => self.def(*rd, un("~", reg(*rs))),
            ("neg", [Reg(rd), Reg(rs)]) => self.def(*rd, un("-", reg(*rs))),
            ("negw", [Reg(rd), Reg(rs)]) => self.def(*rd, sx32(un("-", reg(*rs)))),
            ("sext.w", [Reg(rd), Reg(rs)]) => self.def(*rd, sx32(reg(*rs))),
            ("seqz", [Reg(rd), Reg(rs)]) => self.def(*rd, truth("e", reg(*rs), Expr::Const(0))),
            ("snez", [Reg(rd), Reg(rs)]) => self.def(*rd, truth("ne", reg(*rs), Expr::Const(0))),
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
                    "lw" if self.wide => sx32(load),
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
            ("beqz" | "bnez", [Reg(rs), Addr(t)]) => {
                let cc = if m == "beqz" { "e" } else { "ne" };
                jump_if(Cond { cc: cc.into(), a: reg(*rs), b: Expr::Const(0) }, Some(*t)).to_vec()
            }
            ("beq" | "bne" | "blt" | "bge" | "bltu" | "bgeu", [Reg(a), Reg(b), Addr(t)]) => {
                let cc = match m {
                    "beq" => "e",
                    "bne" => "ne",
                    "blt" => "l",
                    "bge" => "ge",
                    "bltu" => "b",
                    _ => "ae",
                };
                jump_if(Cond { cc: cc.into(), a: reg(*a), b: reg(*b) }, Some(*t)).to_vec()
            }
            ("j", [Addr(t)]) => vec![Kind::Branch { cond: None, uses: Vec::new(), target: Some(*t) }],
            // `jal t0, …` calls a helper that keeps the registers (`__riscv_save_0`): not an ordinary call.
            ("jal", [Addr(t)]) => self.call(format!("sub_{t:X}"), None),
            ("ret", _) => vec![Kind::Return { val: Some(use_of(0)) }],
            ("jr" | "jalr", _) => {
                let Effect::Jalr(rd, rs1, off) = i.effect else { return self.generic(i) };
                let through = plus(reg(rs1), off);
                match (rd, known) {
                    (0, Some(t)) => vec![Kind::Branch { cond: None, uses: Vec::new(), target: Some(t) }],
                    (0, None) => {
                        let uses = std::iter::once(through).chain(ARGS.iter().map(|v| use_of(*v))).collect();
                        vec![Kind::Branch { cond: None, uses, target: None }]
                    }
                    (RA, Some(t)) => self.call(format!("sub_{t:X}"), None),
                    (RA, None) => self.call(format!("[{}]", self.text_plain(&through)), Some(through)),
                    _ => self.generic(i),
                }
            }
            _ => self.generic(i),
        }
    }

    fn text_plain(&self, e: &Expr) -> String {
        Expr::text_plain(e, super::Names { isa: Isa::RiscV, bits: if self.wide { 64 } else { 32 } })
    }
}

fn text(i: &Insn) -> String {
    let ops: Vec<String> = i
        .ops
        .iter()
        .map(|o| match o {
            Op::Reg(r) => crate::riscv::REGS[usize::from(*r)].to_string(),
            Op::FReg(r) => crate::riscv::FREGS[usize::from(*r)].to_string(),
            Op::Imm(v) => v.to_string(),
            Op::Mem(off, b) => format!("{off}({})", crate::riscv::REGS[usize::from(*b)]),
            Op::Addr(a) => format!("{a:#x}"),
            Op::Csr(c) => crate::riscv::csr_name(*c).map_or_else(|| format!("{c:#x}"), str::to_string),
        })
        .collect();
    format!("{} {}", i.mnemonic, ops.join(", ")).trim_end().to_string()
}

/// Builds the SSA form of a RISC-V function from its decoded blocks.
pub(crate) fn build(entry: u64, blocks: &Blocks, wide: bool) -> SsaFunction {
    let lifter = Lifter { wide };
    let mut items = Items::new();
    for (start, (insns, edges)) in blocks {
        // Addresses built in this block (`auipc` / `lui`, then `addi`), for a call or jump through the register.
        let mut address: HashMap<u8, u64> = HashMap::new();
        let mut list = Vec::new();
        for (at, i) in insns {
            let known = match i.effect {
                Effect::Jalr(_, rs1, off) => address.get(&rs1).map(|a| a.wrapping_add(off as u64)),
                _ => None,
            };
            list.push(Item { address: *at, next: at + u64::from(i.len), kinds: lifter.lift(i, known), under: None });
            match i.effect {
                Effect::SetAddr(rd, v) => {
                    address.insert(rd, v);
                }
                Effect::AddImm(rd, rs1, v) => match address.get(&rs1).copied() {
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
                Effect::Jalr(..) => address.clear(),
                Effect::None => {
                    if i.target.is_some() {
                        address.clear();
                    }
                }
            }
        }
        items.insert(*start, (list, edges.clone()));
    }
    build_lifted(entry, lower(items), if wide { 64 } else { 32 }, Isa::RiscV, &ARGS)
}
