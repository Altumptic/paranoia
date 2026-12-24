//! 32-bit ARM lifting into the SSA IR, for ARM and Thumb-2 code. The passes and the C generator are shared with the
//! other architectures.
//!
//! `r0` is variable 0 (the result register, like `rax`), `sp` is variable 4 and `r4` takes 31, so nothing
//! downstream needs to know the ISA. Conditions use the x86 names the C generator knows. A compare is two hidden
//! variables and the carry flag a third (see [`super::lower`]); an instruction with a condition (its own in ARM state,
//! from the `it` block in Thumb) becomes a conditional value or a block that is jumped over. Instructions the lifter
//! does not model, floating point among them, are kept as text with the registers they read and write.

use std::collections::{BTreeMap, HashMap};

use yaxpeax_arm::armv7::{ConditionCode, Instruction, Opcode, Operand, Reg, RegShift, RegShiftStyle, ShiftStyle};

use super::arm_fp;
use super::lower::{
    self, bin, byte_swap, choose, jump_if, plus, reaching, rotl, text_of, truth, un, use_of, Compared, Cond, Item, Items, CARRY, FLAG_A,
    FLAG_B, TEMP,
};
use super::{build_lifted, Expr, Isa, Kind, SsaFunction, Var, RSP};
use crate::arm::Insn;
use crate::model::Edge;

/// Argument registers `r0`–`r3` (AAPCS), as variables.
pub(crate) const ARGS: [Var; 4] = [0, 1, 2, 3];

/// Registers a call may change besides the result `r0`: `r1`–`r3`, `r12` and the link register.
const CLOBBERED: [u8; 5] = [1, 2, 3, 12, 14];

const LR: u8 = 14;
const PC: u8 = 15;

/// The variable of register `n`: `sp` (13) is the stack pointer slot, `r4` takes 31.
pub(super) fn var(n: u8) -> Var {
    match n {
        4 => 31,
        13 => RSP,
        n => Var::from(n),
    }
}

fn konst(v: impl Into<i64>) -> Expr {
    Expr::Const(v.into())
}

fn assign(def: Var, expr: Expr) -> Kind {
    lower::assign(def, 32, expr)
}

/// The destination register of an instruction: its variable (`None` for `pc`, which is a jump).
fn dst(op: &Operand) -> Option<Var> {
    match op {
        Operand::Reg(r) if r.number() != PC => Some(var(r.number())),
        _ => None,
    }
}

/// The address a load or store uses, and a base-register update before or after it.
struct Mem {
    addr: Expr,
    pre: Option<(Var, Expr)>,
    post: Option<(Var, Expr)>,
}

/// The x86 name of an ARM condition, or `None` for "always".
fn cond_name(c: ConditionCode) -> Option<&'static str> {
    Some(match c {
        ConditionCode::EQ => "e",
        ConditionCode::NE => "ne",
        ConditionCode::HS => "ae",
        ConditionCode::LO => "b",
        ConditionCode::MI => "s",
        ConditionCode::PL => "ns",
        ConditionCode::VS => "o",
        ConditionCode::VC => "no",
        ConditionCode::HI => "a",
        ConditionCode::LS => "be",
        ConditionCode::GE => "ge",
        ConditionCode::LT => "l",
        ConditionCode::GT => "g",
        ConditionCode::LE => "le",
        ConditionCode::AL => return None,
    })
}

/// Decoded blocks of a function: start → (instructions with their addresses, edges).
pub(crate) type Blocks = BTreeMap<u64, (Vec<(u64, Insn)>, Vec<Edge>)>;

/// Reads a 32-bit constant of the literal pool: memory that holds code and is not writable.
pub(crate) type Literal<'a> = &'a dyn Fn(u64) -> Option<u32>;

/// The registers in a `push` / `pop` list, lowest first.
fn list(op: &Operand) -> Vec<u8> {
    match op {
        Operand::RegList(mask) => (0..16u8).filter(|r| mask & (1 << r) != 0).collect(),
        _ => Vec::new(),
    }
}

/// What the flags hold: the compare behind N, Z and V, and whether [`CARRY`] is the carry flag.
type Flags = [Compared; 2];

/// The place of an instruction and what is in force there.
struct At<'a> {
    ip: u64,
    thumb: bool,
    state: Flags,
    literal: Literal<'a>,
}

/// A lifted instruction: its statements, the condition they run under and the flags after it.
struct Lifted {
    kinds: Vec<Kind>,
    under: Option<Cond>,
    state: Flags,
}

impl At<'_> {
    /// What `pc` reads as: the address of the instruction plus 4 (Thumb) or 8 (ARM).
    fn pc(&self) -> u64 {
        self.ip + if self.thumb { 4 } else { 8 }
    }

    fn value(&self, r: Reg) -> Expr {
        if r.number() == PC {
            konst(self.pc() as i64)
        } else {
            use_of(var(r.number()))
        }
    }

    /// A register operand as a value.
    fn reg(&self, op: &Operand) -> Option<Expr> {
        match op {
            Operand::Reg(r) => Some(self.value(*r)),
            _ => None,
        }
    }

    fn shifted(&self, s: RegShift) -> Option<Expr> {
        let (style, base, by) = match s.into_shift() {
            RegShiftStyle::RegImm(s) => (s.stype(), self.value(s.shiftee()), konst(s.imm())),
            RegShiftStyle::RegReg(s) => (s.stype(), self.value(s.shiftee()), self.value(s.shifter())),
        };
        self.shift(style, base, by)
    }

    fn shift(&self, style: ShiftStyle, base: Expr, by: Expr) -> Option<Expr> {
        Some(match (style, &by) {
            (ShiftStyle::RRX, _) if self.state[1] == Compared::Both => {
                bin("|", bin("<<", use_of(CARRY), konst(31)), bin(">>", base, konst(1)))
            }
            (ShiftStyle::RRX, _) => return None,
            (ShiftStyle::LSL | ShiftStyle::LSR | ShiftStyle::ASR, Expr::Const(0)) => base,
            (ShiftStyle::LSL | ShiftStyle::LSR, Expr::Const(32..)) => konst(0),
            (ShiftStyle::ASR, Expr::Const(32..)) => bin(">>s", base, konst(31)),
            (ShiftStyle::LSL, _) => bin("<<", base, by),
            (ShiftStyle::LSR, _) => bin(">>", base, by),
            (ShiftStyle::ASR, _) => bin(">>s", base, by),
            (ShiftStyle::ROR, Expr::Const(n)) => rotl(base, 32 - (*n as u32 % 32), 32),
            (ShiftStyle::ROR, _) => {
                let left = bin("&", bin("-", konst(32), by.clone()), konst(31));
                bin("|", bin(">>", base.clone(), bin("&", by, konst(31))), bin("<<", base, left))
            }
        })
    }

    /// The last bit a shift by a constant moves out: the carry of a flag-setting shift. `None` when it is not known.
    fn shifted_out(&self, style: ShiftStyle, base: Expr, by: i64) -> Option<Expr> {
        let bit = match style {
            ShiftStyle::RRX => 0,
            _ if by == 0 => return None,
            ShiftStyle::LSL if by <= 32 => 32 - by,
            ShiftStyle::LSR | ShiftStyle::ASR if by <= 32 => by - 1,
            ShiftStyle::ROR => (by - 1) & 31,
            _ => return None,
        };
        Some(bin("&", if bit == 0 { base } else { bin(">>", base, konst(bit)) }, konst(1)))
    }

    /// A flexible second operand: an immediate, a register, or a shifted register.
    fn src(&self, op: &Operand) -> Option<Expr> {
        match op {
            Operand::Imm32(v) => Some(konst(*v)),
            Operand::Imm12(v) => Some(konst(*v)),
            Operand::Reg(r) => Some(self.value(*r)),
            Operand::RegShift(s) => self.shifted(*s),
            _ => None,
        }
    }

    /// The carry flag after a logical instruction with this second operand.
    fn logical_carry(&self, op: &Operand) -> Carry {
        match op {
            Operand::Reg(_) => Carry::Kept,
            // (a constant above 255 is a rotated one, which sets the carry to its top bit; the rotation is not known here)
            Operand::Imm32(v) if *v < 256 => Carry::Kept,
            Operand::Imm12(_) => Carry::Kept,
            Operand::RegShift(s) => match s.into_shift() {
                RegShiftStyle::RegImm(s) => {
                    self.shifted_out(s.stype(), self.value(s.shiftee()), s.imm().into()).map_or(Carry::Unknown, Carry::Is)
                }
                RegShiftStyle::RegReg(_) => Carry::Unknown,
            },
            _ => Carry::Unknown,
        }
    }

    fn mem(&self, op: &Operand) -> Option<Mem> {
        // (for an address, `pc` is rounded down to a word)
        let base = |r: Reg| if r.number() == PC { konst((self.pc() & !3) as i64) } else { self.value(r) };
        let index = |r: Reg, by: Expr, add: bool| bin(if add { "+" } else { "-" }, base(r), by);
        let at = |addr: Expr| Some(Mem { addr, pre: None, post: None });
        // The base is updated first, so the access is at the new base itself (not at base + offset again).
        let before = |r: Reg, addr: Expr| Some(Mem { addr: use_of(var(r.number())), pre: Some((var(r.number()), addr)), post: None });
        let after = |r: Reg, next: Expr| Some(Mem { addr: base(r), pre: None, post: Some((var(r.number()), next)) });
        let offset = |off: u16, add: bool| if add { i64::from(off) } else { -i64::from(off) };
        match *op {
            Operand::RegDeref(r) => at(base(r)),
            Operand::RegDerefPreindexOffset(r, off, add, false) => at(plus(base(r), offset(off, add))),
            Operand::RegDerefPreindexOffset(r, off, add, true) => before(r, plus(base(r), offset(off, add))),
            Operand::RegDerefPostindexOffset(r, off, add, _) => after(r, plus(base(r), offset(off, add))),
            Operand::RegDerefPreindexReg(r, m, add, false) => at(index(r, self.value(m), add)),
            Operand::RegDerefPreindexReg(r, m, add, true) => before(r, index(r, self.value(m), add)),
            Operand::RegDerefPostindexReg(r, m, add, _) => after(r, index(r, self.value(m), add)),
            Operand::RegDerefPreindexRegShift(r, s, add, false) => at(index(r, self.shifted(s)?, add)),
            Operand::RegDerefPreindexRegShift(r, s, add, true) => before(r, index(r, self.shifted(s)?, add)),
            Operand::RegDerefPostindexRegShift(r, s, add, _) => after(r, index(r, self.shifted(s)?, add)),
            _ => None,
        }
    }

    /// The branch target. Thumb offsets are in halfwords from `pc` and ARM offsets in words from the instruction; `blx` to the other state
    /// starts from `pc` rounded down to a word.
    fn target(&self, i: &Instruction) -> Option<u64> {
        let base = if i.opcode == Opcode::BLX { self.pc() & !3 } else { self.pc() };
        i.operands.iter().find_map(|o| match *o {
            Operand::BranchThumbOffset(off) => Some(base.wrapping_add((i64::from(off) * 2) as u64)),
            // (this offset already counts the 8 bytes of `pc`)
            Operand::BranchOffset(off) => Some(self.ip.wrapping_add((i64::from(off) * 4) as u64)),
            _ => None,
        })
    }

    /// The condition `cc` on the flags.
    fn test(&self, cc: &str) -> Cond {
        match (self.state, cc) {
            ([Compared::Both, _], _) => self.state[0].test(cc),
            ([_, Compared::Both], "ae" | "b") => Cond { cc: if cc == "ae" { "ne" } else { "e" }.into(), a: use_of(CARRY), b: konst(0) },
            _ => self.state[0].test(cc),
        }
    }

    /// Lifts one instruction that runs under `c`.
    fn lift(&self, i: &Insn, c: ConditionCode) -> Lifted {
        let under = cond_name(c).map(|cc| self.test(cc));
        let mut state = self.state;
        let i = match i {
            Insn::Core(i) => i,
            Insn::Fp(f) => {
                // Unconditional, or with nothing but plain assignments to guard.
                if let Some((kinds, flow)) = arm_fp::lift(f, self.pc(), self.literal) {
                    let kinds = match &under {
                        None => Some(kinds),
                        Some(c) => kinds
                            .into_iter()
                            .map(|k| match k {
                                Kind::Assign { def, ver, expr, width } => {
                                    Some(Kind::Assign { def, ver, expr: choose(c, expr, use_of(def)), width })
                                }
                                _ => None,
                            })
                            .collect(),
                    };
                    if let (Some(mut kinds), true) = (kinds, under.is_none() || !matches!(flow, arm_fp::Flow::Compare(..))) {
                        match flow {
                            arm_fp::Flow::Compare(a, b) => {
                                kinds.push(assign(FLAG_A, a));
                                kinds.push(assign(FLAG_B, b));
                                state = [Compared::Both, Compared::Both];
                            }
                            arm_fp::Flow::KeepsFlags | arm_fp::Flow::Plain => {}
                        }
                        return Lifted { kinds, under: None, state };
                    }
                }
                if f.sets_flags {
                    state = [Compared::Unknown; 2];
                }
                let text = crate::arm::Fp { condition: ConditionCode::AL, ..f.clone() }.to_string();
                let vars = |r: &[u8]| r.iter().filter(|r| **r != PC).map(|r| var(*r)).collect();
                return Lifted { kinds: vec![text_of(text, vars(&f.reads), vars(&f.writes))], under, state };
            }
        };
        // A branch's condition is the branch itself.
        if i.opcode == Opcode::B {
            let target = self.target(i);
            let kinds = match under {
                Some(c) => jump_if(c, target).to_vec(),
                None => vec![Kind::Branch { cond: None, uses: Vec::new(), target }],
            };
            return Lifted { kinds, under: None, state };
        }
        let mut out = Vec::new();
        let ok = self.model(i, &under, &mut out, &mut state).is_some();
        if !ok {
            out = vec![generic(i)];
            state = if sets_flags(i) { [Compared::Unknown; 2] } else { self.state };
        }
        // A compare already took its condition into account; another instruction may not have run.
        let compare = matches!(i.opcode, Opcode::CMP | Opcode::CMN | Opcode::TST | Opcode::TEQ);
        if under.is_some() {
            state = [self.state[0].meet(state[0]), self.state[1].meet(state[1])];
        }
        Lifted { kinds: out, under: under.filter(|_| !(compare && ok)), state }
    }

    /// The statements of an instruction the lifter models.
    fn model(&self, i: &Instruction, under: &Option<Cond>, out: &mut Vec<Kind>, state: &mut Flags) -> Option<()> {
        use Opcode as O;
        let ops = &i.operands;
        // `op rd, rn, op2`, or `op rd, op2` meaning `op rd, rd, op2`: the place of the last two.
        let (rn, op2) = if matches!(ops[2], Operand::Nothing) { (0, 1) } else { (1, 2) };
        // A 16-bit instruction in an `it` block leaves the flags alone.
        let s = i.s && !(self.thumb && !i.wide && under.is_some());
        // A result: into its register, with the flags of its value when the instruction sets them.
        let mut result = |out: &mut Vec<Kind>, e: Expr, carry: Carry| -> Option<()> {
            let d = dst(&ops[0])?;
            if s {
                match carry {
                    // (`rrxs` reads the old carry)
                    Carry::Is(c) if reads_carry(&e) => {
                        out.extend([assign(TEMP, e), assign(CARRY, c), assign(d, use_of(TEMP))]);
                        state[1] = Compared::Both;
                    }
                    Carry::Is(c) => {
                        out.extend([assign(CARRY, c), assign(d, e)]);
                        state[1] = Compared::Both;
                    }
                    carry => {
                        out.push(assign(d, e));
                        if matches!(carry, Carry::Unknown) {
                            state[1] = Compared::Unknown;
                        }
                    }
                }
                out.push(assign(FLAG_A, use_of(d)));
                out.push(assign(FLAG_B, konst(0)));
                state[0] = Compared::Zero;
            } else {
                out.push(assign(d, e));
            }
            Some(())
        };
        match i.opcode {
            O::CBZ | O::CBNZ => {
                let cc = if i.opcode == O::CBZ { "e" } else { "ne" };
                out.extend(jump_if(Cond { cc: cc.into(), a: self.reg(&ops[0])?, b: konst(0) }, self.target(i)));
            }
            O::BL => out.push(call(self.target(i).map_or_else(|| "?".into(), |t| format!("sub_{t:X}")), None)),
            O::BLX => out.push(match self.reg(&ops[0]) {
                Some(r) => call(format!("[{}]", Expr::text_plain(&r, super::Names { isa: Isa::Arm, bits: 32 })), Some(r)),
                None => call(format!("sub_{:X}", self.target(i)?), None),
            }),
            O::BX => out.push(match &ops[0] {
                Operand::Reg(r) if r.number() == LR => ret(),
                op => jump(self.reg(op)?),
            }),
            O::PUSH => self.push(&list(&ops[0]), out),
            O::POP => pop(&list(&ops[0]), out),
            O::LDM(add, pre, ..) | O::STM(add, pre, ..) => {
                self.multiple(matches!(i.opcode, O::LDM(..)), add, pre, ops, out)?;
            }
            // Instructions that write `pc` are jumps.
            O::MOV if matches!(ops[0], Operand::Reg(r) if r.number() == PC) => out.push(match &ops[1] {
                Operand::Reg(r) if r.number() == LR => ret(),
                op => jump(self.src(op)?),
            }),
            O::ADD | O::SUB if matches!(ops[0], Operand::Reg(r) if r.number() == PC) => {
                let op = if i.opcode == O::ADD { "+" } else { "-" };
                out.push(jump(bin(op, self.reg(&ops[rn])?, self.src(&ops[op2])?)));
            }
            O::TBB | O::TBH => return None,
            O::MOV | O::MVN => {
                let v = self.src(&ops[1])?;
                let e = if i.opcode == O::MVN { un("~", v) } else { v };
                result(out, e, self.logical_carry(&ops[1]))?;
            }
            O::MOVT => {
                let (d, v) = (dst(&ops[0])?, imm(&ops[1])?);
                out.push(assign(d, bin("|", bin("&", use_of(d), konst(0xffff)), konst(v << 16))));
            }
            O::ADR => {
                // (Thumb: added to `pc` rounded down to a word; ARM: decoded as an `add` or `sub` of `pc`)
                let off = ops[1..].iter().find_map(imm)?;
                out.push(assign(dst(&ops[0])?, konst(((self.pc() & !3) as i64).wrapping_add(off))));
            }
            // `adr.w` is decoded as an `add` or `sub` of `pc`
            O::ADD | O::SUB if self.thumb && matches!(ops[rn], Operand::Reg(r) if r.number() == PC) && imm(&ops[op2]).is_some() => {
                let off = imm(&ops[op2])?;
                let base = (self.pc() & !3) as i64;
                out.push(assign(dst(&ops[0])?, konst(if i.opcode == O::ADD { base + off } else { base - off })));
            }
            O::ADD => {
                let (a, b) = (self.reg(&ops[rn])?, self.src(&ops[op2])?);
                // Adding a constant sets the flags like comparing with its negative.
                if let (true, Expr::Const(k)) = (s && b != konst(0), &b) {
                    let d = dst(&ops[0])?;
                    let minus = konst(i64::from((*k as i32).wrapping_neg()));
                    out.push(assign(CARRY, truth("ae", a.clone(), minus.clone())));
                    out.push(assign(FLAG_A, a.clone()));
                    out.push(assign(FLAG_B, minus));
                    out.push(assign(d, sum(a, b)));
                    *state = [Compared::Both; 2];
                    return Some(());
                }
                let e = if b == konst(0) { a.clone() } else { sum(a.clone(), b) };
                result(out, e.clone(), Carry::Is(truth("b", e, a)))?;
            }
            O::SUB | O::RSB => {
                let (a, b) = (self.reg(&ops[rn])?, self.src(&ops[op2])?);
                let (a, b) = if i.opcode == O::SUB { (a, b) } else { (b, a) };
                let d = dst(&ops[0])?;
                let e = match &b {
                    Expr::Const(0) => a.clone(),
                    Expr::Const(k) => plus(a.clone(), -k),
                    b => bin("-", a.clone(), b.clone()),
                };
                if s {
                    out.push(assign(CARRY, truth("ae", a.clone(), b.clone())));
                    out.push(assign(FLAG_A, a));
                    out.push(assign(FLAG_B, b));
                    *state = [Compared::Both; 2];
                }
                out.push(assign(d, e));
            }
            // With the carry flag: a subtraction adds the complement and the carry.
            O::ADC | O::SBC | O::RSC if self.state[1] == Compared::Both => {
                let (a, b) = (self.reg(&ops[rn])?, self.src(&ops[op2])?);
                let (a, b) = if i.opcode == O::RSC { (b, a) } else { (a, b) };
                let d = dst(&ops[0])?;
                let e = if i.opcode == O::ADC {
                    bin("+", bin("+", a.clone(), b.clone()), use_of(CARRY))
                } else {
                    bin("-", bin("-", a.clone(), b.clone()), bin("-", konst(1), use_of(CARRY)))
                };
                if !s {
                    out.push(assign(d, e));
                    return Some(());
                }
                out.push(assign(TEMP, e));
                if i.opcode == O::ADC {
                    state[0] = Compared::Unknown;
                } else {
                    // The high half of a 64-bit compare: less when it is less, or equal with a borrow from the low half.
                    let borrow = bin("-", use_of(CARRY), konst(1));
                    let order = choose(&cond("l", a.clone(), b.clone()), konst(-1), konst(1));
                    out.push(assign(FLAG_A, choose(&cond("e", a.clone(), b), borrow, order)));
                    out.push(assign(FLAG_B, konst(0)));
                    state[0] = Compared::Less;
                }
                let carry = choose(&cond("e", use_of(TEMP), a.clone()), use_of(CARRY), truth("b", use_of(TEMP), a));
                out.push(assign(CARRY, carry));
                out.push(assign(d, use_of(TEMP)));
            }
            O::AND | O::ORR | O::EOR | O::BIC | O::ORN => {
                let (a, b) = (self.reg(&ops[rn])?, self.src(&ops[op2])?);
                let e = match i.opcode {
                    O::AND => bin("&", a, b),
                    O::ORR => bin("|", a, b),
                    O::EOR => bin("^", a, b),
                    O::BIC => bin("&", a, un("~", b)),
                    _ => bin("|", a, un("~", b)),
                };
                result(out, e, self.logical_carry(&ops[op2]))?;
            }
            O::LSL | O::LSR | O::ASR | O::ROR | O::RRX => {
                let style = match i.opcode {
                    O::LSL => ShiftStyle::LSL,
                    O::LSR => ShiftStyle::LSR,
                    O::ASR => ShiftStyle::ASR,
                    O::ROR => ShiftStyle::ROR,
                    _ => ShiftStyle::RRX,
                };
                let (a, by) = if i.opcode == O::RRX { (self.reg(&ops[1])?, konst(1)) } else { (self.reg(&ops[rn])?, self.src(&ops[op2])?) };
                let carry = match by {
                    Expr::Const(n) => self.shifted_out(style, a.clone(), n).map_or(Carry::Unknown, Carry::Is),
                    _ => Carry::Unknown,
                };
                result(out, self.shift(style, a, by)?, carry)?;
            }
            O::CMP | O::CMN | O::TST | O::TEQ => {
                let (a, b) = (self.reg(&ops[0])?, self.src(&ops[1])?);
                let (a, b, carry, kind) = match i.opcode {
                    O::CMP => (a.clone(), b.clone(), Carry::Is(truth("ae", a, b)), Compared::Both),
                    O::CMN => match b {
                        // compares with minus n
                        Expr::Const(n) if n != 0 => {
                            let b = konst(i64::from((n as i32).wrapping_neg()));
                            (a.clone(), b.clone(), Carry::Is(truth("ae", a, b)), Compared::Both)
                        }
                        b => (bin("+", a.clone(), b.clone()), konst(0), Carry::Is(truth("b", bin("+", a.clone(), b), a)), Compared::Zero),
                    },
                    O::TST if a == b => (a, konst(0), self.logical_carry(&ops[1]), Compared::Zero),
                    O::TST => (bin("&", a, b), konst(0), self.logical_carry(&ops[1]), Compared::Zero),
                    _ => (bin("^", a, b), konst(0), self.logical_carry(&ops[1]), Compared::Zero),
                };
                let mut set = |v: Var, e: Expr| {
                    out.push(assign(
                        v,
                        match under {
                            Some(c) => choose(c, e, use_of(v)),
                            None => e,
                        },
                    ));
                };
                // (the condition may read any of the three, so they change last)
                let mut pending = vec![(FLAG_A, a), (FLAG_B, b)];
                state[0] = kind;
                match carry {
                    Carry::Is(c) => {
                        state[1] = Compared::Both;
                        pending.push((CARRY, c));
                    }
                    Carry::Kept => {}
                    Carry::Unknown => state[1] = Compared::Unknown,
                }
                if under.is_none() {
                    pending.into_iter().for_each(|(v, e)| set(v, e));
                } else {
                    let c = under.as_ref().expect("checked");
                    let temps = [TEMP, TEMP_B, TEMP_C];
                    for (t, (v, e)) in temps.into_iter().zip(&pending) {
                        out.push(assign(t, choose(c, e.clone(), use_of(*v))));
                    }
                    for (t, (v, _)) in temps.into_iter().zip(&pending) {
                        out.push(assign(*v, use_of(t)));
                    }
                }
            }
            O::MUL => result(out, bin("*", self.reg(&ops[rn])?, self.reg(&ops[op2])?), Carry::Kept)?,
            O::MLA => result(out, bin("+", bin("*", self.reg(&ops[1])?, self.reg(&ops[2])?), self.reg(&ops[3])?), Carry::Kept)?,
            O::MLS => result(out, bin("-", self.reg(&ops[3])?, bin("*", self.reg(&ops[1])?, self.reg(&ops[2])?)), Carry::Kept)?,
            O::UMULL | O::SMULL | O::UMLAL | O::SMLAL if !s => {
                let (lo, hi) = (dst(&ops[0])?, dst(&ops[1])?);
                let (a, b) = (self.reg(&ops[2])?, self.reg(&ops[3])?);
                let high = bin(if matches!(i.opcode, O::UMULL | O::UMLAL) { "umulh32" } else { "mulh32" }, a.clone(), b.clone());
                out.push(assign(TEMP, bin("*", a, b)));
                if matches!(i.opcode, O::UMULL | O::SMULL) {
                    out.push(assign(hi, high));
                    out.push(assign(lo, use_of(TEMP)));
                } else {
                    let low = bin("+", use_of(lo), use_of(TEMP));
                    let carry = truth("b", low.clone(), use_of(TEMP));
                    out.push(assign(hi, bin("+", bin("+", use_of(hi), high), carry)));
                    out.push(assign(lo, low));
                }
            }
            O::SMMUL => out.push(assign(dst(&ops[0])?, bin("mulh32", self.reg(&ops[1])?, self.reg(&ops[2])?))),
            O::SMMLA => {
                let high = bin("mulh32", self.reg(&ops[1])?, self.reg(&ops[2])?);
                out.push(assign(dst(&ops[0])?, bin("+", high, self.reg(&ops[3])?)));
            }
            O::SMUL(top_a, top_b) | O::SMLA(top_a, top_b) => {
                let product = bin("*", half(self.reg(&ops[1])?, top_a), half(self.reg(&ops[2])?, top_b));
                let e = if matches!(i.opcode, O::SMUL(..)) { product } else { bin("+", product, self.reg(&ops[3])?) };
                out.push(assign(dst(&ops[0])?, e));
            }
            // 32 x 16 bits, the top 32 bits of the 48-bit product
            O::SMULW(top) | O::SMLAW(top) => {
                let b = self.reg(&ops[2])?;
                let b = if top { bin("&", b, konst(0xffff_0000u32)) } else { bin("<<", b, konst(16)) };
                let product = bin("mulh32", self.reg(&ops[1])?, b);
                let e = if matches!(i.opcode, O::SMULW(_)) { product } else { bin("+", product, self.reg(&ops[3])?) };
                out.push(assign(dst(&ops[0])?, e));
            }
            O::UDIV | O::SDIV => {
                let op = if i.opcode == O::UDIV { "/u" } else { "/" };
                out.push(assign(dst(&ops[0])?, bin(op, self.reg(&ops[1])?, self.reg(&ops[2])?)));
            }
            O::SXTB | O::SXTH | O::UXTB | O::UXTH | O::UXTB16 | O::SXTAB | O::SXTAH | O::UXTAB | O::UXTAH => {
                let add = matches!(i.opcode, O::SXTAB | O::SXTAH | O::UXTAB | O::UXTAH);
                let k = 1 + usize::from(add);
                let x = self.reg(&ops[k])?;
                let x = match ops[k + 1] {
                    // (a byte or halfword that a shift alone brings down)
                    Operand::Ror(n) if matches!(i.opcode, O::UXTB | O::SXTB | O::UXTAB | O::SXTAB) || n <= 16 && i.opcode != O::UXTB16 => {
                        if n == 0 {
                            x
                        } else {
                            bin(">>", x, konst(n))
                        }
                    }
                    Operand::Ror(n) => rotl(x, 32 - u32::from(n), 32),
                    Operand::Nothing => x,
                    _ => return None,
                };
                let e = match i.opcode {
                    O::UXTB | O::UXTAB => bin("&", x, konst(0xff)),
                    O::UXTH | O::UXTAH => bin("&", x, konst(0xffff)),
                    O::UXTB16 => bin("&", x, konst(0x00ff_00ff)),
                    O::SXTB | O::SXTAB => sign_extend(x, 8),
                    _ => sign_extend(x, 16),
                };
                out.push(assign(dst(&ops[0])?, if add { bin("+", self.reg(&ops[1])?, e) } else { e }));
            }
            // A bit field: its lowest bit and its width.
            O::UBFX | O::SBFX => {
                let (x, lsb, width) = (self.reg(&ops[1])?, imm(&ops[2])?, imm(&ops[3])?);
                if !(1..=32 - lsb).contains(&width) {
                    return None;
                }
                let e = if i.opcode == O::UBFX {
                    let low = if lsb == 0 { x } else { bin(">>", x, konst(lsb)) };
                    if lsb + width == 32 {
                        low
                    } else {
                        bin("&", low, konst((1i64 << width) - 1))
                    }
                } else {
                    let up = if lsb + width == 32 { x } else { bin("<<", x, konst(32 - lsb - width)) };
                    if width == 32 {
                        up
                    } else {
                        bin(">>s", up, konst(32 - width))
                    }
                };
                out.push(assign(dst(&ops[0])?, e));
            }
            O::BFI | O::BFC => {
                let (d, lsb, width) = (dst(&ops[0])?, imm(&ops[2])?, imm(&ops[3])?);
                if !(1..=32 - lsb).contains(&width) {
                    return None;
                }
                let mask = ((1i64 << width) - 1) << lsb;
                let keep = bin("&", use_of(d), konst(!mask & 0xffff_ffff));
                let e = if i.opcode == O::BFC {
                    keep
                } else {
                    let x = self.reg(&ops[1])?;
                    let up = if lsb == 0 { x } else { bin("<<", x, konst(lsb)) };
                    bin("|", keep, bin("&", up, konst(mask)))
                };
                out.push(assign(d, e));
            }
            O::CLZ => out.push(assign(dst(&ops[0])?, un("__clz32", self.reg(&ops[1])?))),
            O::REV => out.push(assign(dst(&ops[0])?, byte_swap(&self.reg(&ops[1])?, 4))),
            O::REVSH => out.push(assign(dst(&ops[0])?, sign_extend(byte_swap(&self.reg(&ops[1])?, 2), 16))),
            O::REV16 => {
                let x = self.reg(&ops[1])?;
                let down = bin("&", bin(">>", x.clone(), konst(8)), konst(0x00ff_00ff));
                let up = bin("&", bin("<<", x, konst(8)), konst(0xff00_ff00u32));
                out.push(assign(dst(&ops[0])?, bin("|", down, up)));
            }
            // Clamped to a signed or unsigned number of `n` bits.
            O::SSAT | O::USAT => {
                let (n, x) = (imm(&ops[1])?, self.src(&ops[2])?);
                let (low, high) = match i.opcode {
                    O::SSAT if (1..=32).contains(&n) => (-(1i64 << (n - 1)), (1i64 << (n - 1)) - 1),
                    O::USAT if n < 32 => (0, (1i64 << n) - 1),
                    _ => return None,
                };
                let upper = choose(&cond("g", x.clone(), konst(high)), konst(high), x.clone());
                out.push(assign(dst(&ops[0])?, choose(&cond("l", x, konst(low)), konst(low), upper)));
            }

            // Loads and stores.
            O::LDR | O::LDRB | O::LDRH | O::LDRSB | O::LDRSH => {
                let size = match i.opcode {
                    O::LDRB | O::LDRSB => 1,
                    O::LDRH | O::LDRSH => 2,
                    _ => 4,
                };
                let m = self.mem(&ops[1])?;
                if matches!(ops[0], Operand::Reg(r) if r.number() == PC) {
                    // `ldr pc, [sp], #4` returns; another load of `pc` jumps through a table or a pointer.
                    let returns = m.post.as_ref().is_some_and(|(v, _)| *v == RSP);
                    if !returns {
                        out.push(assign(TEMP, Expr::Load(4, Box::new(m.addr))));
                    }
                    out.extend(m.post.map(|(v, e)| assign(v, e)));
                    out.push(if returns { ret() } else { jump(use_of(TEMP)) });
                    return Some(());
                }
                let d = dst(&ops[0])?;
                with_writeback(m, out, |addr| {
                    if let (Expr::Const(a), 4) = (&addr, size) {
                        if let Some(v) = (self.literal)(*a as u64) {
                            return vec![assign(d, konst(v))];
                        }
                    }
                    let load = Expr::Load(size, Box::new(addr));
                    vec![assign(d, if matches!(i.opcode, O::LDRSB | O::LDRSH) { sign_extend(load, size * 8) } else { load })]
                });
            }
            O::STR | O::STRB | O::STRH => {
                let size = match i.opcode {
                    O::STRB => 1,
                    O::STRH => 2,
                    _ => 4,
                };
                let val = self.reg(&ops[0])?;
                let m = self.mem(&ops[1])?;
                // (`str r0, [r0, #4]!` cannot happen: the encoding is unpredictable)
                with_writeback(m, out, |addr| vec![Kind::Store { size, addr, val }]);
            }
            O::LDRD => {
                let (d1, d2, m) = (dst(&ops[0])?, dst(&ops[1])?, self.mem(&ops[2])?);
                with_writeback(m, out, |addr| {
                    let second = Expr::Load(4, Box::new(plus(addr.clone(), 4)));
                    let first = Expr::Load(4, Box::new(addr));
                    vec![assign(TEMP, first), assign(d2, second), assign(d1, use_of(TEMP))]
                });
            }
            O::STRD => {
                let (v1, v2, m) = (self.reg(&ops[0])?, self.reg(&ops[1])?, self.mem(&ops[2])?);
                with_writeback(m, out, |addr| {
                    let second = plus(addr.clone(), 4);
                    vec![Kind::Store { size: 4, addr, val: v1 }, Kind::Store { size: 4, addr: second, val: v2 }]
                });
            }
            // Nothing for the data flow.
            O::NOP | O::HINT | O::DMB | O::DSB | O::ISB | O::IT | O::BKPT | O::YIELD | O::SEV | O::WFE | O::WFI | O::PLD | O::PLI => {}
            _ => return None,
        }
        Some(())
    }

    /// `ldm` / `stm` other than a pop or a push. The two flags say the direction: `add` is increment, `pre` before.
    fn multiple(&self, load: bool, add: bool, pre: bool, ops: &[Operand; 4], out: &mut Vec<Kind>) -> Option<()> {
        let (base, wback) = match &ops[0] {
            Operand::RegWBack(r, w) => (*r, *w),
            Operand::Reg(r) => (*r, false),
            _ => return None,
        };
        let regs = list(&ops[1]);
        if regs.is_empty() || base.number() == PC {
            return None;
        }
        if base.number() == 13 && wback && ((load && add && !pre) || (!load && !add && pre)) {
            if load {
                pop(&regs, out);
            } else {
                self.push(&regs, out);
            }
            return Some(());
        }
        let n = 4 * regs.len() as i64;
        let b = var(base.number());
        let start = match (add, pre) {
            (true, false) => 0,
            (true, true) => 4,
            (false, true) => -n,
            (false, false) => 4 - n,
        };
        // The base is loaded last: the other loads still need it.
        let mut places: Vec<(u8, i64)> = regs.iter().enumerate().map(|(k, r)| (*r, start + 4 * k as i64)).collect();
        if load {
            places.sort_by_key(|(r, _)| *r == base.number());
        }
        for (r, off) in places {
            let addr = plus(use_of(b), off);
            if !load {
                out.push(Kind::Store { size: 4, addr, val: if r == PC { konst(self.ip as i64) } else { use_of(var(r)) } });
            } else if r != PC {
                out.push(assign(var(r), Expr::Load(4, Box::new(addr))));
            }
        }
        if wback && !(load && regs.contains(&base.number())) {
            out.push(assign(b, plus(use_of(b), if add { n } else { -n })));
        }
        if load && regs.contains(&PC) {
            out.push(ret());
        }
        Some(())
    }

    /// `push {…}`: the stack pointer drops, then the registers are stored from the new top upwards.
    fn push(&self, regs: &[u8], out: &mut Vec<Kind>) {
        out.push(assign(RSP, bin("-", use_of(RSP), konst(4 * regs.len() as i64))));
        for (k, r) in regs.iter().enumerate() {
            let val = if *r == PC { konst(self.ip as i64) } else { use_of(var(*r)) };
            out.push(Kind::Store { size: 4, addr: plus(use_of(RSP), 4 * k as i64), val });
        }
    }
}

/// The carry flag after an instruction that sets the flags.
enum Carry {
    Kept,
    /// Its value, from the registers before the instruction.
    Is(Expr),
    Unknown,
}

/// More places for a conditional compare to put its operands before the flags change.
const TEMP_B: Var = 38;
const TEMP_C: Var = 39;

fn cond(cc: &str, a: Expr, b: Expr) -> Cond {
    Cond { cc: cc.into(), a, b }
}

fn imm(op: &Operand) -> Option<i64> {
    match op {
        Operand::Imm32(v) => Some((*v).into()),
        Operand::Imm12(v) => Some((*v).into()),
        _ => None,
    }
}

fn reads_carry(e: &Expr) -> bool {
    match e {
        Expr::Use(v, _) => *v == CARRY,
        Expr::Bin(_, a, b) => reads_carry(a) || reads_carry(b),
        Expr::Un(_, a) => reads_carry(a),
        _ => false,
    }
}

fn sum(a: Expr, b: Expr) -> Expr {
    match b {
        Expr::Const(k) => plus(a, i64::from(k as i32)),
        b => bin("+", a, b),
    }
}

/// One half of a register as a signed number.
fn half(e: Expr, top: bool) -> Expr {
    if top {
        bin(">>s", e, konst(16))
    } else {
        sign_extend(e, 16)
    }
}

/// The low `bits` bits of `e`, sign-extended to 32: `(e << 24) >> 24` for a byte.
fn sign_extend(e: Expr, bits: u8) -> Expr {
    let by = konst(32 - bits);
    bin(">>s", bin("<<", e, by.clone()), by)
}

fn call(target: String, extra: Option<Expr>) -> Kind {
    let mut args: Vec<Expr> = extra.into_iter().collect();
    args.extend(ARGS.iter().map(|v| use_of(*v)));
    Kind::Call { target, args, ret: Some((0, 0)), clobbers: CLOBBERED.iter().map(|n| (var(*n), 0)).collect() }
}

fn ret() -> Kind {
    Kind::Return { val: Some(use_of(0)) }
}

/// A jump to a computed address. It may be a tail call, so it passes the arguments on.
fn jump(to: Expr) -> Kind {
    Kind::Branch { cond: None, uses: std::iter::once(to).chain(ARGS.iter().map(|v| use_of(*v))).collect(), target: None }
}

/// `pop {…}`: loads from the top upwards, then the stack pointer rises; `pc` in the list is a return.
fn pop(regs: &[u8], out: &mut Vec<Kind>) {
    for (k, r) in regs.iter().enumerate().filter(|(_, r)| **r != PC) {
        out.push(assign(var(*r), Expr::Load(4, Box::new(plus(use_of(RSP), 4 * k as i64)))));
    }
    out.push(assign(RSP, bin("+", use_of(RSP), konst(4 * regs.len() as i64))));
    if regs.contains(&PC) {
        out.push(ret());
    }
}

fn with_writeback(m: Mem, out: &mut Vec<Kind>, access: impl FnOnce(Expr) -> Vec<Kind>) {
    out.extend(m.pre.map(|(v, e)| assign(v, e)));
    out.extend(access(m.addr));
    out.extend(m.post.map(|(v, e)| assign(v, e)));
}

fn sets_flags(i: &Instruction) -> bool {
    i.s || matches!(i.opcode, Opcode::CMP | Opcode::CMN | Opcode::TST | Opcode::TEQ | Opcode::MSR)
}

/// An instruction without a model: its text, the registers it reads and the ones it writes.
fn generic(i: &Instruction) -> Kind {
    let name = format!("{:?}", i.opcode);
    let writes_first = !["ST", "CM", "TST", "TEQ", "PUSH", "TBB", "TBH", "PLD", "MSR"].iter().any(|p| name.starts_with(p));
    let (mut reads, mut writes) = (Vec::new(), Vec::new());
    let mut read = |r: Reg| {
        if r.number() != PC {
            reads.push(var(r.number()));
        }
    };
    for (k, op) in i.operands.iter().enumerate() {
        match op {
            Operand::Reg(r) if k == 0 && writes_first => {
                if r.number() != PC {
                    writes.push(var(r.number()));
                }
            }
            Operand::Reg(r) | Operand::RegDeref(r) | Operand::RegDerefPreindexOffset(r, _, _, false) => read(*r),
            Operand::RegWBack(r, _) | Operand::RegDerefPreindexOffset(r, ..) | Operand::RegDerefPostindexOffset(r, ..) => {
                read(*r);
                writes.push(var(r.number()));
            }
            Operand::RegList(_) => {
                let regs = list(op).into_iter().filter(|r| *r != PC);
                if name == "POP" || name.starts_with("LDM") {
                    writes.extend(regs.map(var));
                } else {
                    regs.for_each(|r| read(Reg::from_u8(r)));
                }
            }
            Operand::RegDerefPreindexReg(r, m, ..) | Operand::RegDerefPostindexReg(r, m, ..) => {
                read(*r);
                read(*m);
            }
            Operand::RegDerefPreindexRegShift(r, s, ..) | Operand::RegDerefPostindexRegShift(r, s, ..) => {
                read(*r);
                shift_registers(*s).into_iter().for_each(&mut read);
            }
            Operand::RegShift(s) => shift_registers(*s).into_iter().for_each(&mut read),
            _ => {}
        }
    }
    // The second result of a long multiplication or a double load.
    if name.contains("LAL") || name.contains("LSLD") || name.contains("ULL") || name == "UMAAL" || name.starts_with("LDRD") {
        writes.extend(dst(&i.operands[1]));
    }
    // A system call takes its number and arguments in registers and returns in `r0`.
    if name == "SVC" || name == "SWI" {
        reads.extend([0, 1, 2, 3, 7]);
        writes.push(0);
    }
    let mut plain = *i;
    plain.condition = ConditionCode::AL;
    text_of(plain.to_string(), reads, writes)
}

fn shift_registers(s: RegShift) -> Vec<Reg> {
    match s.into_shift() {
        RegShiftStyle::RegImm(s) => vec![s.shiftee()],
        RegShiftStyle::RegReg(s) => vec![s.shiftee(), s.shifter()],
    }
}

/// Lifts the instructions of a block from the flags it starts with; also gives the flags it ends with.
fn lift_block(insns: &[(u64, Insn)], thumb: bool, mut state: Flags, literal: Literal<'_>) -> (Vec<Item>, Flags) {
    let mut items = Vec::new();
    // The `it` block in progress: the condition of each of its remaining instructions.
    let mut it: Vec<ConditionCode> = Vec::new();
    for (ip, i) in insns {
        let own = match i {
            Insn::Core(i) => i.condition,
            Insn::Fp(f) => f.condition,
        };
        let condition = if it.is_empty() { own } else { it.remove(0) };
        if let Insn::Core(i) = i {
            if i.opcode == Opcode::IT {
                it = crate::arm::it_conditions(i);
            }
        }
        let l = At { ip: *ip, thumb, state, literal }.lift(i, condition);
        items.push(Item { address: *ip, next: ip + i.len(thumb), kinds: l.kinds, under: l.under });
        state = l.state;
    }
    (items, state)
}

/// A function returns in `d0` or `s0` instead of `r0` when what reaches a return last wrote a floating-point value
/// there: going back from the return through the blocks, the nearest write of `r0`, `s0` or `d0` (a call counts as
/// writing `r0`). Paths that disagree, or that write `r0`, keep the integer return.
fn float_returns(items: &mut Items) {
    use super::float::{arm_d, arm_s};
    let (s0, d0) = (arm_s(0), arm_d(0));
    let mut preds: HashMap<u64, Vec<u64>> = HashMap::new();
    for (start, (_, succs)) in items.iter() {
        for e in succs {
            preds.entry(e.to).or_default().push(*start);
        }
    }
    let nearest = |items: &Items, from: u64, upto: Option<usize>| -> Vec<Var> {
        let mut found = Vec::new();
        let mut seen = vec![from];
        let mut work = vec![(from, upto)];
        while let Some((block, upto)) = work.pop() {
            let list = &items[&block].0;
            let end = upto.unwrap_or(list.len());
            let write = list[..end].iter().rev().flat_map(|i| i.kinds.iter().rev()).find_map(|k| match k {
                Kind::Assign { def, .. } if *def == 0 || *def == s0 || *def == d0 => Some(*def),
                Kind::Call { .. } => Some(0),
                _ => None,
            });
            match write {
                Some(v) => found.push(v),
                None => {
                    for p in preds.get(&block).into_iter().flatten() {
                        if !seen.contains(p) {
                            seen.push(*p);
                            work.push((*p, None));
                        }
                    }
                }
            }
        }
        found
    };
    let starts: Vec<u64> = items.keys().copied().collect();
    for start in starts {
        let Some(at) =
            items[&start].0.iter().position(|i| i.kinds.iter().any(|k| matches!(k, Kind::Return { val: Some(Expr::Use(0, _)) })))
        else {
            continue;
        };
        let found = nearest(items, start, Some(at));
        let pick = found.first().copied().filter(|v| *v != 0 && found.iter().all(|w| w == v));
        if let Some(v) = pick {
            for k in &mut items.get_mut(&start).expect("a block").0[at].kinds {
                if let Kind::Return { val } = k {
                    *val = Some(use_of(v));
                }
            }
        }
    }
}

/// Builds the SSA form of an ARM or Thumb function from its decoded blocks.
pub(crate) fn build(entry: u64, blocks: &Blocks, thumb: bool, literal: Literal<'_>) -> SsaFunction {
    let edges: HashMap<u64, Vec<u64>> =
        blocks.iter().map(|(s, (_, e))| (*s, e.iter().map(|e| e.to).filter(|t| blocks.contains_key(t)).collect())).collect();
    let states = if blocks.contains_key(&entry) {
        reaching::<2>(entry, &edges, |b, s| lift_block(&blocks[&b].0, thumb, s, literal).1)
    } else {
        HashMap::new()
    };
    let mut items = Items::new();
    for (start, (insns, succs)) in blocks {
        let state = states.get(start).copied().unwrap_or([Compared::Unknown; 2]);
        items.insert(*start, (lift_block(insns, thumb, state, literal).0, succs.clone()));
    }
    float_returns(&mut items);
    build_lifted(entry, lower::lower(items), 32, Isa::Arm, &ARGS)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::EdgeKind;

    fn decode(halfwords: &[u16], start: u64) -> Vec<(u64, Insn)> {
        let bytes: Vec<u8> = halfwords.iter().flat_map(|h| h.to_le_bytes()).collect();
        let (mut at, mut out) = (0, Vec::new());
        while let Some(i) = crate::arm::decode(true, &bytes[at..]) {
            let len = i.len(true) as usize;
            out.push((start + at as u64, i));
            at += len;
        }
        out
    }

    type Spec<'a> = (u64, &'a [u16], &'a [(u64, EdgeKind)]);

    fn blocks(list: &[Spec<'_>]) -> Blocks {
        list.iter().map(|(s, w, e)| (*s, (decode(w, *s), e.iter().map(|(to, kind)| Edge { to: *to, kind: *kind }).collect()))).collect()
    }

    fn build(entry: u64, blocks: &Blocks) -> SsaFunction {
        super::build(entry, blocks, true, &|_| None)
    }

    /// The C text of one block of ARM code.
    fn arm(words: &[u32]) -> String {
        let insns = words.iter().enumerate().map(|(k, w)| (0x1000 + 4 * k as u64, crate::arm::decode(false, &w.to_le_bytes()).unwrap()));
        let b = Blocks::from([(0x1000, (insns.collect(), Vec::new()))]);
        c_text(&super::build(0x1000, &b, false, &|a| (a == 0x1010).then_some(0x1234)), false)
    }

    fn c_text(f: &SsaFunction, returns: bool) -> String {
        let names = |_: u64| None;
        let o = super::super::COptions {
            name: "f",
            entry: 0x1000,
            returns,
            args: ARGS.to_vec(),
            names: &names,
            callee: &|_| None,
            switches: Default::default(),
        };
        f.to_c(&o)
            .iter()
            .map(|l| "  ".repeat(l.indent as usize) + &l.tokens.iter().map(|t| t.t.as_str()).collect::<String>())
            .collect::<Vec<_>>()
            .join("\n")
    }

    #[test]
    fn a_function_with_a_frame_a_call_and_a_branch() {
        // push {r7, lr}; add r7, sp, #0; sub sp, #8; adds r0, r0, r1; cmp r0, #10; ble +; movs r0, #10;
        // bl +0x100; add sp, #8; pop {r7, pc}
        let b = blocks(&[
            (0x1000, &[0xb580, 0xaf00, 0xb082, 0x1840, 0x280a, 0xdd01], &[(0x100c, EdgeKind::False), (0x1010, EdgeKind::True)]),
            (0x100c, &[0x200a, 0xf000, 0xf880], &[(0x1012, EdgeKind::Fall)]),
            (0x1012, &[0xb002, 0xbd80], &[]),
        ]);
        let f = build(0x1000, &b);
        let c = c_text(&f, true);
        assert!(c.contains("a1 + a2"), "adds r0, r0, r1: {c}");
        assert!(c.contains("sub_") && c.contains('('), "the bl is a call: {c}");
        assert!(c.contains("return"), "pop {{pc}} returns: {c}");
        assert!(!c.contains("sp"), "stack bookkeeping disappears: {c}");
    }

    #[test]
    fn double_arithmetic_reads_like_c() {
        // vadd.f64 d2, d0, d1; vmul.f64 d0, d2, d1; bx lr: double f(double a, double b) { return (a + b) * b; }
        let b = blocks(&[(0x1000, &[0xee30, 0x2b01, 0xee22, 0x0b01, 0x4770], &[])]);
        let f = build(0x1000, &b);
        let c = c_text(&f, true);
        assert!(c.contains("double f(double a1, double a2)") && c.contains("return (a1 + a2) * a2;"), "{c}");
    }

    #[test]
    fn a_double_compare_and_branch() {
        // vcmpe.f64 d0, d1; vmrs APSR_nzcv, fpscr; ble +; vmov.f64 d0, d1; bx lr: the larger of two
        let b = blocks(&[
            (0x1000, &[0xeeb4, 0x0bc1, 0xeef1, 0xfa10, 0xdd01], &[(0x100c, EdgeKind::False), (0x1010, EdgeKind::True)]),
            (0x100c, &[0xeeb0, 0x0b41], &[(0x1010, EdgeKind::Fall)]),
            (0x1010, &[0x4770], &[]),
        ]);
        let c = c_text(&build(0x1000, &b), true);
        assert!(c.contains("double f(double a1, double a2)") && c.contains("if (a1 > a2)") && c.contains("return a1;"), "{c}");
    }

    #[test]
    fn double_loads_stores_and_conversions() {
        // vldr d0, [r0]; vsqrt.f64 d0, d0; bx lr
        let b = blocks(&[(0x1000, &[0xed90, 0x0b00, 0xeeb1, 0x0bc0, 0x4770], &[])]);
        let c = c_text(&build(0x1000, &b), true);
        assert!(c.starts_with("double f(") && c.contains("sqrt") && c.contains("*(double *)"), "{c}");
        // vmul.f64 d0, d0, d0; vstr d0, [r0, #8]; bx lr
        let b = blocks(&[(0x1000, &[0xee20, 0x0b00, 0xed80, 0x0b02, 0x4770], &[])]);
        let c = c_text(&build(0x1000, &b), false);
        assert!(c.contains("*(double *)(a1 + 8) = a2 * a2") || c.contains("(a1 + 8)"), "{c}");
        // vmov s0, r0; vcvt.f64.s32 d0, s0; bx lr
        let b = blocks(&[(0x1000, &[0xee00, 0x0a10, 0xeeb8, 0x0bc0, 0x4770], &[])]);
        let c = c_text(&build(0x1000, &b), true);
        assert!(c.starts_with("double f(int a1)") && c.contains("(double)a1"), "{c}");
        // vcvt.s32.f64 s0, d0; vmov r0, s0; bx lr
        let b = blocks(&[(0x1000, &[0xeebd, 0x0bc0, 0xee10, 0x0a10, 0x4770], &[])]);
        let c = c_text(&build(0x1000, &b), true);
        assert!(c.starts_with("int f(double a1)") && c.contains("(int)a1"), "{c}");
    }

    #[test]
    fn loads_stores_literals_and_flags() {
        // ldr r1, [r0, #4]; str r1, [sp, #4] (after sub sp); ldr r2, [pc, #8]; movw/movt; subs r0, r0, r1; bx lr
        let b = blocks(&[(0x1000, &[0xb082, 0x6841, 0x9101, 0x4a02, 0x1a40, 0x4770], &[])]);
        let f = build(0x1000, &b);
        let ssa: String = f.lines().iter().map(|l| l.1.clone()).collect::<Vec<_>>().join("\n");
        assert!(ssa.contains("*(u32 *)(r0_0 + 4)"), "the load from r0 + 4 is modelled: {ssa}");
        assert!(ssa.contains("*(u32 *)0x1010"), "the literal-pool address is folded: {ssa}");
        let c = c_text(&f, true);
        assert!(c.contains("return"), "{c}");
    }

    #[test]
    fn an_address_from_pc_is_rounded_down_to_a_word() {
        // nop; adr.w r0, #8 (at 0x1002: pc is 0x1006); bx lr
        let b = blocks(&[(0x1000, &[0xbf00, 0xf20f, 0x0008, 0x4770], &[])]);
        let t = c_text(&build(0x1000, &b), true);
        assert!(t.contains("return 0x100c;"), "{t}");
    }

    #[test]
    fn a_two_sided_branch_becomes_if_else() {
        // push {r4, lr}; mov r4, r0; cmp r1, #0; beq L1; adds r0, r4, r1; b L2; L1: movs r0, #1; L2: bl; pop {r4, pc}
        let b = blocks(&[
            (0x2160, &[0xb510, 0x4604, 0x2900, 0xd001], &[(0x216c, EdgeKind::True), (0x2168, EdgeKind::False)]),
            (0x2168, &[0x1860, 0xe000], &[(0x216e, EdgeKind::Uncond)]),
            (0x216c, &[0x2001], &[(0x216e, EdgeKind::Fall)]),
            (0x216e, &[0xf7ff, 0xffc7, 0xbd10], &[]),
        ]);
        let c = c_text(&build(0x2160, &b), true);
        assert!(c.contains("} else {") && !c.contains("goto"), "both sides assign, so this is an if/else: {c}");
        assert!(c.contains("sub_2100(v1)"), "the merged r0 is the call's argument: {c}");
        assert!(!c.contains("r4"), "the saved register is bookkeeping: {c}");
    }

    #[test]
    fn a_counting_loop_is_a_loop() {
        // movs r1, #0; L: adds r1, r1, r0; subs r0, r0, #1; bne L; mov r0, r1; bx lr
        let b = blocks(&[
            (0x3000, &[0x2100], &[(0x3002, EdgeKind::Fall)]),
            (0x3002, &[0x1809, 0x3801, 0xd1fc], &[(0x3002, EdgeKind::True), (0x3008, EdgeKind::False)]),
            (0x3008, &[0x4608, 0x4770], &[]),
        ]);
        let c = c_text(&build(0x3000, &b), true);
        assert!(c.contains("while") || c.contains("for ("), "a backward conditional branch is a loop: {c}");
        assert!(!c.contains("goto"), "{c}");
        assert!(c.contains("a1 != 0") || c.contains("a1 - 1") || c.contains("--"), "the counter is a1: {c}");
        assert!(c.contains("return"), "{c}");
    }

    #[test]
    fn memory_shifts_and_stores_read_like_c() {
        // ldr r2, [r0, #4]; ldrb r3, [r1]; lsls r3, r3, #2; adds r2, r2, r3; str r2, [r0]; movs r0, #0; bx lr
        let b = blocks(&[(0x4000, &[0x6842, 0x780b, 0x009b, 0x18d2, 0x6002, 0x2000, 0x4770], &[])]);
        let c = c_text(&build(0x4000, &b), true);
        assert!(c.contains("*(uint32_t *)(a1 + 4)"), "{c}");
        assert!(c.contains("*(uint8_t *)a2") || c.contains("*(uint8_t *)(a2"), "{c}");
        assert!(c.contains("<< 2"), "{c}");
        assert!(c.contains("*(uint32_t *)(a1) =") || c.contains("*(uint32_t *)a1 ="), "{c}");
        assert!(c.contains("return 0;"), "{c}");
    }

    #[test]
    fn constants_wrap_at_32_bits() {
        // movs r0, #0; subs r0, r0, #1; bx lr  — the result is 0xffffffff, never a 64-bit value
        let b = blocks(&[(0x5000, &[0x2000, 0x3801, 0x4770], &[])]);
        let c = c_text(&build(0x5000, &b), true);
        assert!(c.contains("return -1;") || c.contains("return 0xffffffff;") || c.contains("return 4294967295;"), "{c}");
        // movs r0, #1; lsls r0, r0, #31; lsls r0, r0, #1; bx lr — shifted out of 32 bits: zero
        let b = blocks(&[(0x5100, &[0x2001, 0x07c0, 0x0040, 0x4770], &[])]);
        let c = c_text(&build(0x5100, &b), true);
        assert!(c.contains("return 0;"), "a 32-bit shift loses the bit: {c}");
    }

    #[test]
    fn wide_push_pop_and_load_multiple_are_modelled() {
        // push.w {r4-r11, lr}; mov r4, r0; ldmia r0!, {r1-r3}; adds r0, r1, r2; stmia r4!, {r0, r1}; pop.w {r4-r11, pc}
        let b = blocks(&[(0x6000, &[0xe92d, 0x4ff0, 0x4604, 0xc80e, 0x1888, 0xc403, 0xe8bd, 0x8ff0], &[])]);
        let c = c_text(&build(0x6000, &b), true);
        assert!(!c.contains("__asm"), "every instruction has a model: {c}");
        assert!(
            c.contains("*(uint32_t *)(a1)") && c.contains("*(uint32_t *)(a1 + 4)") && c.contains("*(uint32_t *)(a1 + 8)"),
            "the loads read the buffer in order: {c}"
        );
        assert!(c.contains("return"), "pop with pc returns: {c}");
        assert!(!c.contains("sp") && !c.contains("var_"), "the frame is bookkeeping: {c}");
    }

    #[test]
    fn an_it_block_is_a_conditional_value() {
        // cmp r0, #0; it eq; moveq r0, #1; bx lr
        let b = blocks(&[(0x1000, &[0x2800, 0xbf08, 0x2001, 0x4770], &[])]);
        let c = c_text(&build(0x1000, &b), true);
        assert!(c.contains("== 0 ? 1 : a1") || c.contains("!= 0 ? a1 : 1"), "{c}");
        assert!(!c.contains("__asm"), "{c}");
    }

    #[test]
    fn conditional_arm_code_reads_like_c() {
        // cmp r0, #5; cmpne r1, #7; movne r0, #0; bxne lr; ldr r0, [pc, #-8]; bx lr (the literal is at 0x1010)
        let c = arm(&[0xe350_0005, 0x1351_0007, 0x13a0_0000, 0x112f_ff1e, 0xe51f_0008, 0xe12f_ff1e]);
        assert!(!c.contains("__asm") && !c.contains("__flags"), "{c}");
        assert!(c.contains("return 0;") && (c.contains("0x1234") || c.contains("4660")), "both ways out: {c}");
        // cmp r0, r2; sbcs r3, r1, r3; movlt r0, #1; movge r0, #0; bx lr: a 64-bit signed compare
        let c = arm(&[0xe150_0002, 0xe0d1_3003, 0xb3a0_0001, 0xa3a0_0000, 0xe12f_ff1e]);
        assert!(!c.contains("__asm") && !c.contains("__flags"), "{c}");
    }

    #[test]
    fn cbz_movt_and_odd_instructions_do_not_panic() {
        // cbz r0, +; movw r2, #0x1234; movt r2, #1; ldrd r0, r1, [r0, #8]; bx lr
        let b = blocks(&[
            (0x2000, &[0xb100], &[(0x2002, EdgeKind::False), (0x2004, EdgeKind::True)]),
            (0x2002, &[0xf240, 0x1234, 0xf2c0, 0x0201], &[(0x2004, EdgeKind::Fall)]),
            (0x2004, &[0xe9d0, 0x0102, 0x4770], &[]),
        ]);
        let c = c_text(&build(0x2000, &b), true);
        assert!(c.contains("== 0") || c.contains("!= 0"), "{c}");
        // Every word the decoder accepts lifts without panicking.
        let mut seed = 0x9e37_79b9u32;
        for _ in 0..30_000 {
            seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            for thumb in [true, false] {
                let Some(i) = crate::arm::decode(thumb, &seed.to_le_bytes()) else { continue };
                for state in [[Compared::Both; 2], [Compared::Unknown; 2]] {
                    let at = At { ip: 0x4000, thumb, state, literal: &|_| None };
                    let _ = at.lift(&i, ConditionCode::AL);
                    let _ = at.lift(&i, ConditionCode::NE);
                }
            }
        }
    }
}
