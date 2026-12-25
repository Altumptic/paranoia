//! Jump-table (`switch`) recovery for ARM32 / Thumb-2, AArch64, RISC-V, MIPS and PowerPC, in the shapes gcc writes:
//!
//! * ARM: `cmp i, #N` + `ldrls pc, [pc, i, lsl #2]` (addresses after the default branch) or
//!   `addls pc, pc, i, lsl #2` (a branch per case)
//! * Thumb-2: `cmp i, #N` + `bhi default` + `tbb [pc, i]` / `tbh [pc, i, lsl #1]`
//! * AArch64: `cmp` + `b.hi default` + `adrp` / `add` + `ldrb` / `ldrh [table, i]` + `adr base` + `add base, entry,
//!   sxtb / sxth #2` + `br`, or `ldrsw` of an offset from the table
//! * RISC-V, MIPS, PowerPC: a range check, `table + i * 4`, a 32-bit load and a jump to the entry (an address) or to
//!   the entry added to a base (an offset)
//!
//! A table is taken only when its range check is found: there is no guessing where it ends. A table address or a bound
//! that was loaded in front of the range check's straight line (hoisted out of a loop), and MIPS `$gp`-relative tables,
//! are not followed.

use yaxpeax_arch::{Decoder as _, U8Reader};
use yaxpeax_arm::armv7::{ConditionCode as Cc, Opcode, Operand};
use yaxpeax_arm::armv8::a64::{InstDecoder, Instruction, Opcode as Opcode64, Operand as Operand64, ShiftStyle, SizeCode};

use crate::analysis::CodeSource;
use crate::switch::{Guard, Switch, TableIndex};
use crate::Arch;

const MAX_CASES: u64 = 1024;

/// What the analysis knows about the code it is reading.
#[derive(Clone, Copy)]
pub(crate) struct Target {
    pub arch: Arch,
    pub wide: bool,
    pub big: bool,
    pub thumb: bool,
}

/// The instructions of `[start, end)` with their addresses, up to the first that does not decode.
fn decode_all<T>(src: &dyn CodeSource, start: u64, end: u64, mut decode: impl FnMut(&[u8], u64) -> Option<(T, u64)>) -> Vec<(u64, T)> {
    let (mut at, mut out) = (start, Vec::new());
    while at < end {
        let Some((i, len)) = src.code_at(at).and_then(|b| decode(b, at)) else { break };
        out.push((at, i));
        at += len;
    }
    out
}

fn word(src: &dyn CodeSource, va: u64, size: usize, big: bool) -> Option<u32> {
    let bytes = src.read_at(va).or_else(|| src.code_at(va))?.get(..size)?;
    let fold = |v: u32, b: &u8| v << 8 | u32::from(*b);
    Some(if big { bytes.iter().fold(0, fold) } else { bytes.iter().rev().fold(0, fold) })
}

/// All `count` entries, each turned into a target; `None` when one of them is not code.
fn targets(src: &dyn CodeSource, jump: u64, align: u64, count: u64, entry: impl Fn(u64) -> Option<u64>) -> Option<Vec<u64>> {
    if count == 0 || count > MAX_CASES {
        return None;
    }
    (0..count).map(|k| entry(k).filter(|t| t % align == 0 && src.code_at(*t).is_some() && t.abs_diff(jump) < 0x10_0000)).collect()
}

/// The table jump that ends the block `[block, end)`, whose last instruction is at `va`. `entry` is where the function
/// starts.
pub(crate) fn recover(src: &dyn CodeSource, t: Target, entry: u64, block: u64, guard: Option<&Guard>, va: u64, end: u64) -> Option<Switch> {
    match t.arch {
        Arch::Arm | Arch::Thumb if !t.big => arm(src, t.thumb, block, guard, va, end),
        Arch::Arm64 if !t.big => registers(src, t, entry, block, guard, end),
        Arch::RiscV | Arch::Mips | Arch::PowerPc => registers(src, t, entry, block, guard, end),
        _ => None,
    }
}

// ------------------------------------------------------------------------------------------------
// ARM and Thumb-2

fn immediate(op: &Operand) -> Option<u64> {
    match op {
        Operand::Imm32(v) => Some(u64::from(*v)),
        Operand::Imm12(v) => Some(u64::from(*v)),
        _ => None,
    }
}

fn arm(src: &dyn CodeSource, thumb: bool, block: u64, guard: Option<&Guard>, va: u64, end: u64) -> Option<Switch> {
    let decode = |b: &[u8], _: u64| {
        let len = if !thumb || b.get(1).is_some_and(|b| matches!(b >> 3, 0b11101..=0b11111)) { 4 } else { 2 };
        match crate::arm::decode(thumb, b.get(..len)?)? {
            crate::arm::Insn::Core(i) => Some((Some(i), len as u64)),
            crate::arm::Insn::Fp(_) => Some((None, len as u64)),
        }
    };
    let mut insns = guard.map(|g| decode_all(src, g.start, g.end, decode)).unwrap_or_default();
    insns.extend(decode_all(src, block, end, decode));
    let &(last, Some(jump)) = insns.last()? else { return None };
    if last != va {
        return None;
    }
    let code = src.code_at(va)?.get(..4)?;
    let w = u32::from_le_bytes(code.try_into().ok()?);
    // (the index register, the condition that says it is in range, how the table is read)
    let (reg, range, shape) = if thumb {
        let (h1, h2) = (w & 0xffff, w >> 16);
        // tbb / tbh [pc, rm]
        if h1 != 0xe8df || h2 & 0xffe0 != 0xf000 {
            return None;
        }
        let guard = guard?;
        let &(_, Some(branch)) = insns.iter().rfind(|(a, _)| *a < guard.end)? else { return None };
        let range = match (branch.opcode, branch.condition, guard.taken) {
            (Opcode::B, Cc::HI, false) | (Opcode::B, Cc::LS, true) => Cc::LS,
            (Opcode::B, Cc::HS, false) | (Opcode::B, Cc::LO, true) => Cc::LO,
            _ => return None,
        };
        ((h2 & 0xf) as u8, range, if h2 & 0x10 != 0 { 2 } else { 1 })
    } else {
        match w & 0x0fff_fff0 {
            0x079f_f100 => ((w & 0xf) as u8, jump.condition, 4), // ldr pc, [pc, rm, lsl #2]
            0x008f_f100 => ((w & 0xf) as u8, jump.condition, 0), // add pc, pc, rm, lsl #2
            _ => return None,
        }
    };
    let names = |op: &Operand| matches!(op, Operand::Reg(r) if r.number() == reg);
    // the last write or compare of the index in front of the jump has to be the compare
    let &(at, compare) = insns[..insns.len() - 1].iter().rfind(|(_, i)| i.is_some_and(|i| names(&i.operands[0])))?;
    let compare = compare?;
    if compare.opcode != Opcode::CMP {
        return None;
    }
    let bound = immediate(&compare.operands[1])?;
    let count = match range {
        Cc::LS => bound + 1,
        Cc::LO => bound,
        _ => return None,
    };
    let (table, list) = match shape {
        4 => (va + 8, targets(src, va, 4, count, |k| word(src, va + 8 + 4 * k, 4, false).map(u64::from))?),
        0 => (va + 8, targets(src, va, 4, count, |k| Some(va + 8 + 4 * k))?),
        n => (va + 4, targets(src, va, 2, count, |k| word(src, va + 4 + n * k, n as usize, false).map(|e| va + 4 + 2 * u64::from(e)))?),
    };
    Some(Switch { table, targets: list, index: Some(TableIndex { reg, capture: at, jump: va, load: None, sum: None }) })
}

// ------------------------------------------------------------------------------------------------
// AArch64, RISC-V, MIPS and PowerPC

/// An instruction of the three in the few forms a table jump is made of.
#[derive(Debug, Clone, Copy)]
enum Step {
    Const(u8, u64),
    AddImm(u8, u8, i64),
    Add(u8, u8, u8),
    Shl(u8, u8, u32),
    Shr(u8, u8, u32),
    /// A copy, or a zero extension of an index.
    Copy(u8, u8),
    /// `rd = *(ra + offset)`, 32 bits.
    Load(u8, u8, i64),
    /// `rd = *(ra + rb)`, 32 bits.
    LoadSum(u8, u8, u8),
    /// AArch64 `rd = *(ra + (rb << shift))`, `size` bytes.
    LoadIndexed(u8, u8, u8, u32, u8),
    /// AArch64 `rd = ra + (extend(rb) << shift)`; the flag is set for a sign extension.
    AddExtended(u8, u8, u8, bool, u32),
    /// MIPS `sltiu rd, ra, n`.
    Below(u8, u8, i64),
    /// PowerPC `cmplwi ra, n`, AArch64 `cmp ra, #n`.
    Compare(u8, i64),
    /// A conditional branch on two registers (RISC-V), on one against zero (MIPS) or on the last compare (PowerPC,
    /// AArch64).
    Branch(Condition, u8, u8),
    Jump(u8),
    /// Any other write.
    Clobber(u8),
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Condition {
    /// `bltu a, b`
    Below,
    /// `bgeu a, b`
    AboveOrEqual,
    Zero,
    NotZero,
    Gt,
    Le,
    Ge,
    Lt,
}

const NONE: u8 = 0xff;
/// PowerPC: the value of `ctr`, kept as one more register.
const CTR: u8 = 32;

fn a64(i: &Instruction, va: u64) -> Step {
    use Opcode64 as O;
    use Operand64 as P;
    // 31 is the zero register or the stack pointer: neither takes part in a table jump.
    let reg = |op: &P| match op {
        P::Register(_, r) | P::RegisterOrSP(_, r) if *r < 31 => Some(*r as u8),
        _ => None,
    };
    let ops = &i.operands;
    let number = |op: &P| match op {
        P::Immediate(v) => Some(i64::from(*v)),
        P::ImmShift(v, s) => Some(i64::from(*v) << s),
        _ => None,
    };
    let (d, a) = (reg(&ops[0]), reg(&ops[1]));
    let write = d.map_or(Step::Other, Step::Clobber);
    match i.opcode {
        O::ADR | O::ADRP => match (d, &ops[1]) {
            (Some(d), P::PCOffset(o)) => {
                let base = if i.opcode == O::ADRP { va & !0xfff } else { va };
                Step::Const(d, base.wrapping_add(*o as u64))
            }
            _ => write,
        },
        O::ADD => match (d, a, &ops[2]) {
            (Some(d), Some(a), P::RegShift(style, amount, _, b)) if *b < 31 => {
                let (b, amount) = (*b as u8, u32::from(*amount));
                match style {
                    ShiftStyle::LSL if amount == 0 => Step::Add(d, a, b),
                    ShiftStyle::SXTB | ShiftStyle::SXTH | ShiftStyle::SXTW => Step::AddExtended(d, a, b, true, amount),
                    ShiftStyle::UXTB | ShiftStyle::UXTH | ShiftStyle::UXTW => Step::AddExtended(d, a, b, false, amount),
                    _ => write,
                }
            }
            (Some(d), Some(a), P::Register(_, b)) if *b < 31 => Step::Add(d, a, *b as u8),
            (Some(d), Some(a), op) => number(op).map_or(write, |k| Step::AddImm(d, a, k)),
            _ => write,
        },
        O::LDRB | O::LDRH | O::LDR | O::LDRSW => match (d, &ops[1]) {
            (Some(d), P::RegRegOffset(b, x, _, _, amount)) if *b < 31 && *x < 31 => {
                let size = match i.opcode {
                    O::LDRB => 1,
                    O::LDRH => 2,
                    O::LDRSW => 4,
                    // `ldr w`: an 8-byte load is no table entry
                    _ if matches!(ops[0], P::Register(SizeCode::W, _)) => 4,
                    _ => return write,
                };
                Step::LoadIndexed(d, *b as u8, *x as u8, u32::from(*amount), size)
            }
            _ => write,
        },
        // `cmp` is `subs` into the zero register
        O::SUBS => match (d, a, number(&ops[2])) {
            (None, Some(a), Some(n)) => Step::Compare(a, n),
            _ => write,
        },
        // `mov` and `uxtw` of an index
        O::ORR => match (d, &ops[1], reg(&ops[2])) {
            (Some(d), P::Register(_, 31), Some(s)) => Step::Copy(d, s),
            _ => write,
        },
        O::UBFM => match (d, a, number(&ops[2]), number(&ops[3])) {
            (Some(d), Some(s), Some(0), Some(31)) => Step::Copy(d, s),
            _ => write,
        },
        O::Bcc(c) => match c {
            8 => Step::Branch(Condition::Gt, NONE, NONE),
            9 => Step::Branch(Condition::Le, NONE, NONE),
            2 => Step::Branch(Condition::Ge, NONE, NONE),
            3 => Step::Branch(Condition::Lt, NONE, NONE),
            _ => Step::Other,
        },
        O::BR => a_register(&ops[0]).map_or(Step::Other, Step::Jump),
        O::STR | O::STRB | O::STRH | O::STP | O::STUR => Step::Other,
        _ => write,
    }
}

fn a_register(op: &Operand64) -> Option<u8> {
    match op {
        Operand64::Register(_, r) | Operand64::RegisterOrSP(_, r) if *r < 31 => Some(*r as u8),
        _ => None,
    }
}

fn riscv(i: &crate::riscv::Insn) -> Step {
    use crate::riscv::{Effect, Op};
    let m = i.mnemonic.as_str();
    match (m, i.ops.as_slice()) {
        ("li", [Op::Reg(d), Op::Imm(v)]) => Step::Const(*d, *v as u64),
        ("lui" | "auipc", [Op::Reg(d), _]) => match i.effect {
            Effect::SetAddr(_, v) => Step::Const(*d, v),
            _ => Step::Clobber(*d),
        },
        ("addi" | "addiw", [Op::Reg(d), Op::Reg(s), Op::Imm(k)]) => Step::AddImm(*d, *s, *k),
        ("add", [Op::Reg(d), Op::Reg(a), Op::Reg(b)]) => Step::Add(*d, *a, *b),
        ("slli", [Op::Reg(d), Op::Reg(s), Op::Imm(k)]) => Step::Shl(*d, *s, *k as u32),
        ("srli", [Op::Reg(d), Op::Reg(s), Op::Imm(k)]) => Step::Shr(*d, *s, *k as u32),
        ("mv" | "zext.w" | "sext.w", [Op::Reg(d), Op::Reg(s)]) => Step::Copy(*d, *s),
        ("lw" | "lwu", [Op::Reg(d), Op::Mem(off, b)]) => Step::Load(*d, *b, *off),
        ("bltu", [Op::Reg(a), Op::Reg(b), _]) => Step::Branch(Condition::Below, *a, *b),
        ("bgeu", [Op::Reg(a), Op::Reg(b), _]) => Step::Branch(Condition::AboveOrEqual, *a, *b),
        ("jr", [Op::Reg(r)]) => Step::Jump(*r),
        ("sb" | "sh" | "sw" | "sd", _) => Step::Other,
        (_, [Op::Reg(d), ..]) if i.target.is_none() => Step::Clobber(*d),
        _ => Step::Other,
    }
}

fn mips(i: &crate::mips::Insn) -> Step {
    use crate::mips::{Effect, Op};
    let m = i.mnemonic.as_str();
    match (m, i.ops.as_slice()) {
        ("lui", [Op::Reg(d), _]) => match i.effect {
            Effect::SetAddr(_, v) => Step::Const(*d, v),
            _ => Step::Clobber(*d),
        },
        ("li", [Op::Reg(d), Op::Imm(v)]) => Step::Const(*d, *v as u64),
        ("addiu" | "daddiu", [Op::Reg(d), Op::Reg(s), Op::Imm(k)]) => Step::AddImm(*d, *s, *k),
        ("addu" | "daddu", [Op::Reg(d), Op::Reg(a), Op::Reg(b)]) => Step::Add(*d, *a, *b),
        ("sll" | "dsll", [Op::Reg(d), Op::Reg(s), Op::Imm(k)]) => Step::Shl(*d, *s, *k as u32),
        ("srl" | "dsrl", [Op::Reg(d), Op::Reg(s), Op::Imm(k)]) => Step::Shr(*d, *s, *k as u32),
        ("move", [Op::Reg(d), Op::Reg(s)]) => Step::Copy(*d, *s),
        ("lw" | "lwu", [Op::Reg(d), Op::Mem(off, b)]) => Step::Load(*d, *b, *off),
        ("sltiu", [Op::Reg(d), Op::Reg(s), Op::Imm(n)]) => Step::Below(*d, *s, *n),
        ("beqz", [Op::Reg(r), ..]) => Step::Branch(Condition::Zero, *r, NONE),
        ("bnez", [Op::Reg(r), ..]) => Step::Branch(Condition::NotZero, *r, NONE),
        ("jr", [Op::Reg(r)]) => Step::Jump(*r),
        ("sb" | "sh" | "sw" | "sd", _) => Step::Other,
        (_, [Op::Reg(d), ..]) if i.target.is_none() => Step::Clobber(*d),
        _ => Step::Other,
    }
}

fn ppc(i: &crate::ppc::Insn) -> Step {
    use crate::ppc::{Effect, Op};
    let m = i.mnemonic.as_str();
    match (m.trim_end_matches(['+', '-']), i.ops.as_slice()) {
        ("lis", [Op::Reg(d), _]) => match i.effect {
            Effect::SetAddr(_, v) => Step::Const(*d, v),
            _ => Step::Clobber(*d),
        },
        ("addi", [Op::Reg(d), Op::Reg(s), Op::Imm(k)]) => Step::AddImm(*d, *s, *k),
        ("addis", [Op::Reg(d), Op::Reg(s), Op::Imm(k)]) => Step::AddImm(*d, *s, *k << 16),
        ("add", [Op::Reg(d), Op::Reg(a), Op::Reg(b)]) => Step::Add(*d, *a, *b),
        ("slwi" | "sldi", [Op::Reg(d), Op::Reg(s), Op::Imm(k)]) => Step::Shl(*d, *s, *k as u32),
        ("mr" | "clrldi" | "clrlwi" | "extsw", [Op::Reg(d), Op::Reg(s), ..]) => Step::Copy(*d, *s),
        // `rldic` / `rldicr ra, rs, 2, n`: a shift that also clears bits (`sldi` is one of them)
        ("rldic" | "rldicr", [Op::Reg(d), Op::Reg(s), Op::Imm(k), ..]) => Step::Shl(*d, *s, *k as u32),
        ("lwzx" | "lwax", [Op::Reg(d), Op::Reg(a), Op::Reg(b)]) => Step::LoadSum(*d, *a, *b),
        ("cmplwi" | "cmpldi", [.., Op::Reg(a), Op::Imm(n)]) => Step::Compare(*a, *n),
        ("bgt", _) => Step::Branch(Condition::Gt, NONE, NONE),
        ("ble", _) => Step::Branch(Condition::Le, NONE, NONE),
        ("bge", _) => Step::Branch(Condition::Ge, NONE, NONE),
        ("blt", _) => Step::Branch(Condition::Lt, NONE, NONE),
        ("mtctr", [Op::Reg(s)]) => Step::Copy(CTR, *s),
        ("bctr", _) => Step::Jump(CTR),
        ("stw" | "std" | "stb" | "sth" | "stwx" | "stdx", _) => Step::Other,
        (_, [Op::Reg(d), ..]) if i.target.is_none() => Step::Clobber(*d),
        _ => Step::Other,
    }
}

/// What a register holds. `id` names a value nothing is known about, so that the one the range check tested can be told
/// from others that passed through the same register.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Value {
    Unknown {
        id: u32,
        shift: u32,
    },
    Const(u64),
    /// `base + index * 4`
    Indexed {
        base: u64,
        id: u32,
    },
    /// The word loaded from `table + index * 4`.
    Entry {
        table: u64,
        id: u32,
        size: u8,
    },
    /// An entry added to `base`.
    Relative {
        table: u64,
        base: u64,
        id: u32,
        size: u8,
        signed: bool,
        scale: u32,
    },
    /// MIPS: whether the value is below a constant.
    Below {
        id: u32,
        reg: u8,
        n: u64,
        at: u64,
    },
}

/// The range check: the value it tests, the register that holds it there, and the number of cases it allows.
#[derive(Clone, Copy)]
struct Bound {
    id: u32,
    reg: u8,
    count: u64,
    at: u64,
}

struct Machine {
    regs: [Value; 33],
    next: u32,
    /// PowerPC: the last unsigned compare with a constant.
    compared: Option<(u32, u8, u64, u64)>,
    bound: Option<Bound>,
}

impl Machine {
    fn new() -> Self {
        let regs = std::array::from_fn(|r| Value::Unknown { id: r as u32, shift: 0 });
        Machine { regs, next: 33, compared: None, bound: None }
    }

    fn fresh(&mut self) -> Value {
        self.next += 1;
        Value::Unknown { id: self.next, shift: 0 }
    }

    fn get(&self, r: u8, zero: bool) -> Value {
        if zero && r == 0 {
            Value::Const(0)
        } else {
            self.regs[usize::from(r)]
        }
    }

    fn step(&mut self, at: u64, s: Step, t: Target, taken: Option<bool>) {
        use Value::*;
        // RISC-V and MIPS have a zero register; PowerPC's r0 reads as zero only as a base.
        let zero = matches!(t.arch, Arch::RiscV | Arch::Mips);
        let (rd, v) = match s {
            Step::Const(d, v) => (d, Const(v)),
            Step::AddImm(d, s, k) => (
                d,
                match self.get(s, zero) {
                    Const(c) => Const(c.wrapping_add(k as u64)),
                    Indexed { base, id } => Indexed { base: base.wrapping_add(k as u64), id },
                    v if k == 0 => v,
                    _ => self.fresh(),
                },
            ),
            Step::Add(d, a, b) => (
                d,
                match (self.get(a, zero), self.get(b, zero)) {
                    (Const(a), Const(b)) => Const(a.wrapping_add(b)),
                    (Const(base), Unknown { id, shift: 2 }) | (Unknown { id, shift: 2 }, Const(base)) => Indexed { base, id },
                    (Const(base), Entry { table, id, size }) | (Entry { table, id, size }, Const(base)) => {
                        Relative { table, base, id, size, signed: true, scale: 0 }
                    }
                    _ => self.fresh(),
                },
            ),
            Step::Shl(d, s, k) => (
                d,
                match self.get(s, zero) {
                    Const(c) => Const(c << (k & 63)),
                    Unknown { id, shift } => Unknown { id, shift: shift + k },
                    _ => self.fresh(),
                },
            ),
            Step::Shr(d, s, k) => (
                d,
                match self.get(s, zero) {
                    Unknown { id, shift } if shift >= k => Unknown { id, shift: shift - k },
                    _ => self.fresh(),
                },
            ),
            Step::Copy(d, s) => (d, self.get(s, zero)),
            Step::Load(d, b, off) => (
                d,
                match self.get(b, zero) {
                    Indexed { base, id } => Entry { table: base.wrapping_add(off as u64), id, size: 4 },
                    _ => self.fresh(),
                },
            ),
            Step::LoadSum(d, a, b) => (
                d,
                match (self.get(a, zero), self.get(b, zero)) {
                    (Const(base), Unknown { id, shift: 2 }) | (Unknown { id, shift: 2 }, Const(base)) => Entry { table: base, id, size: 4 },
                    (Indexed { base, id }, Const(0)) => Entry { table: base, id, size: 4 },
                    _ => self.fresh(),
                },
            ),
            Step::LoadIndexed(d, b, x, shift, size) => (
                d,
                match (self.get(b, zero), self.get(x, zero)) {
                    // the index is scaled by the size of an entry
                    (Const(table), Unknown { id, shift: 0 }) if 1 << shift == u32::from(size) => Entry { table, id, size },
                    _ => self.fresh(),
                },
            ),
            Step::AddExtended(d, a, b, signed, scale) => (
                d,
                match (self.get(a, zero), self.get(b, zero)) {
                    (Const(base), Entry { table, id, size }) => Relative { table, base, id, size, signed, scale },
                    _ => self.fresh(),
                },
            ),
            Step::Below(d, s, n) => (
                d,
                match self.get(s, zero) {
                    Unknown { id, shift: 0 } if n > 0 => Below { id, reg: s, n: n as u64, at },
                    _ => self.fresh(),
                },
            ),
            Step::Compare(a, n) => {
                self.compared = match self.get(a, false) {
                    Unknown { id, shift: 0 } if n >= 0 => Some((id, a, n as u64, at)),
                    _ => None,
                };
                return;
            }
            Step::Branch(c, a, b) => {
                if let Some(taken) = taken {
                    if let Some(bound) = self.range(at, c, a, b, taken, zero) {
                        self.bound = Some(bound);
                    }
                }
                return;
            }
            Step::Clobber(d) => (d, self.fresh()),
            Step::Jump(_) | Step::Other => return,
        };
        if !(zero && rd == 0) {
            self.regs[usize::from(rd)] = v;
        }
    }

    /// What the branch says about the index on the way to the table jump: the branch was taken or fell through.
    fn range(&self, at: u64, c: Condition, a: u8, b: u8, taken: bool, zero: bool) -> Option<Bound> {
        use Condition::*;
        use Value::{Below as Test, Const, Unknown};
        match c {
            Below | AboveOrEqual => {
                let (x, y) = (self.get(a, zero), self.get(b, zero));
                let less = (c == Below) == taken;
                match (x, y) {
                    // index < n
                    (Unknown { id, shift: 0 }, Const(n)) if less => Some(Bound { id, reg: a, count: n, at }),
                    // not (n < index)
                    (Const(n), Unknown { id, shift: 0 }) if !less => Some(Bound { id, reg: b, count: n.checked_add(1)?, at }),
                    _ => None,
                }
            }
            Zero | NotZero => match self.get(a, zero) {
                Test { id, reg, n, at } if (c == NotZero) == taken => Some(Bound { id, reg, count: n, at }),
                _ => None,
            },
            Gt | Le | Ge | Lt => {
                let (id, reg, n, at) = self.compared?;
                let count = match (c, taken) {
                    (Gt, false) | (Le, true) => n + 1,
                    (Ge, false) | (Lt, true) => n,
                    _ => return None,
                };
                Some(Bound { id, reg, count, at })
            }
        }
    }
}

/// PowerPC64 (ELFv2): a function reached from outside first sets `r2`, from its own address (position-independent code)
/// or as a constant, and tables are found from it. A caller that shares `r2` enters 8 bytes further on (the local entry),
/// so the two instructions can also sit just in front of `entry`.
fn toc(src: &dyn CodeSource, big: bool, entry: u64) -> Option<u64> {
    toc_at(src, big, entry).or_else(|| toc_at(src, big, entry.checked_sub(8)?))
}

/// Whether `next` is the local entry of the PowerPC64 function at `start`, which a call makes look like a function of
/// its own: it belongs to the one at `start`.
pub(crate) fn is_local_entry(src: &dyn CodeSource, t: Target, start: u64, next: u64) -> bool {
    t.arch == Arch::PowerPc && t.wide && start.checked_add(8) == Some(next) && toc_at(src, t.big, start).is_some()
}

fn toc_at(src: &dyn CodeSource, big: bool, entry: u64) -> Option<u64> {
    let high = word(src, entry, 4, big)?;
    let low = word(src, entry + 4, 4, big)?;
    // `addis r2, r12, high` or `lis r2, high`, then `addi r2, r2, low`
    let from = match high >> 16 {
        0x3c4c => entry,
        0x3c40 => 0,
        _ => return None,
    };
    if low >> 16 != 0x3842 {
        return None;
    }
    let part = |w: u32| i64::from(w as u16 as i16);
    Some(from.wrapping_add(((part(high) << 16) + part(low)) as u64))
}

fn registers(src: &dyn CodeSource, t: Target, entry: u64, block: u64, guard: Option<&Guard>, end: u64) -> Option<Switch> {
    let decode = |b: &[u8], va: u64| -> Option<(Step, u64)> {
        Some(match t.arch {
            Arch::Arm64 => {
                let i = InstDecoder::default().decode(&mut U8Reader::new(b.get(..4)?)).ok()?;
                (a64(&i, va), 4)
            }
            Arch::RiscV => {
                let i = crate::riscv::decode(b, va, if t.wide { 64 } else { 32 })?;
                (riscv(&i), u64::from(i.len))
            }
            Arch::Mips => (mips(&crate::mips::decode(b, va, t.big, t.wide)?), 4),
            _ => (ppc(&crate::ppc::decode(b, va, t.big, t.wide)?), 4),
        })
    };
    let mut m = Machine::new();
    // PowerPC64: `r2` is one value through the whole function. It stays that whatever is read of its setup: the code
    // looked at can start between the two instructions, which would add the low half twice.
    let r2 = (t.arch == Arch::PowerPc && t.wide).then(|| toc(src, t.big, entry)).flatten().map(Value::Const);
    let pin = |m: &mut Machine| {
        if let Some(r2) = r2 {
            m.regs[2] = r2;
        }
    };
    pin(&mut m);
    if let Some(g) = guard {
        for (at, s) in decode_all(src, g.start, g.end, decode) {
            // the branch of the range check is the only one in the guard
            m.step(at, s, t, Some(g.taken));
            pin(&mut m);
        }
    }
    let insns = decode_all(src, block, end, decode);
    let (mut jump, mut through, mut load, mut sum) = (None, None, None, None);
    for &(at, s) in &insns {
        if matches!(s, Step::Load(..) | Step::LoadSum(..) | Step::LoadIndexed(..)) {
            load = Some(at);
        }
        if let Step::Jump(r) = s {
            (jump, through) = (Some(at), Some(m.get(r, false)));
        }
        m.step(at, s, t, None);
        pin(&mut m);
        // AArch64 adds the entry to its base in an instruction of its own, in front of the jump.
        if let (Arch::Arm64, Step::Add(d, ..) | Step::AddExtended(d, ..)) = (t.arch, s) {
            if matches!(m.get(d, false), Value::Relative { .. }) {
                sum = Some(at);
            }
        }
    }
    let (jump, bound) = (jump?, m.bound?);
    let mask = if t.wide { u64::MAX } else { 0xffff_ffff };
    let (table, base, id) = match through? {
        Value::Entry { table, id, size: 4 } => (table & mask, None, id),
        Value::Relative { table, base, id, size, signed, scale } => (table & mask, Some((base, size, signed, scale)), id),
        _ => return None,
    };
    if id != bound.id {
        return None;
    }
    let align = if t.arch == Arch::RiscV { 2 } else { 4 };
    let list = targets(src, jump, align, bound.count, |k| {
        let Some((base, size, signed, scale)) = base else { return word(src, table.wrapping_add(4 * k), 4, t.big).map(u64::from) };
        let e = u64::from(word(src, table.wrapping_add(u64::from(size) * k), usize::from(size), t.big)?);
        let unused = 64 - 8 * u32::from(size);
        let e = if signed { (((e << unused) as i64) >> unused) as u64 } else { e };
        Some(base.wrapping_add(e << scale) & mask)
    })?;
    Some(Switch { table, targets: list, index: Some(TableIndex { reg: bound.reg, capture: bound.at, jump, load, sum }) })
}

#[cfg(test)]
mod tests {
    /// A PowerPC64 function compiled by `gcc -Os`: the twelve instructions read in front of its range check start
    /// between `lis r2` and `addi r2`.
    #[test]
    fn the_toc_is_not_added_twice() {
        let hex = concat!(
            "0210403c007f4238782a887c38188554141aa57c0b00e038963be57c3c086a54",
            "7407087d7823897c0b00e71c5028e77c0500072844008141feffa23c80d1a538",
            "8817e778aa3a257d142a297da603297d2004804e180000003400000044000000",
            "60000000940000009c00000074074a7d03004a1d14222a7d1b006838144a637c",
            "3e0663542000804e3e0409550500291d1422297de4ffff4b7407497d144a287d",
            "7c05295501002961964b287d0700291de0ffff4b060046897823897c01000a28",
            "0c008140ff7f203dffff2961b4072a7d649363780050237c00002039b4ff8140",
            "09002039acffff4b0b0024398cffff4b0b00468970f6097d07000a280c008140",
            "0000242c1c0082400000092c14008240070026897843297d0d00291d74ffff4b",
            "7c050a553e04095501004a61d653297de8ffff4b",
        );
        let bytes = (0..hex.len() / 2).map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap()).collect();
        let base = 0x1000_502c;
        let opts = crate::firmware::RawOptions { arch: crate::Arch::PowerPc, bits: 64, big_endian: false, base, entry: None };
        let mut bin = crate::Binary::load_raw("f.bin", bytes, &opts).unwrap();
        bin.make_function(base).unwrap();
        bin.analyze();
        let switch = bin.analysis.as_ref().unwrap().switches.get(&0x1000_507c).expect("the jump table");
        assert_eq!(switch.table, 0x1000_5080);
        assert_eq!(switch.targets, [0x1000_5098, 0x1000_50b4, 0x1000_50c4, 0x1000_50e0, 0x1000_5114, 0x1000_511c]);
    }

    /// AArch64: byte offsets from the first case, behind `cmp` / `b.hi`.
    #[test]
    fn aarch64_byte_table() {
        let words: [u32; 18] = [
            0x7100_0c1f, // cmp w0, #3
            0x5400_0168, // b.hi 0x1030
            0x9000_0001, // adrp x1, 0x1000
            0x9101_0021, // add x1, x1, #0x40
            0x3860_4820, // ldrb w0, [x1, w0, uxtw]
            0x1000_0061, // adr x1, 0x1020
            0x8b20_8820, // add x0, x1, w0, sxtb #2
            0xd61f_0000, // br x0
            0x5280_0020, // mov w0, #1
            0xd65f_03c0, // ret
            0x5280_0040, // mov w0, #2
            0xd65f_03c0, // ret
            0x5280_0000, // mov w0, #0
            0xd65f_03c0, // ret
            0xd503_201f,
            0xd503_201f, // nop, nop
            0x0200_0200, // the table: 0, 2, 0, 2
            0xd503_201f,
        ];
        let bytes = words.iter().flat_map(|w| w.to_le_bytes()).collect();
        let opts = crate::firmware::RawOptions { arch: crate::Arch::Arm64, bits: 64, big_endian: false, base: 0x1000, entry: None };
        let mut bin = crate::Binary::load_raw("f.bin", bytes, &opts).unwrap();
        bin.make_function(0x1000).unwrap();
        bin.analyze();
        let switch = bin.analysis.as_ref().unwrap().switches.get(&0x101c).expect("the jump table");
        assert_eq!(switch.table, 0x1040);
        assert_eq!(switch.targets, [0x1020, 0x1028, 0x1020, 0x1028]);
        let text: Vec<String> =
            bin.pseudocode_from_ssa(0x1000).unwrap().lines.iter().map(|l| l.tokens.iter().map(|t| t.t.as_str()).collect()).collect();
        assert!(text.iter().any(|l| l.trim_start().starts_with("switch (")), "{text:#?}");
        assert!(!text.iter().any(|l| l.contains("goto *")), "{text:#?}");
    }
}
