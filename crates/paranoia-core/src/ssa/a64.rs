//! AArch64 lifting into the SSA IR. The passes and the C generator are shared with x86.
//!
//! `x0` is variable 0 and `sp` is variable 4, the same slots as `rax` and `rsp`, so nothing
//! downstream needs to know the ISA (`x4` moves to 31). Conditions use the x86 names the C
//! generator knows (`eq` is `e`, `hs` is `ae`). Instructions we don't model are kept as text.

use crate::switch::Switch;
use std::collections::{BTreeMap, HashMap};

use yaxpeax_arm::armv8::a64::{Instruction, Opcode, Operand, ShiftStyle, SizeCode};

use super::a64_fp;
use super::float;
use super::lower::{self, byte_swap, choose, jump_if, reaching, un, use_of, Compared, Cond, Item, Items, FLAG_A, FLAG_B, TEMP};
use super::{build_lifted, Expr, Isa, Kind, SsaFunction, Var, RSP};
use crate::model::Edge;

/// Argument registers `x0`–`x7` in AAPCS64 order, as variables.
pub(crate) const ARGS: [Var; 8] = [0, 1, 2, 3, 31, 5, 6, 7];

/// Registers a call may change: `x0`–`x18` and the link register `x30` (not `x0`: the result).
const CLOBBERED: [u16; 19] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 30];

/// The variable of general-purpose register `n` (0–30); 31 is the stack pointer here.
pub(super) fn var(n: u16) -> Var {
    match n {
        4 => 31,
        31 => RSP,
        n => n as Var,
    }
}

fn width(s: SizeCode) -> u8 {
    match s {
        SizeCode::X => 64,
        SizeCode::W => 32,
    }
}

fn bin(op: &'static str, a: Expr, b: Expr) -> Expr {
    Expr::Bin(op, Box::new(a), Box::new(b))
}

/// `addr + delta`, folded into an existing `base ± k` so stack slots stay `sp_n ± d`
/// (the second register of `ldp` / `stp`).
pub(super) fn offset(addr: &Expr, delta: i64) -> Expr {
    match addr {
        Expr::Bin(op @ ("+" | "-"), base, k) => match &**k {
            Expr::Const(k) => {
                let v = if *op == "+" { k + delta } else { delta - k };
                match v {
                    0 => (**base).clone(),
                    v if v < 0 => bin("-", (**base).clone(), Expr::Const(-v)),
                    v => bin("+", (**base).clone(), Expr::Const(v)),
                }
            }
            _ => bin("+", addr.clone(), Expr::Const(delta)),
        },
        Expr::Const(c) => Expr::Const(c.wrapping_add(delta)),
        _ => bin("+", addr.clone(), Expr::Const(delta)),
    }
}

/// A register operand as a value: `xzr` is 0, `Register` 31 is `xzr`, `RegisterOrSP` 31 is `sp`.
pub(super) fn reg(op: &Operand) -> Option<Expr> {
    Some(match *op {
        Operand::Register(_, 31) => Expr::Const(0),
        Operand::Register(_, n) | Operand::RegisterOrSP(_, n) => Expr::Use(var(n), 0),
        _ => return None,
    })
}

/// A source operand: register, immediate or shifted / extended register.
fn src(op: &Operand) -> Option<Expr> {
    Some(match *op {
        Operand::Register(..) | Operand::RegisterOrSP(..) => reg(op)?,
        Operand::Immediate(i) => Expr::Const(i64::from(i)),
        // Logical immediates (`orr x3, xzr, #1`, `and w0, w0, #0xff`).
        Operand::Imm64(i) => Expr::Const(i as i64),
        Operand::Imm16(i) => Expr::Const(i64::from(i)),
        Operand::ImmShift(i, s) => Expr::Const(i64::from(i) << s),
        Operand::RegShift(style, amount, size, n) => {
            let base = reg(&Operand::Register(size, n))?;
            let by = Expr::Const(i64::from(amount));
            let w = width(size);
            match style {
                ShiftStyle::LSL if amount == 0 => base,
                ShiftStyle::LSL => bin("<<", base, by),
                ShiftStyle::LSR if w == 32 => bin(">>", zx32(base), by),
                ShiftStyle::LSR => bin(">>", base, by),
                ShiftStyle::ASR if w == 32 => bin(">>s", sx32(base), by),
                ShiftStyle::ASR => bin(">>s", base, by),
                ShiftStyle::ROR => lower::rotl(if w == 32 { zx32(base) } else { base }, 2 * u32::from(w) - u32::from(amount), w.into()),
                // Extends: the low part of the register, zero- or sign-extended, then scaled.
                style => {
                    let e = match style {
                        ShiftStyle::UXTB => bin("&", base, Expr::Const(0xff)),
                        ShiftStyle::UXTH => bin("&", base, Expr::Const(0xffff)),
                        ShiftStyle::UXTW => zx32(base),
                        ShiftStyle::SXTB => sign_extend(base, 8, 64),
                        ShiftStyle::SXTH => sign_extend(base, 16, 64),
                        ShiftStyle::SXTW => sx32(base),
                        _ => base,
                    };
                    if amount == 0 {
                        e
                    } else {
                        bin("<<", e, by)
                    }
                }
            }
        }
        _ => return None,
    })
}

/// The register an instruction writes in full: `(variable, width)`; `None` for `xzr`.
fn dst(op: &Operand) -> Option<(Var, u8)> {
    match *op {
        Operand::Register(_, 31) => None,
        Operand::Register(s, n) | Operand::RegisterOrSP(s, n) => Some((var(n), width(s))),
        _ => None,
    }
}

/// Bytes a load or store moves, from its opcode and register size.
fn access_size(op: Opcode, rt: &Operand) -> Option<u8> {
    let reg_bytes = match rt {
        Operand::Register(SizeCode::X, _) => 8,
        Operand::Register(SizeCode::W, _) => 4,
        _ => return None,
    };
    Some(match op {
        Opcode::LDRB | Opcode::STRB | Opcode::LDURB | Opcode::STURB | Opcode::LDRSB | Opcode::LDURSB => 1,
        Opcode::LDRH | Opcode::STRH | Opcode::LDURH | Opcode::STURH | Opcode::LDRSH | Opcode::LDURSH => 2,
        Opcode::LDRSW | Opcode::LDURSW | Opcode::LDPSW => 4,
        _ => reg_bytes,
    })
}

/// A memory operand: the address used, plus a base-register update before (`[x0, #8]!`) or after
/// (`[x0], #8`) the access.
pub(super) struct Mem {
    addr: Expr,
    pre: Option<(Var, Expr)>,
    post: Option<(Var, Expr)>,
}

pub(super) fn mem(op: &Operand, ip: u64) -> Option<Mem> {
    let base = |n: u16| Expr::Use(var(n), 0);
    let plus = |e: Expr, off: i64| match off {
        0 => e,
        o if o < 0 => bin("-", e, Expr::Const(-o)),
        o => bin("+", e, Expr::Const(o)),
    };
    Some(match *op {
        Operand::RegPreIndex(n, off, false) => Mem { addr: plus(base(n), off.into()), pre: None, post: None },
        Operand::RegPreIndex(n, off, true) => Mem { addr: base(n), pre: Some((var(n), plus(base(n), off.into()))), post: None },
        Operand::RegPostIndex(n, off) => Mem { addr: base(n), pre: None, post: Some((var(n), plus(base(n), off.into()))) },
        Operand::RegRegOffset(n, m, size, style, amount) => {
            let index = src(&Operand::RegShift(style, amount, size, m))?;
            Mem { addr: bin("+", base(n), index), pre: None, post: None }
        }
        Operand::PCOffset(o) => Mem { addr: Expr::Const(ip.wrapping_add(o as u64) as i64), pre: None, post: None },
        _ => return None,
    })
}

/// The x86 name of an AArch64 condition (after `cmp a, b`), or `None` for "always".
pub(super) fn cond(c: u8) -> Option<&'static str> {
    Some(match c {
        0 => "e",
        1 => "ne",
        2 => "ae",
        3 => "b",
        4 => "s",
        5 => "ns",
        6 => "o",
        7 => "no",
        8 => "a",
        9 => "be",
        10 => "ge",
        11 => "l",
        12 => "g",
        13 => "le",
        _ => return None,
    })
}

/// The bit `tbz` / `tbnz` tests (yaxpeax gives it as `Imm16`).
fn bit_number(op: &Operand) -> Option<u32> {
    match *op {
        Operand::Imm16(b) => Some(u32::from(b)),
        Operand::Immediate(b) => Some(b),
        _ => None,
    }
}

fn target(i: &Instruction, ip: u64) -> Option<u64> {
    i.operands.iter().find_map(|o| match *o {
        Operand::PCOffset(off) => Some(ip.wrapping_add(off as u64)),
        _ => None,
    })
}

/// Decoded blocks of a function: start → (instructions with their addresses, edges).
pub(crate) type Blocks = BTreeMap<u64, (Vec<(u64, Instruction)>, Vec<Edge>)>;

/// One lifted statement: the kind and whether it sets the condition flags.
type Lifted = Vec<(Kind, bool)>;

/// The low 32 bits of `e`, zero-extended: what a `w` register holds after a write. Written as a 64-bit mask
/// (`e & 0xffffffffLL`): a cast to `unsigned` would make the whole surrounding expression 32-bit in C.
pub(super) fn zx32(e: Expr) -> Expr {
    match e {
        Expr::Const(c) => Expr::Const(c & 0xffff_ffff),
        e => Expr::Bin("&", Box::new(e), Box::new(Expr::Const(0xffff_ffff))),
    }
}

/// Whether `e` is already a zero-extended 32-bit value.
pub(super) fn is_zx32(e: &Expr) -> bool {
    matches!(e, Expr::Load(1..=4, _)) || matches!(e, Expr::Bin("&", _, m) if **m == Expr::Const(0xffff_ffff))
}

/// The low 32 bits of `e`, sign-extended (`(int)e`): how a `w` operand compares and shifts right.
pub(super) fn sx32(e: Expr) -> Expr {
    match e {
        Expr::Const(c) => Expr::Const(i64::from(c as i32)),
        e => Expr::Un("(int)", Box::new(e)),
    }
}

/// The width of a register operand (32 for `w`, 64 for `x`).
fn op_width(op: &Operand) -> u8 {
    match *op {
        Operand::Register(s, _) | Operand::RegisterOrSP(s, _) => width(s),
        _ => 64,
    }
}

pub(super) fn assign(def: Var, width: u8, expr: Expr) -> Kind {
    // A `w` write clears the upper half; a load of up to 4 bytes is already that, and a constant is masked.
    let expr = if width == 32 {
        match expr {
            Expr::Const(c) => Expr::Const(c & 0xffff_ffff),
            e if is_zx32(&e) => e,
            e => zx32(e),
        }
    } else {
        expr
    };
    Kind::Assign { def, ver: 0, expr, width }
}

fn call(target: String, extra: Option<Expr>) -> Kind {
    let mut args: Vec<Expr> = extra.into_iter().collect();
    args.extend(ARGS.iter().map(|v| Expr::Use(*v, 0)));
    args.extend(float::args(Isa::A64).into_iter().map(use_of));
    let clobbers = CLOBBERED.iter().map(|n| (var(*n), 0)).chain(float::volatile(Isa::A64).into_iter().map(|v| (v, 0))).collect();
    Kind::Call { target, args, ret: Some((0, 0)), clobbers }
}

/// `extract` of a conditional select or compare: its condition on the compare in `state`.
pub(super) fn condition(op: &Operand, state: Compared) -> Option<Cond> {
    match *op {
        Operand::ConditionCode(c) => cond(c).map(|cc| state.test(cc)),
        _ => None,
    }
}

/// Two values that compare the way the flags `nzcv` say, and what they do not say.
pub(super) fn flags_as_values(nzcv: u32) -> Option<(i64, i64, Compared)> {
    Some(match nzcv {
        0 => (0, -1, Compared::Both),
        2 => (1, 0, Compared::Both),
        4 => (0, 0, Compared::NoCarry),
        6 => (0, 0, Compared::Both),
        8 => (0, 1, Compared::Both),
        10 => (-1, 0, Compared::Both),
        _ => return None,
    })
}

/// Lifts one instruction at `ip`; `state` is the compare that is in force before it, `rest` what follows in the block.
fn lift(i: &Instruction, rest: &[(u64, Instruction)], mixed: u32, ip: u64, state: Compared) -> Lifted {
    use Opcode as O;
    if let Some(lifted) = (!a64_fp::whole_mixed(i, mixed)).then(|| a64_fp::lift(i, rest, ip, state)).flatten() {
        return lifted;
    }
    let ops = &i.operands;
    let generic = || generic(i);
    // a `w` register as the 32-bit value it holds
    let signed = |e: Expr, w: u8| if w == 32 { sx32(e) } else { e };
    match i.opcode {
        // Control flow.
        O::B => vec![(Kind::Branch { cond: None, uses: Vec::new(), target: target(i, ip) }, false)],
        O::Bcc(c) => match cond(c) {
            Some(cc) => jump_if(state.test(cc), target(i, ip)).into_iter().map(|k| (k, false)).collect(),
            None => vec![(Kind::Branch { cond: None, uses: Vec::new(), target: target(i, ip) }, false)],
        },
        O::CSEL | O::CSINC | O::CSINV | O::CSNEG => match (dst(&ops[0]), reg(&ops[1]), reg(&ops[2]), condition(&ops[3], state)) {
            (Some((d, w)), Some(a), Some(b), Some(c)) => {
                let set = i.opcode == O::CSINC && a == Expr::Const(0) && b == Expr::Const(0);
                if set {
                    // `cset`: 1 on the opposite condition
                    let c = Cond { cc: lower::invert(&c.cc), ..c };
                    return vec![(assign(d, w, choose(&c, Expr::Const(1), Expr::Const(0))), false)];
                }
                let b = match i.opcode {
                    O::CSINC => lower::plus(b, 1),
                    O::CSINV if b == Expr::Const(0) => Expr::Const(-1),
                    O::CSINV => un("~", b),
                    O::CSNEG => un("-", b),
                    _ => b,
                };
                vec![(assign(d, w, choose(&c, a, b)), false)]
            }
            (None, ..) => Vec::new(),
            _ => generic(),
        },
        // `ccmp a, b, #nzcv, cond`: the flags of the compare when the condition holds, else the ones given.
        O::CCMP | O::CCMN => {
            let (w, Some(a), Some(b), Some(c)) = (op_width(&ops[0]), reg(&ops[0]), src(&ops[1]), condition(&ops[3], state)) else {
                return generic();
            };
            let given = match ops[2] {
                Operand::Immediate(n) => flags_as_values(n),
                _ => None,
            };
            let b = match (i.opcode, b) {
                (O::CCMP, b) => b,
                (_, Expr::Const(n)) if n != 0 => Expr::Const(-n),
                _ => return generic(),
            };
            let Some((x, y, _)) = given else { return generic() };
            vec![
                (lower::assign(TEMP, 64, choose(&c, signed(a, w), Expr::Const(x))), false),
                (lower::assign(FLAG_B, 64, choose(&c, signed(b, w), Expr::Const(y))), false),
                (lower::assign(FLAG_A, 64, use_of(TEMP)), false),
            ]
        }
        O::CBZ | O::CBNZ => match reg(&ops[0]) {
            Some(r) => vec![
                (Kind::Flags { test: false, a: if op_width(&ops[0]) == 32 { sx32(r) } else { r }, b: Expr::Const(0) }, true),
                (
                    Kind::Branch {
                        cond: Some(if i.opcode == O::CBZ { "e" } else { "ne" }.into()),
                        uses: Vec::new(),
                        target: target(i, ip),
                    },
                    false,
                ),
            ],
            None => generic(),
        },
        O::TBZ | O::TBNZ => match (reg(&ops[0]), bit_number(&ops[1])) {
            (Some(r), Some(bit)) if bit < 64 => vec![
                (Kind::Flags { test: true, a: r, b: Expr::Const(1i64.wrapping_shl(bit)) }, true),
                (
                    Kind::Branch {
                        cond: Some(if i.opcode == O::TBZ { "e" } else { "ne" }.into()),
                        uses: Vec::new(),
                        target: target(i, ip),
                    },
                    false,
                ),
            ],
            _ => generic(),
        },
        O::BL => vec![(call(target(i, ip).map_or_else(|| "?".into(), |t| format!("sub_{t:X}")), None), false)],
        O::BLR | O::BLRAA | O::BLRAAZ | O::BLRAB | O::BLRABZ => match reg(&ops[0]) {
            Some(r) => vec![(call(format!("[{}]", super::Expr::text_plain(&r, super::Names { isa: Isa::A64, bits: 64 })), Some(r)), false)],
            None => generic(),
        },
        O::BR | O::BRAA | O::BRAAZ | O::BRAB | O::BRABZ => {
            let mut uses: Vec<Expr> = reg(&ops[0]).into_iter().collect();
            // A jump through a register may be a tail call: it passes the arguments on.
            uses.extend(ARGS.iter().chain(std::iter::once(&0)).map(|v| Expr::Use(*v, 0)));
            vec![(Kind::Branch { cond: None, uses, target: None }, false)]
        }
        O::RET | O::RETAA | O::RETAB => vec![(Kind::Return { val: Some(Expr::Use(0, 0)) }, false)],
        // Hints that do nothing for data flow (pointer authentication, branch targets, nop).
        O::HINT | O::PACIASP | O::AUTIASP | O::PACIBSP | O::AUTIBSP => Vec::new(),

        // Addresses and moves.
        O::ADR | O::ADRP => match (dst(&ops[0]), &ops[1]) {
            (Some((d, w)), Operand::PCOffset(off)) => {
                let base = if i.opcode == O::ADRP { ip & !0xfff } else { ip };
                vec![(assign(d, w, Expr::Const(base.wrapping_add(*off as u64) as i64)), false)]
            }
            _ => generic(),
        },
        O::MOVZ | O::MOVN => match (dst(&ops[0]), src(&ops[1])) {
            (Some((d, w)), Some(Expr::Const(v))) => {
                let v = if i.opcode == O::MOVN { !v } else { v };
                vec![(assign(d, w, Expr::Const(if w == 32 { i64::from(v as u32) } else { v })), false)]
            }
            (None, _) => Vec::new(),
            _ => generic(),
        },
        O::MOVK => match (dst(&ops[0]), &ops[1]) {
            (Some((d, w)), Operand::ImmShift(v, s)) => {
                let mask = !(0xffffi64 << s);
                let keep = bin("&", Expr::Use(d, 0), Expr::Const(mask));
                vec![(assign(d, w, bin("|", keep, Expr::Const(i64::from(*v) << s))), false)]
            }
            _ => generic(),
        },

        // Arithmetic and logic: `op rd, rn, op2`.
        O::ADD | O::SUB | O::AND | O::ORR | O::EOR | O::BIC | O::ORN | O::EON | O::ADDS | O::SUBS | O::ANDS | O::BICS => {
            // `add x0, x1, w2, uxtw`: the decoder calls the extension `lsl` and only the operand's size tells.
            let second = match ops[2] {
                Operand::RegShift(ShiftStyle::LSL, n, size, r) if width(size) == 32 && op_width(&ops[1]) == 64 => {
                    src(&Operand::RegShift(ShiftStyle::UXTW, n, size, r))
                }
                ref op => src(op),
            };
            let (Some(a), Some(b)) = (src(&ops[1]), second) else { return generic() };
            let (op, b) = match i.opcode {
                O::ADD | O::ADDS => ("+", b),
                O::SUB | O::SUBS => ("-", b),
                O::AND | O::ANDS => ("&", b),
                O::ORR => ("|", b),
                O::EOR => ("^", b),
                O::BIC | O::BICS => ("&", Expr::Un("~", Box::new(b))),
                O::ORN => ("|", Expr::Un("~", Box::new(b))),
                _ => ("^", Expr::Un("~", Box::new(b))),
            };
            let sets = matches!(i.opcode, O::ADDS | O::SUBS | O::ANDS | O::BICS);
            match (dst(&ops[0]), i.opcode) {
                // cmp / tst: only the flags.
                // (the order of sign-extended values is the order of the 32-bit ones, signed or unsigned)
                (None, O::SUBS) => {
                    let w = op_width(&ops[0]);
                    vec![(lower::assign(FLAG_A, 64, signed(a, w)), false), (lower::assign(FLAG_B, 64, signed(b, w)), false)]
                }
                // `cmn a, #n` compares with minus n
                (None, O::ADDS) if matches!(b, Expr::Const(n) if n != 0) => {
                    let Expr::Const(n) = b else { unreachable!("matched above") };
                    let w = op_width(&ops[0]);
                    vec![(lower::assign(FLAG_A, 64, signed(a, w)), false), (lower::assign(FLAG_B, 64, Expr::Const(-n)), false)]
                }
                (None, _) if sets => {
                    let e = if i.opcode == O::ANDS && a == b { a } else { bin(op, a, b) };
                    let e = signed(e, op_width(&ops[0]));
                    vec![(lower::assign(FLAG_A, 64, e), false), (lower::assign(FLAG_B, 64, Expr::Const(0)), false)]
                }
                (None, _) => Vec::new(),
                // mov rd, rm (orr rd, xzr, rm) and mov rd, sp (add rd, sp, #0).
                (Some((d, w)), O::ORR) if a == Expr::Const(0) => vec![(assign(d, w, b), false)],
                (Some((d, w)), O::ADD) if b == Expr::Const(0) => vec![(assign(d, w, a), false)],
                (Some((d, w)), O::SUBS) => vec![
                    (lower::assign(FLAG_A, 64, signed(a.clone(), w)), false),
                    (lower::assign(FLAG_B, 64, signed(b.clone(), w)), false),
                    (assign(d, w, bin(op, a, b)), false),
                ],
                (Some((d, w)), _) if sets => vec![
                    (assign(d, w, bin(op, a, b)), false),
                    (lower::assign(FLAG_A, 64, signed(use_of(d), w)), false),
                    (lower::assign(FLAG_B, 64, Expr::Const(0)), false),
                ],
                (Some((d, w)), _) => vec![(assign(d, w, bin(op, a, b)), false)],
            }
        }
        O::LSLV | O::LSRV | O::ASRV => match (dst(&ops[0]), src(&ops[1]), src(&ops[2])) {
            (Some((d, w)), Some(a), Some(b)) => {
                let (op, a) = match i.opcode {
                    O::LSLV => ("<<", a),
                    O::LSRV if w == 32 => (">>", zx32(a)),
                    O::LSRV => (">>", a),
                    _ if w == 32 => (">>s", sx32(a)),
                    _ => (">>s", a),
                };
                // the hardware uses the low 5 (w) or 6 (x) bits of the amount; C leaves a larger shift undefined
                let amount = bin("&", b, Expr::Const(i64::from(w) - 1));
                vec![(assign(d, w, bin(op, a, amount)), false)]
            }
            _ => generic(),
        },
        // Shifts by a constant are bitfield moves: `lsl` / `lsr` are UBFM, `asr` is SBFM.
        O::UBFM | O::SBFM => match (dst(&ops[0]), src(&ops[1]), &ops[2], &ops[3]) {
            (Some((d, w)), Some(a), Operand::Immediate(immr), Operand::Immediate(imms)) => {
                let top = u32::from(w) - 1;
                let (immr, imms) = (*immr, *imms);
                // The source as the instruction sees it: a `w` register is its low 32 bits.
                let unsigned_src = if w == 32 { zx32(a.clone()) } else { a.clone() };
                let e = if imms == top {
                    // lsr / asr (and mov, with a shift of 0)
                    if immr == 0 {
                        a
                    } else if i.opcode == O::UBFM {
                        bin(">>", unsigned_src, Expr::Const(immr.into()))
                    } else {
                        bin(">>s", if w == 32 { sx32(a) } else { a }, Expr::Const(immr.into()))
                    }
                } else if i.opcode == O::UBFM && imms + 1 == immr {
                    bin("<<", a, Expr::Const((top - imms).into()))
                } else if imms >= immr {
                    // ubfx / uxtb / uxth / sbfx / sxtb / sxth / sxtw: the field, at the bottom, zero- or sign-extended
                    let bits = imms - immr + 1;
                    let field = bin(
                        "&",
                        if immr == 0 { a } else { bin(">>", unsigned_src, Expr::Const(immr.into())) },
                        Expr::Const(((1u64 << bits) - 1) as i64),
                    );
                    if i.opcode == O::UBFM {
                        field
                    } else {
                        sign_extend(field, bits as u8, 64)
                    }
                } else {
                    // ubfiz / sbfiz: the low bits, extended and moved up
                    let up = Expr::Const((u32::from(w) - immr).into());
                    let bits = imms + 1;
                    let field = if i.opcode == O::UBFM {
                        bin("&", a, Expr::Const(((1u64 << bits) - 1) as i64))
                    } else {
                        sign_extend(a, bits as u8, 64)
                    };
                    bin("<<", field, up)
                };
                vec![(assign(d, w, e), false)]
            }
            _ => generic(),
        },
        // bfi / bfxil / bfc: a field of one register replaces a field of the other
        O::BFM => match (dst(&ops[0]), src(&ops[1]), &ops[2], &ops[3]) {
            (Some((d, w)), Some(a), Operand::Immediate(immr), Operand::Immediate(imms)) => {
                let (at, bits, field) = if imms >= immr {
                    let x = if w == 32 { zx32(a) } else { a };
                    (0, imms - immr + 1, if *immr == 0 { x } else { bin(">>", x, Expr::Const((*immr).into())) })
                } else {
                    let up = u32::from(w) - immr;
                    (up, imms + 1, bin("<<", a, Expr::Const(up.into())))
                };
                let mask = (((1u128 << bits) - 1) << at) as i64;
                let keep = bin("&", Expr::Use(d, 0), Expr::Const(!mask));
                vec![(assign(d, w, bin("|", keep, bin("&", field, Expr::Const(mask)))), false)]
            }
            _ => generic(),
        },
        // `ror` by a constant, and the middle of a register pair
        O::EXTR => match (dst(&ops[0]), src(&ops[1]), src(&ops[2]), &ops[3]) {
            (Some((d, w)), Some(a), Some(b), Operand::Immediate(n)) => {
                let low = if w == 32 { zx32(b.clone()) } else { b.clone() };
                let e = match *n {
                    0 => b,
                    n => bin("|", bin(">>", low, Expr::Const(n.into())), bin("<<", a, Expr::Const((u32::from(w) - n).into()))),
                };
                vec![(assign(d, w, e), false)]
            }
            _ => generic(),
        },
        O::CLZ => match (dst(&ops[0]), src(&ops[1])) {
            (Some((d, w)), Some(a)) => vec![(assign(d, w, un(if w == 32 { "__clz32" } else { "__clz64" }, a)), false)],
            _ => generic(),
        },
        O::REV | O::REV32 | O::REV16 => match (dst(&ops[0]), src(&ops[1])) {
            (Some((d, w)), Some(a)) if i.opcode == O::REV => vec![(assign(d, w, byte_swap(&a, i64::from(w) / 8)), false)],
            _ => generic(),
        },
        // 32 x 32 bit products of 64 bits, with an addend
        O::SMADDL | O::UMADDL | O::SMSUBL | O::UMSUBL => match (dst(&ops[0]), reg(&ops[1]), reg(&ops[2]), reg(&ops[3])) {
            (Some((d, w)), Some(a), Some(b), Some(c)) => {
                let x = |e| if matches!(i.opcode, O::SMADDL | O::SMSUBL) { sx32(e) } else { zx32(e) };
                let product = bin("*", x(a), x(b));
                let e = match (i.opcode, c) {
                    (O::SMADDL | O::UMADDL, Expr::Const(0)) => product,
                    (O::SMADDL | O::UMADDL, c) => bin("+", c, product),
                    (_, c) => bin("-", c, product),
                };
                vec![(assign(d, w, e), false)]
            }
            _ => generic(),
        },
        O::SMULH | O::UMULH => match (dst(&ops[0]), reg(&ops[1]), reg(&ops[2])) {
            (Some((d, w)), Some(a), Some(b)) => {
                vec![(assign(d, w, bin(if i.opcode == O::SMULH { "mulh" } else { "umulh" }, a, b)), false)]
            }
            _ => generic(),
        },
        O::MADD | O::MSUB => match (dst(&ops[0]), src(&ops[1]), src(&ops[2]), src(&ops[3])) {
            (Some((d, w)), Some(a), Some(b), Some(c)) => {
                let product = bin("*", a, b);
                let e = match (i.opcode, c) {
                    (O::MADD, Expr::Const(0)) => product,
                    (O::MADD, c) => bin("+", c, product),
                    (_, c) => bin("-", c, product),
                };
                vec![(assign(d, w, e), false)]
            }
            _ => generic(),
        },
        O::SDIV | O::UDIV => match (dst(&ops[0]), src(&ops[1]), src(&ops[2])) {
            (Some((d, w)), Some(a), Some(b)) => {
                let (a, b) = match (w, i.opcode) {
                    (32, O::UDIV) => (zx32(a), zx32(b)),
                    (32, _) => (sx32(a), sx32(b)),
                    _ => (a, b),
                };
                vec![(assign(d, w, bin(if i.opcode == O::UDIV { "/u" } else { "/" }, a, b)), false)]
            }
            _ => generic(),
        },
        O::NEG => match (dst(&ops[0]), src(&ops[1])) {
            (Some((d, w)), Some(a)) => vec![(assign(d, w, Expr::Un("-", Box::new(a))), false)],
            _ => generic(),
        },

        // Loads and stores.
        O::LDR | O::LDRB | O::LDRH | O::LDRSB | O::LDRSH | O::LDRSW | O::LDUR | O::LDURB | O::LDURH | O::LDURSB | O::LDURSH | O::LDURSW => {
            match (dst(&ops[0]), access_size(i.opcode, &ops[0]), mem(&ops[1], ip)) {
                (Some((d, w)), Some(size), Some(m)) => {
                    let signed = matches!(i.opcode, O::LDRSB | O::LDRSH | O::LDRSW | O::LDURSB | O::LDURSH | O::LDURSW);
                    with_writeback(m, |addr| {
                        let load = Expr::Load(size, Box::new(addr));
                        // `ldrsb x0, [..]` sign-extends to 64 bits, `ldrsb w0, [..]` to 32 (then zero-extended)
                        vec![(assign(d, w, if signed { sign_extend(load, size * 8, 64) } else { load }), false)]
                    })
                }
                _ => generic(),
            }
        }
        O::STR | O::STRB | O::STRH | O::STUR | O::STURB | O::STURH => {
            match (reg(&ops[0]), access_size(i.opcode, &ops[0]), mem(&ops[1], ip)) {
                (Some(val), Some(size), Some(m)) => with_writeback(m, |addr| vec![(Kind::Store { size, addr, val }, false)]),
                _ => generic(),
            }
        }
        O::LDP | O::LDPSW | O::LDNP => match (dst(&ops[0]), dst(&ops[1]), access_size(i.opcode, &ops[0]), mem(&ops[2], ip)) {
            (Some((d1, w1)), Some((d2, w2)), Some(size), Some(m)) => with_writeback(m, |addr| {
                let second = offset(&addr, i64::from(size));
                vec![(assign(d1, w1, Expr::Load(size, Box::new(addr))), false), (assign(d2, w2, Expr::Load(size, Box::new(second))), false)]
            }),
            _ => generic(),
        },
        O::STP | O::STNP => match (reg(&ops[0]), reg(&ops[1]), access_size(i.opcode, &ops[0]), mem(&ops[2], ip)) {
            (Some(v1), Some(v2), Some(size), Some(m)) => with_writeback(m, |addr| {
                let second = offset(&addr, i64::from(size));
                vec![(Kind::Store { size, addr, val: v1 }, false), (Kind::Store { size, addr: second, val: v2 }, false)]
            }),
            _ => generic(),
        },
        _ => generic(),
    }
}

/// The low `bits` bits of `e` sign-extended to the register width `w`: `(e << 56) >> 56` for a byte in an x register.
pub(super) fn sign_extend(e: Expr, bits: u8, w: u8) -> Expr {
    if bits == 32 && w == 64 {
        return sx32(e);
    }
    let by = Expr::Const(i64::from(w - bits));
    bin(">>s", bin("<<", e, by.clone()), by)
}

/// Wraps an access in its base-register updates; `access` gets the address to use.
pub(super) fn with_writeback(m: Mem, access: impl FnOnce(Expr) -> Lifted) -> Lifted {
    let mut out = Vec::new();
    if let Some((v, e)) = m.pre {
        out.push((assign(v, 64, e), false));
    }
    out.extend(access(m.addr));
    if let Some((v, e)) = m.post {
        out.push((assign(v, 64, e), false));
    }
    out
}

/// An instruction without a model: its text, the registers it reads and the one it writes.
fn generic(i: &Instruction) -> Lifted {
    let name = format!("{:?}", i.opcode);
    // Stores, compares and prefetches read their first operand; everything else writes it.
    // An exclusive store (`stxr w3, x0, [x1]`) writes its status to the first operand.
    let exclusive_store = name.starts_with("STX") || name.starts_with("STLX");
    let writes_first =
        exclusive_store || !(name.starts_with("ST") || name.starts_with("PRF") || name.starts_with("CC") || name.starts_with("CM"));
    let mut uses = Vec::new();
    let mut defs = Vec::new();
    for (k, op) in i.operands.iter().enumerate() {
        let regs: Vec<(Var, bool)> = match *op {
            Operand::Register(_, 31) => Vec::new(),
            Operand::Register(_, n) | Operand::RegisterOrSP(_, n) | Operand::RegShift(_, _, _, n) => vec![(var(n), k == 0 && writes_first)],
            Operand::RegPreIndex(n, _, _) | Operand::RegPostIndex(n, _) => vec![(var(n), false)],
            // a floating-point or vector register in an instruction that stays text
            Operand::SIMDRegister(_, n) | Operand::SIMDRegisterElements(_, n, _) | Operand::SIMDRegisterElementsLane(_, n, _, _) => {
                vec![(float::FPBASE + n as u8, k == 0 && writes_first)]
            }
            Operand::RegRegOffset(n, m, ..) => vec![(var(n), false), (var(m), false)],
            _ => Vec::new(),
        };
        for (v, def) in regs {
            if def {
                defs.push((v, 0));
            } else {
                uses.push(Expr::Use(v, 0));
            }
        }
    }
    let sets_flags = name.ends_with('S') && !name.starts_with("LD") && !name.starts_with("ST") || name.starts_with("CC");
    vec![(Kind::Other { text: i.to_string(), uses, defs }, sets_flags)]
}

/// What an instruction does to the compare that is in force.
fn after(i: &Instruction, rest: &[(u64, Instruction)], state: Compared) -> Compared {
    use Opcode as O;
    let compares = matches!(i.operands[0], Operand::Register(_, 31));
    match i.opcode {
        O::SUBS => Compared::Both,
        O::ADDS if compares && matches!(src(&i.operands[2]), Some(Expr::Const(n)) if n != 0) => Compared::Both,
        O::ADDS => Compared::Zero,
        O::ANDS | O::BICS => Compared::Signed,
        O::CCMP | O::CCMN => match i.operands[2] {
            _ if matches!(lift(i, rest, 0, 0, state).as_slice(), [(Kind::Other { .. }, _)]) => Compared::Unknown,
            Operand::Immediate(n) => flags_as_values(n).map_or(Compared::Unknown, |f| f.2),
            _ => Compared::Unknown,
        },
        O::BL | O::BLR | O::BLRAA | O::BLRAAZ | O::BLRAB | O::BLRABZ => Compared::Unknown,
        O::FCMP | O::FCMPE => Compared::Float,
        O::FCCMP | O::FCCMPE if a64_fp::lift(i, rest, 0, state).is_some() => Compared::Float,
        O::ADCS | O::SBCS | O::FCCMP | O::FCCMPE | O::MSR | O::SVC => Compared::Unknown,
        _ => state,
    }
}

/// Whether the instruction writes the flags.
pub(super) fn sets_flags(i: &Instruction) -> bool {
    use Opcode as O;
    matches!(
        i.opcode,
        O::SUBS
            | O::ADDS
            | O::ANDS
            | O::BICS
            | O::CCMP
            | O::CCMN
            | O::ADCS
            | O::SBCS
            | O::MSR
            | O::SVC
            | O::BL
            | O::BLR
            | O::FCMP
            | O::FCMPE
            | O::FCCMP
            | O::FCCMPE
    )
}

/// What the flags are after a whole block.
fn after_block(insns: &[(u64, Instruction)], state: Compared) -> Compared {
    let out = insns.iter().enumerate().fold(state, |s, (k, (_, i))| after(i, &insns[k + 1..], s));
    // the values a conditional compare of floats leaves are made for the conditions read in its own block
    match insns.iter().rev().find(|(_, i)| sets_flags(i)) {
        Some((_, i)) if matches!(i.opcode, Opcode::FCCMP | Opcode::FCCMPE) => Compared::Unknown,
        _ => out,
    }
}

/// Builds the SSA form of an AArch64 function from its decoded blocks.
pub(crate) fn build(entry: u64, blocks: &Blocks, tables: &[Switch]) -> SsaFunction {
    let edges: HashMap<u64, Vec<u64>> =
        blocks.iter().map(|(s, (_, e))| (*s, e.iter().map(|e| e.to).filter(|t| blocks.contains_key(t)).collect())).collect();
    let states =
        if blocks.contains_key(&entry) { reaching::<1>(entry, &edges, |b, s| [after_block(&blocks[&b].0, s[0])]) } else { HashMap::new() };
    let mixed = a64_fp::mixed(blocks.values().flat_map(|(insns, _)| insns.iter().map(|(_, i)| i)));
    let mut items = Items::new();
    for (start, (insns, succs)) in blocks {
        let mut state = states.get(start).map_or(Compared::Unknown, |s| s[0]);
        let mut list = Vec::new();
        for (k, (ip, i)) in insns.iter().enumerate() {
            let rest = &insns[k + 1..];
            let kinds = lift(i, rest, mixed, *ip, state).into_iter().map(|(k, _)| k).collect();
            list.push(Item { address: *ip, next: ip + 4, kinds, under: None });
            state = after(i, rest, state);
        }
        items.insert(*start, (list, succs.clone()));
    }
    // the range check is on a `w` register more often than not: the index is its low half
    lower::apply_tables(&mut items, &lower::lifted_tables(tables, |r| var(u16::from(r))), &ARGS, 32);
    float::float_returns(&mut items, 0, &float::rets(Isa::A64));
    float::float_call_results(&mut items, Isa::A64, 0);
    build_lifted(entry, lower::lower(items), 64, Isa::A64, &ARGS)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::EdgeKind;
    use yaxpeax_arch::{Decoder as _, U8Reader};
    use yaxpeax_arm::armv8::a64::InstDecoder;

    fn decode(words: &[u32], start: u64) -> Vec<(u64, Instruction)> {
        words
            .iter()
            .enumerate()
            .map(|(k, w)| {
                let bytes = w.to_le_bytes();
                let i = InstDecoder::default().decode(&mut U8Reader::new(&bytes)).unwrap();
                (start + 4 * k as u64, i)
            })
            .collect()
    }

    type Spec<'a> = (u64, &'a [u32], &'a [(u64, EdgeKind)]);

    fn blocks(list: &[Spec<'_>]) -> Blocks {
        list.iter().map(|(s, w, e)| (*s, (decode(w, *s), e.iter().map(|(to, kind)| Edge { to: *to, kind: *kind }).collect()))).collect()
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
            constant: &|_, _| None,
        };
        f.to_c(&o)
            .iter()
            .map(|l| "  ".repeat(l.indent as usize) + &l.tokens.iter().map(|t| t.t.as_str()).collect::<String>())
            .collect::<Vec<_>>()
            .join("\n")
    }

    #[test]
    fn arithmetic_and_compare() {
        // add x0, x0, x1 ; cmp x0, #0x10 ; b.lt +8 ; mov x0, #0x10 ; ret
        let b = blocks(&[
            (0x1000, &[0x8b01_0000, 0xf100_401f, 0x5400_004b], &[(0x100c, EdgeKind::False), (0x1010, EdgeKind::True)]),
            (0x100c, &[0xd280_0200], &[(0x1010, EdgeKind::Fall)]),
            (0x1010, &[0xd65f_03c0], &[]),
        ]);
        let f = build(0x1000, &b, &[]);
        let ssa: String = f.lines().iter().map(|l| l.1.clone()).collect::<Vec<_>>().join("\n");
        assert!(ssa.contains("x0_1 = x0 + x1") || ssa.contains("x0_1 = x0_0 + x1_0"), "{ssa}");
        assert!(ssa.contains("phi"), "the join at 0x1010 merges two values of x0:\n{ssa}");
        let c = c_text(&f, true);
        // `b.lt` skips the `mov`, so the `mov` runs when the sum is not below 0x10.
        assert!(c.contains("a1 + a2") && c.contains(">= 0x10) {"), "{c}");
        assert!(c.contains("return"), "{c}");
    }

    #[test]
    fn frame_calls_and_stack_slots() {
        // stp x29, x30, [sp, #-16]! ; mov x29, sp ; str x0, [sp, #8]... (as sub sp form) ;
        // bl +0x100 ; ldp x29, x30, [sp], #16 ; ret
        let b = blocks(&[(0x1000, &[0xa9bf_7bfd, 0x9100_03fd, 0x9400_0040, 0xa8c1_7bfd, 0xd65f_03c0], &[])]);
        let f = build(0x1000, &b, &[]);
        let ssa: String = f.lines().iter().map(|l| l.1.clone()).collect::<Vec<_>>().join("\n");
        assert!(ssa.contains("sp_1 = sp - 0x10") || ssa.contains("sp_1 = sp_0 - 0x10"), "{ssa}");
        assert!(ssa.contains("call sub_1108("), "{ssa}");
        let c = c_text(&f, true);
        assert!(c.contains("sub_1108("), "{c}");
        assert!(!c.contains("sp"), "stack bookkeeping disappears in C:\n{c}");
    }

    #[test]
    fn an_exclusive_store_writes_its_status_register() {
        // movz w3, #7 ; <store> w3, ..., [x1] ; mov w0, w3 ; ret: what is returned is the status, not the 7
        // stxr, stlxr, stxrb, stlxrh, stxp, stlxp
        for store in [0x8803_7c20u32, 0x8803_fc20, 0x0803_7c20, 0x4803_fc20, 0x8823_0820, 0x8823_8820] {
            let b = blocks(&[(0x1000, &[0x5280_00e3, store, 0x2a03_03e0, 0xd65f_03c0], &[])]);
            let c = c_text(&build(0x1000, &b, &[]), true);
            assert!(c.contains("xr") || c.contains("xp"), "{c}");
            assert!(!c.contains("return 7;"), "{store:08x}: {c}");
        }
    }

    #[test]
    fn a_zero_extended_operand_keeps_its_low_half() {
        // add x0, x0, w1, uxtw ; ret
        let b = blocks(&[(0x1000, &[0x8b21_4000, 0xd65f_03c0], &[])]);
        let c = c_text(&build(0x1000, &b, &[]), true);
        assert!(c.contains("uint32_t a2") && c.contains("a1 + "), "the 32-bit operand is zero-extended:\n{c}");
    }

    #[test]
    fn cbz_tbz_and_odd_instructions_do_not_panic() {
        // cbz x1, +8 ; tbnz w2, #3, +8 ; csel x0, x1, x2, eq (generic) ; ret
        let b = blocks(&[
            (0x2000, &[0xb400_0041], &[(0x2004, EdgeKind::False), (0x2008, EdgeKind::True)]),
            (0x2004, &[0x3718_0042], &[(0x2008, EdgeKind::False), (0x200c, EdgeKind::True)]),
            (0x2008, &[0x9a82_0020], &[(0x200c, EdgeKind::Fall)]),
            (0x200c, &[0xd65f_03c0], &[]),
        ]);
        let f = build(0x2000, &b, &[]);
        let c = c_text(&f, true);
        assert!(c.contains("== 0") || c.contains("!= 0"), "{c}");
        assert!(c.contains("& 8"), "tbnz tests bit 3:\n{c}");
        // Every 32-bit word decodes to something; none of it may panic the lifter.
        let mut seed = 0x9e37_79b9u32;
        for _ in 0..20_000 {
            seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            if let Ok(i) = InstDecoder::default().decode(&mut U8Reader::new(&seed.to_le_bytes())) {
                let _ = lift(&i, &[], 0, 0x4000, Compared::Both);
            }
        }
    }
}
