//! AArch64 scalar floating point (`s` and `d` registers). `sN` and `dN` are one variable, `f<N>`: a write of either
//! replaces the register.

use super::a64::{assign as int_assign, cond, condition, mem, reg, sets_flags, sx32, with_writeback, zx32};
use super::float::{self, Fp, FPBASE, FPSCR_A, FPSCR_B};
use super::lower::{choose, un, use_of, Compared, FLAG_A, FLAG_B};
use super::{Expr, Kind, Var};
use yaxpeax_arm::armv8::a64::{Instruction, Opcode, Operand, SIMDSizeCode, SizeCode};

/// A scalar register. A half is held as the `float` of the same value (see `is_half`).
pub(super) fn freg(op: &Operand) -> Option<(Var, Fp)> {
    match *op {
        Operand::SIMDRegister(SIMDSizeCode::S | SIMDSizeCode::H, n) => Some((FPBASE + n as u8, Fp::S)),
        Operand::SIMDRegister(SIMDSizeCode::D, n) => Some((FPBASE + n as u8, Fp::D)),
        _ => None,
    }
}

fn is_half(op: &Operand) -> bool {
    matches!(op, Operand::SIMDRegister(SIMDSizeCode::H, _))
}

/// A vector register used whole, with its lanes (`4s`).
fn lanes(op: &Operand) -> Option<(u16, &'static str)> {
    let Operand::SIMDRegisterElements(SIMDSizeCode::Q, n, element) = *op else { return None };
    let lanes = match element {
        SIMDSizeCode::B => "16b",
        SIMDSizeCode::H => "8h",
        SIMDSizeCode::S => "4s",
        SIMDSizeCode::D => "2d",
        SIMDSizeCode::Q => return None,
    };
    Some((n, lanes))
}

/// The registers (bit `n` for `vN`) the function uses both whole and as a scalar. The IR keeps one value for a
/// register and cannot say what a scalar read of a vector yields, so their vector instructions stay text.
pub(super) fn mixed<'a>(instructions: impl Iterator<Item = &'a Instruction>) -> u32 {
    let (mut whole, mut scalar) = (0u32, 0u32);
    for i in instructions {
        for op in &i.operands {
            match *op {
                Operand::SIMDRegister(SIMDSizeCode::Q, n) | Operand::SIMDRegisterElements(SIMDSizeCode::Q, n, _) => whole |= 1 << (n & 31),
                Operand::SIMDRegister(_, n) | Operand::SIMDRegisterElements(_, n, _) | Operand::SIMDRegisterElementsLane(_, n, _, _) => {
                    scalar |= 1 << (n & 31)
                }
                _ => {}
            }
        }
    }
    whole & scalar
}

/// Whether the instruction uses one of those registers whole.
pub(super) fn whole_mixed(i: &Instruction, mask: u32) -> bool {
    i.operands.iter().any(|op| {
        matches!(*op, Operand::SIMDRegister(SIMDSizeCode::Q, n) | Operand::SIMDRegisterElements(SIMDSizeCode::Q, n, _) if mask & (1 << (n & 31)) != 0)
    })
}

/// The lane-wise instructions on whole registers, and the constants that fill them.
fn vector(i: &Instruction) -> Option<Kind> {
    use Opcode as O;
    let ops = &i.operands;
    let (d, arr) = lanes(&ops[0])?;
    let d = FPBASE + d as u8;
    let op = |name: String| Some(float::op(&name, Fp::V)).filter(|o| *o != "f.?");
    let source = |k: usize| lanes(&ops[k]).map(|(n, _)| use_of(FPBASE + n as u8));
    let dup = |x: Expr| Some(assign(d, un(op(format!("vdup{arr}"))?, x)));
    match i.opcode {
        O::MOVI => match ops[1] {
            Operand::Immediate(n) => dup(Expr::Const(i64::from(n))),
            Operand::Imm64(n) => dup(Expr::Const(n as i64)),
            Operand::ImmShift(n, 0) => dup(Expr::Const(i64::from(n))),
            _ => None,
        },
        O::DUP => dup(reg(&ops[1])?),
        O::ORR if ops[1] == ops[2] => Some(assign(d, source(1)?)),
        O::ADD | O::SUB | O::MUL | O::AND | O::ORR | O::EOR | O::FADD | O::FSUB | O::FMUL | O::FDIV => {
            let name = match i.opcode {
                O::ADD => "vadd",
                O::SUB => "vsub",
                O::MUL => "vmul",
                O::AND => "vand",
                O::ORR => "vorr",
                O::EOR => "veor",
                O::FADD => "vfadd",
                O::FSUB => "vfsub",
                O::FMUL => "vfmul",
                _ => "vfdiv",
            };
            Some(assign(d, bin(op(format!("{name}{arr}"))?, source(1)?, source(2)?)))
        }
        _ => None,
    }
}

/// A register loaded or stored: a scalar, or a whole vector.
fn mreg(op: &Operand) -> Option<(Var, Fp)> {
    match *op {
        Operand::SIMDRegister(SIMDSizeCode::Q, n) => Some((FPBASE + n as u8, Fp::V)),
        _ => freg(op),
    }
}

/// `value`, rounded to half precision when `dest` is a half register. The sum, product, quotient or root of
/// two halves computed as `float` and then rounded is the half-precision result.
fn rounded(dest: &Operand, value: Expr) -> Expr {
    if is_half(dest) {
        un(float::op("half", Fp::S), value)
    } else {
        value
    }
}

fn assign(def: Var, expr: Expr) -> Kind {
    Kind::Assign { def, ver: 0, expr, width: 64 }
}

fn bin(op: &'static str, a: Expr, b: Expr) -> Expr {
    Expr::Bin(op, Box::new(a), Box::new(b))
}

/// The bits of a constant as the integer the IR keeps.
fn constant(value: f64, fp: Fp) -> Expr {
    let bits = match fp {
        Fp::S => i64::from((value as f32).to_bits()),
        Fp::D | Fp::V => value.to_bits() as i64,
    };
    un(float::op("from", fp), Expr::Const(bits))
}

/// A source: a register, or a constant.
fn source(op: &Operand, fp: Fp) -> Option<Expr> {
    match *op {
        Operand::ImmediateDouble(v) => Some(constant(v, fp)),
        Operand::Immediate(0) => Some(constant(0.0, fp)),
        _ => freg(op).map(|(v, _)| use_of(v)),
    }
}

fn width(s: SizeCode) -> u8 {
    match s {
        SizeCode::X => 64,
        SizeCode::W => 32,
    }
}

/// Two numbers that answer every condition read from these flags as `nzcv` does.
fn stand_in(nzcv: u32, rest: &[(u64, Instruction)]) -> Option<(f64, f64)> {
    let (n, z, c, v) = (nzcv & 8 != 0, nzcv & 4 != 0, nzcv & 2 != 0, nzcv & 1 != 0);
    let mut wanted = Vec::new();
    for (_, i) in rest {
        let read = match (i.opcode, &i.operands[3]) {
            (Opcode::Bcc(code), _) => cond(code),
            (_, &Operand::ConditionCode(code)) => cond(code),
            _ => None,
        };
        if let Some(cc) = read {
            let holds = match cc {
                "e" => z,
                "ne" => !z,
                "ae" => c,
                "b" => !c,
                "s" => n,
                "ns" => !n,
                "a" => c && !z,
                "be" => !c || z,
                "ge" => n == v,
                "l" => n != v,
                "g" => !z && n == v,
                "le" => z || n != v,
                _ => return None,
            };
            wanted.push((cc, holds));
        }
        if sets_flags(i) {
            break;
        }
    }
    // no reader in sight: nothing says which pair would do
    (!wanted.is_empty()).then_some(())?;
    [(0.0, 1.0), (0.0, 0.0), (1.0, 0.0)].into_iter().find(|(x, y): &(f64, f64)| {
        wanted.iter().all(|(cc, holds)| {
            let value = match *cc {
                "e" => x == y,
                "ne" => x != y,
                "b" | "l" | "s" => x < y,
                "ae" | "ge" | "ns" => x >= y,
                "g" | "a" => x > y,
                _ => x <= y,
            };
            value == *holds
        })
    })
}

/// What a floating-point instruction does: statements, each with whether it sets the flags. `None` for every other
/// instruction and for the forms that are not modelled (vectors, half precision, fused multiply-add).
pub(super) fn lift(i: &Instruction, rest: &[(u64, Instruction)], ip: u64, state: Compared) -> Option<Vec<(Kind, bool)>> {
    use Opcode as O;
    let ops = &i.operands;
    let plain = |k: Kind| Some(vec![(k, false)]);
    if let Some(kind) = vector(i) {
        return plain(kind);
    }
    match i.opcode {
        O::FADD | O::FSUB | O::FMUL | O::FDIV | O::FMAXNM | O::FMINNM | O::FNMUL => {
            let (d, fp) = freg(&ops[0])?;
            let name = match i.opcode {
                O::FADD => "add",
                O::FSUB => "sub",
                O::FMUL | O::FNMUL => "mul",
                O::FDIV => "div",
                O::FMAXNM => "max",
                _ => "min",
            };
            let value = bin(float::op(name, fp), source(&ops[1], fp)?, source(&ops[2], fp)?);
            let value = rounded(&ops[0], value);
            plain(assign(d, if i.opcode == O::FNMUL { un(float::op("neg", fp), value) } else { value }))
        }
        O::FNEG | O::FABS | O::FSQRT => {
            let (d, fp) = freg(&ops[0])?;
            let name = match i.opcode {
                O::FNEG => "neg",
                O::FABS => "abs",
                _ => "sqrt",
            };
            let value = un(float::op(name, fp), source(&ops[1], fp)?);
            plain(assign(d, if i.opcode == O::FSQRT { rounded(&ops[0], value) } else { value }))
        }
        O::FCVT => {
            let ((d, to), (s, from)) = (freg(&ops[0])?, freg(&ops[1])?);
            let value = match (is_half(&ops[0]), is_half(&ops[1])) {
                (true, false) => un(float::op("half", Fp::S), use_of(s)),
                (false, true) if to == Fp::S => use_of(s),
                _ => {
                    (to != from).then_some(())?;
                    un(float::op("cvt", to), use_of(s))
                }
            };
            plain(assign(d, value))
        }
        O::FMOV => match (freg(&ops[0]), &ops[1]) {
            // into a floating-point register: another one, a constant, or the bits of a core register
            (Some((d, fp)), Operand::Register(..)) => {
                let name = if is_half(&ops[0]) { "fromh" } else { "from" };
                plain(assign(d, un(float::op(name, fp), reg(&ops[1])?)))
            }
            (Some((d, fp)), op) => plain(assign(d, source(op, fp)?)),
            (None, _) => {
                let &Operand::Register(size, n) = &ops[0] else { return None };
                let (s, fp) = freg(&ops[1])?;
                (n != 31).then_some(())?;
                let name = if is_half(&ops[1]) { "toh" } else { "to" };
                plain(int_assign(super::a64::var(n), width(size), un(float::op(name, fp), use_of(s))))
            }
        },
        // `movi d0, #0`: the zero gcc writes into a scalar
        O::MOVI => {
            let (d, fp) = freg(&ops[0])?;
            matches!(ops[1], Operand::Immediate(0) | Operand::Imm64(0)).then_some(())?;
            plain(assign(d, constant(0.0, fp)))
        }
        O::SCVTF | O::UCVTF => {
            let (d, fp) = freg(&ops[0])?;
            let signed = i.opcode == O::SCVTF;
            // the integer is in a floating-point register: its bits
            if let Some((s, from)) = freg(&ops[1]) {
                (from == fp && ops[2] == Operand::Nothing).then_some(())?;
                let name = match (fp, signed) {
                    (Fp::S, true) => "i2f",
                    (Fp::S, false) => "u2f",
                    (Fp::D, true) => "l2f",
                    _ => "ul2f",
                };
                return plain(assign(d, un(float::op(name, fp), un(float::op("to", fp), use_of(s)))));
            }
            let &Operand::Register(size, _) = &ops[1] else { return None };
            let value = reg(&ops[1])?;
            let (name, value) = match (size, signed) {
                (SizeCode::W, true) => ("i2f", sx32(value)),
                (SizeCode::W, false) => ("u2f", zx32(value)),
                (SizeCode::X, true) => ("l2f", value),
                (SizeCode::X, false) => ("ul2f", value),
            };
            plain(assign(d, rounded(&ops[0], un(float::op(name, fp), value))))
        }
        O::FCVTZS | O::FCVTZU => {
            // into a floating-point register: it then holds the bits of the integer
            if let Some((d, to)) = freg(&ops[0]) {
                let (s, fp) = freg(&ops[1])?;
                (to == fp && ops[2] == Operand::Nothing).then_some(())?;
                let name = match (fp, i.opcode) {
                    (Fp::S, O::FCVTZS) => "f2i",
                    (Fp::S, _) => "f2u",
                    (Fp::D, O::FCVTZS) => "f2l",
                    _ => "f2ul",
                };
                return plain(assign(d, un(float::op("from", fp), un(float::op(name, fp), use_of(s)))));
            }
            let &Operand::Register(size, n) = &ops[0] else { return None };
            let (s, fp) = freg(&ops[1])?;
            // the fixed-point forms have a third operand
            (n != 31 && ops[2] == Operand::Nothing).then_some(())?;
            let name = match (size, i.opcode) {
                (SizeCode::W, O::FCVTZS) => "f2i",
                (SizeCode::W, _) => "f2u",
                (SizeCode::X, O::FCVTZS) => "f2l",
                (SizeCode::X, _) => "f2ul",
            };
            plain(int_assign(super::a64::var(n), width(size), un(float::op(name, fp), use_of(s))))
        }
        O::FCMP | O::FCMPE => {
            let (a, fp) = freg(&ops[0])?;
            let b = source(&ops[1], fp)?;
            Some(vec![
                (assign(FPSCR_A, use_of(a)), false),
                (assign(FPSCR_B, b), false),
                (assign(FLAG_A, use_of(FPSCR_A)), false),
                (assign(FLAG_B, use_of(FPSCR_B)), true),
            ])
        }
        // `fccmp a, b, #nzcv, cond`: the compare when the condition holds, else two values for which the conditions
        // read afterwards come out as they would on the flags `nzcv`
        O::FCCMP | O::FCCMPE => {
            let (a, fp) = freg(&ops[0])?;
            let b = source(&ops[1], fp)?;
            let &Operand::Immediate(nzcv) = &ops[2] else { return None };
            let (x, y) = stand_in(nzcv, rest)?;
            let c = condition(&ops[3], state)?;
            Some(vec![
                (assign(FPSCR_A, choose(&c, use_of(a), constant(x, fp))), false),
                (assign(FPSCR_B, choose(&c, b, constant(y, fp))), false),
                (assign(FLAG_A, use_of(FPSCR_A)), false),
                (assign(FLAG_B, use_of(FPSCR_B)), true),
            ])
        }
        // `fmadd d, n, m, a` is `a + n * m`; `msub` negates the product, `fnm…` the addend too
        O::FMADD | O::FMSUB | O::FNMADD | O::FNMSUB => {
            (!is_half(&ops[0])).then_some(())?;
            let (d, fp) = freg(&ops[0])?;
            let (n, m, a) = (source(&ops[1], fp)?, source(&ops[2], fp)?, source(&ops[3], fp)?);
            let neg = |e: Expr| un(float::op("neg", fp), e);
            let n = if matches!(i.opcode, O::FMSUB | O::FNMADD) { neg(n) } else { n };
            let a = if matches!(i.opcode, O::FNMADD | O::FNMSUB) { neg(a) } else { a };
            plain(assign(d, float::fma(fp, n, m, a)))
        }
        O::FCSEL => {
            let (d, fp) = freg(&ops[0])?;
            let c = condition(&ops[3], state)?;
            plain(assign(d, choose(&c, source(&ops[1], fp)?, source(&ops[2], fp)?)))
        }
        O::LDR | O::LDUR => {
            let (d, fp) = mreg(&ops[0])?;
            let name = if is_half(&ops[0]) { "ldh" } else { "ld" };
            Some(with_writeback(mem(&ops[1], ip)?, |addr| vec![(assign(d, un(float::op(name, fp), addr)), false)]))
        }
        O::STR | O::STUR => {
            let (s, fp) = mreg(&ops[0])?;
            let (size, val) = if is_half(&ops[0]) { (2, un(float::op("toh", fp), use_of(s))) } else { (fp.bytes(), use_of(s)) };
            Some(with_writeback(mem(&ops[1], ip)?, |addr| vec![(Kind::Store { size, addr, val }, false)]))
        }
        O::LDP | O::STP => {
            let ((a, fp), (b, _)) = (mreg(&ops[0])?, mreg(&ops[1])?);
            let load = i.opcode == O::LDP;
            Some(with_writeback(mem(&ops[2], ip)?, |addr| {
                let second = super::a64::offset(&addr, i64::from(fp.bytes()));
                [(a, addr), (b, second)]
                    .map(|(v, at)| {
                        let kind = if load {
                            assign(v, un(float::op("ld", fp), at))
                        } else {
                            Kind::Store { size: fp.bytes(), addr: at, val: use_of(v) }
                        };
                        (kind, false)
                    })
                    .into()
            }))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::super::a64::{build, Blocks, ARGS};
    use yaxpeax_arch::{Decoder as _, U8Reader};
    use yaxpeax_arm::armv8::a64::InstDecoder;

    const RET: u32 = 0xd65f_03c0;

    /// The C text of one straight-line function.
    fn c_of(words: &[u32]) -> String {
        let insns = words
            .iter()
            .enumerate()
            .map(|(k, w)| (0x1000 + 4 * k as u64, InstDecoder::default().decode(&mut U8Reader::new(&w.to_le_bytes())).expect("decodes")))
            .collect();
        let f = build(0x1000, &Blocks::from([(0x1000, (insns, Vec::new()))]), &[]);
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

    #[test]
    fn arithmetic_compare_and_select() {
        // fadd d0, d0, d1; fmul d0, d0, d1
        let c = c_of(&[0x1e61_2800, 0x1e61_0800, RET]);
        assert!(c.contains("double f(double a1, double a2)") && c.contains("return (a1 + a2) * a2;"), "{c}");
        // fcmp d0, d1; fcsel d0, d0, d1, mi
        let c = c_of(&[0x1e61_2000, 0x1e61_4c00, RET]);
        assert!(c.contains("a1 < a2 ? a1 : a2"), "{c}");
        // fadd s0, s0, s1; fcvt d0, s0
        let c = c_of(&[0x1e21_2800, 0x1e22_c000, RET]);
        assert!(c.contains("double f(float a1, float a2)") && c.contains("(double)(a1 + a2)"), "{c}");
    }

    #[test]
    fn fused_multiply_add_and_conditional_compare() {
        // fmadd d0, d0, d1, d2; fmsub the same
        let c = c_of(&[0x1f41_0800, RET]);
        assert!(c.contains("return fma(a1, a2, a3);"), "{c}");
        let c = c_of(&[0x1f41_8800, RET]);
        assert!(c.contains("return fma(-a1, a2, a3);"), "{c}");
        // fcmp d0, d1; fccmp d0, d2, #0, mi; fcsel d0, d0, d1, mi: a1 < a2 && a1 < a3
        let c = c_of(&[0x1e61_2000, 0x1e62_4400, 0x1e61_4c00, RET]);
        assert!(!c.contains("__asm") && c.contains("a1 < a2 ?"), "{c}");
        // fccmp … #8, mi: a1 >= a2 || a1 < a3 (the flags given say "less")
        let c = c_of(&[0x1e61_2000, 0x1e62_4408, 0x1e61_4c00, RET]);
        assert!(!c.contains("__asm"), "{c}");
        eprintln!("{c}");
    }

    #[test]
    fn half_precision() {
        // fcvt h0, d0; fcvt d0, h0: a double rounded to half
        let c = c_of(&[0x1e63_c000, 0x1ee2_c000, RET]);
        assert!(c.contains("(_Float16)a1") && !c.contains("__asm"), "{c}");
        // ldr h0, [x0]; fadd h0, h0, h0; str h0, [x0]
        let c = c_of(&[0x7d40_0000, 0x1ee0_2800, 0x7d00_0000, RET]);
        assert!(c.contains("*(_Float16 *)") && c.contains("__to_h(") && !c.contains("__asm"), "{c}");
    }

    #[test]
    fn vectors() {
        // movi v0.2d, #0; stp q0, q0, [x0]; ret — zeroing memory: nothing is returned
        let c = c_of(&[0x6f00_e400, 0xad00_0000, RET]);
        assert!(c.contains("__dup_2d(0)") && c.contains("*(vec128 *)") && !c.contains("double") && c.starts_with("void "), "{c}");
        // ldr q1, [x1]; ldr q2, [x2]; add v0.4s, v1.4s, v2.4s; str q0, [x0]
        let c = c_of(&[0x3dc0_0021, 0x3dc0_0042, 0x4ea2_8420, 0x3d80_0000, RET]);
        assert!(c.contains("__add_4s(") && !c.contains("__asm") && c.contains("*(vec128 *)(a2)") && !c.contains("double"), "{c}");
        // the same register used as a scalar too: the vector instruction stays text
        let c = c_of(&[0x6f00_e400, 0x1e26_0000, RET]);
        assert!(c.contains("movi v0.2d") && c.contains("__asm"), "{c}");
    }

    #[test]
    fn a_call_takes_and_returns_doubles() {
        // fadd d0, d0, d0; bl +0x100; fmul d0, d0, d0; ret
        let c = c_of(&[0x1e60_2800, 0x9400_0040, 0x1e60_0800, RET]);
        assert!(c.contains("v1 = sub_1104(a1 + a1);") && c.contains("return v1 * v1;"), "{c}");
    }

    #[test]
    fn conversions_to_and_from_integers() {
        // fcvtzs w0, d0
        let c = c_of(&[0x1e78_0000, RET]);
        assert!(c.contains("(int)a1"), "{c}");
        // scvtf d0, x0 keeps all 64 bits; fcvtzs x0, d0
        let c = c_of(&[0x9e62_0000, RET]);
        assert!(c.contains("(double)(__int64)a1"), "{c}");
        let c = c_of(&[0x9e78_0000, RET]);
        assert!(c.contains("(__int64)a1"), "{c}");
        // fmov d1, #1.0; fadd d0, d0, d1
        let c = c_of(&[0x1e6e_1001, 0x1e61_2800, RET]);
        assert!(c.contains("a1 + "), "{c}");
    }
}
