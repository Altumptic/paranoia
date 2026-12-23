//! Floating-point values in the SSA IR.
//!
//! A floating-point register is an ordinary variable in the range `FPBASE..`: on 32-bit ARM `s0`–`s31` are
//! `FPBASE..FPBASE + 32` and `d0`–`d15` are `FPBASE + 32..` (they do not alias: a function that writes `d7`
//! and then reads `s15` is not modelled); the other ISAs use `f0`–`f31` for both precisions. The precision of a
//! value is part of the operation that produced it, so the C generator can type the variable.
//!
//! All operations are `Expr::Bin` / `Expr::Un` with an operator beginning `f.` and ending in the precision of
//! the result (or of the operand for a conversion to an integer): `f.add.d`, `f.neg.s`, `f.cvt.s`, `f.i2f.d`,
//! `f.ld.d` (a load). Nothing folds them: the integer passes see operators they do not know and leave them.

use super::{Expr, Isa, Var};

/// The first floating-point variable.
pub(crate) const FPBASE: Var = 64;
/// How many floating-point variables there are.
pub(crate) const FPVARS: usize = 48;

/// Precision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Fp {
    S,
    D,
}

impl Fp {
    pub(crate) fn c_type(self) -> &'static str {
        match self {
            Fp::S => "float",
            Fp::D => "double",
        }
    }
    pub(crate) fn bytes(self) -> u8 {
        match self {
            Fp::S => 4,
            Fp::D => 8,
        }
    }
    pub(crate) fn from_bytes(n: u8) -> Option<Fp> {
        match n {
            4 => Some(Fp::S),
            8 => Some(Fp::D),
            _ => None,
        }
    }
}

pub(crate) fn is_fp(v: Var) -> bool {
    v >= FPBASE
}

/// A 32-bit ARM single register `s<n>`, and double register `d<n>`.
pub(crate) fn arm_s(n: u8) -> Var {
    FPBASE + n
}
pub(crate) fn arm_d(n: u8) -> Var {
    FPBASE + 32 + n
}

/// The precision a 32-bit ARM floating-point variable has by its number.
pub(crate) fn arm_kind(v: Var) -> Option<Fp> {
    match v.checked_sub(FPBASE)? {
        0..=31 => Some(Fp::S),
        32..=47 => Some(Fp::D),
        _ => None,
    }
}

/// The operator `f.<name>.<s|d>`.
pub(crate) fn op(name: &str, fp: Fp) -> &'static str {
    macro_rules! table {
        ($($n:literal),+) => {
            match (name, fp) {
                $(($n, Fp::S) => concat!("f.", $n, ".s"), ($n, Fp::D) => concat!("f.", $n, ".d"),)+
                _ => "f.?",
            }
        };
    }
    table!("add", "sub", "mul", "div", "min", "max", "neg", "abs", "sqrt", "ld", "i2f", "u2f", "f2i", "f2u", "from", "to", "lo", "hi", "cvt")
}

/// Whether the operator is a floating-point one at all.
pub(crate) fn is_op(op: &str) -> bool {
    op.starts_with("f.")
}

fn split(op: &str) -> Option<(&str, Fp)> {
    let (name, p) = op.strip_prefix("f.")?.rsplit_once('.')?;
    Some((
        name,
        match p {
            "s" => Fp::S,
            "d" => Fp::D,
            _ => return None,
        },
    ))
}

/// The precision of an operator's result when it is a floating-point one: `None` for a floating-point
/// operator that yields an integer (a conversion to an integer, the bits of a value), and for any other operator.
pub(crate) fn result_of(op: &str) -> Option<Fp> {
    let (name, fp) = split(op)?;
    matches!(name, "add" | "sub" | "mul" | "div" | "min" | "max" | "neg" | "abs" | "sqrt" | "ld" | "from" | "i2f" | "u2f" | "cvt").then_some(fp)
}

/// The precision of the floating-point operand of an operator (`None` for one that reads integers).
pub(crate) fn operand_of(op: &str) -> Option<Fp> {
    let (name, fp) = split(op)?;
    match name {
        "add" | "sub" | "mul" | "div" | "min" | "max" | "neg" | "abs" | "sqrt" | "f2i" | "f2u" | "to" | "lo" | "hi" => Some(fp),
        // `cvt.s`: a double converted to a float; `cvt.d`: a float converted to a double
        "cvt" => Some(if fp == Fp::S { Fp::D } else { Fp::S }),
        _ => None,
    }
}

/// The precision of an expression, given the precision of each value it reads.
pub(crate) fn kind_of(e: &Expr, of: &dyn Fn(Var, u32) -> Option<Fp>) -> Option<Fp> {
    match e {
        Expr::Use(v, n) => of(*v, *n),
        Expr::Bin(op, ..) | Expr::Un(op, _) => result_of(op),
        _ => None,
    }
}

const S_NAMES: [&str; 32] = [
    "s0", "s1", "s2", "s3", "s4", "s5", "s6", "s7", "s8", "s9", "s10", "s11", "s12", "s13", "s14", "s15", "s16", "s17", "s18", "s19", "s20",
    "s21", "s22", "s23", "s24", "s25", "s26", "s27", "s28", "s29", "s30", "s31",
];
const D_NAMES: [&str; 16] = ["d0", "d1", "d2", "d3", "d4", "d5", "d6", "d7", "d8", "d9", "d10", "d11", "d12", "d13", "d14", "d15"];
const F_NAMES: [&str; 32] = [
    "f0", "f1", "f2", "f3", "f4", "f5", "f6", "f7", "f8", "f9", "f10", "f11", "f12", "f13", "f14", "f15", "f16", "f17", "f18", "f19", "f20",
    "f21", "f22", "f23", "f24", "f25", "f26", "f27", "f28", "f29", "f30", "f31",
];

/// The name of a floating-point variable.
pub(crate) fn name(isa: Isa, v: Var) -> &'static str {
    let n = usize::from(v - FPBASE);
    if isa == Isa::Arm {
        return if n < 32 { S_NAMES[n] } else { D_NAMES.get(n - 32).copied().unwrap_or("d?") };
    }
    F_NAMES.get(n).copied().unwrap_or("f?")
}

/// The registers that carry floating-point arguments, in the order the parameters are numbered. On ARM `s` and `d`
/// registers overlap (`d1` is `s2` and `s3`): they are ordered by the place they have in the register file.
pub(crate) fn args(isa: Isa) -> Vec<Var> {
    match isa {
        Isa::Arm => (0..8u8).flat_map(|n| [arm_s(2 * n), arm_d(n), arm_s(2 * n + 1)]).collect(),
        // fa0–fa7
        Isa::RiscV => (10..18).map(|n| FPBASE + n).collect(),
        // o32 passes the first two in f12 and f14; the 64-bit ABIs use f12 to f19
        Isa::Mips => (12..20).map(|n| FPBASE + n).collect(),
        Isa::Ppc => (1..14).map(|n| FPBASE + n).collect(),
        Isa::X86 | Isa::A64 => Vec::new(),
    }
}

/// The floating-point registers a call may read as arguments, in the order `args` has them.
pub(crate) fn call_args(isa: Isa) -> Vec<Var> {
    args(isa)
}

/// The registers a call leaves unchanged: saving and restoring them is bookkeeping.
pub(crate) fn saved(isa: Isa) -> Vec<Var> {
    match isa {
        Isa::Arm => (16..32).map(arm_s).chain((8..16).map(arm_d)).collect(),
        Isa::RiscV => [8, 9].into_iter().chain(18..28).map(|n| FPBASE + n).collect(),
        Isa::Mips => (20..32).map(|n| FPBASE + n).collect(),
        Isa::Ppc => (14..32).map(|n| FPBASE + n).collect(),
        Isa::X86 | Isa::A64 => Vec::new(),
    }
}

/// The register a function returns a floating-point value in, for each precision.
pub(crate) fn ret(isa: Isa, fp: Fp) -> Option<Var> {
    Some(match (isa, fp) {
        (Isa::Arm, Fp::S) => arm_s(0),
        (Isa::Arm, Fp::D) => arm_d(0),
        (Isa::RiscV, _) => FPBASE + 10,
        (Isa::Mips, _) => FPBASE,
        (Isa::Ppc, _) => FPBASE + 1,
        (Isa::X86 | Isa::A64, _) => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn operators_carry_their_precision() {
        assert_eq!(result_of(op("add", Fp::D)), Some(Fp::D));
        assert_eq!(result_of(op("neg", Fp::S)), Some(Fp::S));
        assert_eq!(result_of(op("f2i", Fp::D)), None);
        assert_eq!(operand_of(op("f2i", Fp::D)), Some(Fp::D));
        assert_eq!(result_of(op("cvt", Fp::S)), Some(Fp::S));
        assert_eq!(operand_of(op("cvt", Fp::S)), Some(Fp::D));
        assert!(!is_op("+"));
        assert_eq!(arm_kind(arm_d(3)), Some(Fp::D));
        assert_eq!(name(Isa::Arm, arm_s(15)), "s15");
    }
}
