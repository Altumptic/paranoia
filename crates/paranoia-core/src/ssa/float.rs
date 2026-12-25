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

use super::lower::{use_of, Items};
use super::{Expr, Isa, Kind, Var};
use std::collections::HashMap;

/// The first floating-point variable.
pub(crate) const FPBASE: Var = 64;
/// How many floating-point variables there are.
pub(crate) const FPVARS: usize = 50;

/// The two operands of the last floating-point compare (`vcmp`), which `vmrs APSR_nzcv, fpscr` copies to the integer flags.
pub(crate) const FPSCR_A: Var = FPBASE + 48;
pub(crate) const FPSCR_B: Var = FPBASE + 49;

/// Precision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Fp {
    S,
    D,
    /// A whole 128-bit vector register.
    V,
}

impl Fp {
    pub(crate) fn c_type(self) -> &'static str {
        match self {
            Fp::S => "float",
            Fp::D => "double",
            Fp::V => "vec128",
        }
    }
    pub(crate) fn bytes(self) -> u8 {
        match self {
            Fp::S => 4,
            Fp::D => 8,
            Fp::V => 16,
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
                $(($n, Fp::S) => concat!("f.", $n, ".s"), ($n, Fp::D) => concat!("f.", $n, ".d"), ($n, Fp::V) => concat!("f.", $n, ".v"),)+
                _ => "f.?",
            }
        };
    }
    table!(
        "add", "sub", "mul", "div", "min", "max", "neg", "abs", "sqrt", "ld", "i2f", "u2f", "f2i", "f2u", "from", "to", "lo", "hi", "cvt",
        "lo2", "sethi", "l2f", "ul2f", "f2l", "f2ul", "fma", "pair", "ldh", "half", "toh", "fromh", "vdup16b", "vdup8h", "vdup4s",
        "vdup2d", "vadd16b", "vadd8h", "vadd4s", "vadd2d", "vsub16b", "vsub8h", "vsub4s", "vsub2d", "vmul16b", "vmul8h", "vmul4s",
        "vand16b", "vorr16b", "veor16b", "vfadd4s", "vfadd2d", "vfsub4s", "vfsub2d", "vfmul4s", "vfmul2d", "vfdiv4s", "vfdiv2d"
    )
}

/// `a * b + c` rounded once. The IR's operators take two operands: the last two are a pair.
pub(super) fn fma(fp: Fp, a: Expr, b: Expr, c: Expr) -> Expr {
    Expr::Bin(op("fma", fp), Box::new(a), Box::new(Expr::Bin(op("pair", fp), Box::new(b), Box::new(c))))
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
            "v" => Fp::V,
            _ => return None,
        },
    ))
}

/// Whether the operator's name is that of a lane-wise vector operation (`vadd4s`).
pub(super) fn is_vector(name: &str) -> bool {
    name.starts_with('v')
}

/// The precision of an operator's result when it is a floating-point one: `None` for a floating-point
/// operator that yields an integer (a conversion to an integer, the bits of a value), and for any other operator.
pub(crate) fn result_of(op: &str) -> Option<Fp> {
    let (name, fp) = split(op)?;
    if is_vector(name) {
        return Some(fp);
    }
    matches!(
        name,
        "add"
            | "sub"
            | "mul"
            | "div"
            | "min"
            | "max"
            | "neg"
            | "abs"
            | "sqrt"
            | "ld"
            | "from"
            | "i2f"
            | "u2f"
            | "l2f"
            | "ul2f"
            | "cvt"
            | "lo2"
            | "sethi"
            | "fma"
            | "ldh"
            | "half"
            | "fromh"
    )
    .then_some(fp)
}

/// The precision of the floating-point operand of an operator (`None` for one that reads integers).
pub(crate) fn operand_of(op: &str) -> Option<Fp> {
    let (name, fp) = split(op)?;
    if is_vector(name) {
        // `dup` repeats a core register
        return (!name.starts_with("vdup")).then_some(Fp::V);
    }
    match name {
        "add" | "sub" | "mul" | "div" | "min" | "max" | "neg" | "abs" | "sqrt" | "f2i" | "f2u" | "f2l" | "f2ul" | "to" | "lo" | "hi"
        | "sethi" | "fma" | "pair" | "toh" => Some(fp),
        // `cvt.s`: a double converted to a float; `cvt.d`: a float converted to a double
        "cvt" => Some(if fp == Fp::S { Fp::D } else { Fp::S }),
        _ => None,
    }
}

/// Whether the expression is a vector by its own operator.
pub(super) fn is_wide(e: &Expr) -> bool {
    matches!(kind_of(e, &|_, _| None), Some(Fp::V))
}

/// The precision of an expression, given the precision of each value it reads.
pub(super) fn kind_of(e: &Expr, of: &dyn Fn(Var, u32) -> Option<Fp>) -> Option<Fp> {
    match e {
        Expr::Use(v, n) => of(*v, *n),
        Expr::Bin(op, ..) | Expr::Un(op, _) => result_of(op),
        Expr::Select(s) => kind_of(&s.then, of).or_else(|| kind_of(&s.otherwise, of)),
        _ => None,
    }
}

const S_NAMES: [&str; 32] = [
    "s0", "s1", "s2", "s3", "s4", "s5", "s6", "s7", "s8", "s9", "s10", "s11", "s12", "s13", "s14", "s15", "s16", "s17", "s18", "s19",
    "s20", "s21", "s22", "s23", "s24", "s25", "s26", "s27", "s28", "s29", "s30", "s31",
];
const D_NAMES: [&str; 16] = ["d0", "d1", "d2", "d3", "d4", "d5", "d6", "d7", "d8", "d9", "d10", "d11", "d12", "d13", "d14", "d15"];
const F_NAMES: [&str; 32] = [
    "f0", "f1", "f2", "f3", "f4", "f5", "f6", "f7", "f8", "f9", "f10", "f11", "f12", "f13", "f14", "f15", "f16", "f17", "f18", "f19",
    "f20", "f21", "f22", "f23", "f24", "f25", "f26", "f27", "f28", "f29", "f30", "f31",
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
        // d0–d7
        Isa::A64 => (0..8).map(|n| FPBASE + n).collect(),
        Isa::X86 => Vec::new(),
    }
}

/// The registers a call leaves unchanged: saving and restoring them is bookkeeping.
pub(crate) fn saved(isa: Isa) -> Vec<Var> {
    match isa {
        Isa::Arm => (16..32).map(arm_s).chain((8..16).map(arm_d)).collect(),
        Isa::RiscV => [8, 9].into_iter().chain(18..28).map(|n| FPBASE + n).collect(),
        Isa::Mips => (20..32).map(|n| FPBASE + n).collect(),
        Isa::Ppc => (14..32).map(|n| FPBASE + n).collect(),
        // d8–d15
        Isa::A64 => (8..16).map(|n| FPBASE + n).collect(),
        Isa::X86 => Vec::new(),
    }
}

/// A function returns in `d0` or `s0` instead of `r0` when what reaches a return last wrote a floating-point value
/// there: going back from the return through the blocks, the nearest write of `r0`, `s0` or `d0` (a call counts as
/// writing `r0`). Paths that disagree, or that write `r0`, keep the integer return.
pub(super) fn float_returns(items: &mut Items, int_ret: Var, fp_rets: &[Var]) {
    let mut preds: HashMap<u64, Vec<u64>> = HashMap::new();
    for (start, (_, succs)) in items.iter() {
        for e in succs {
            preds.entry(e.to).or_default().push(*start);
        }
    }
    let nearest = |items: &Items, from: u64, upto: Option<usize>| -> Vec<Var> {
        let mut found = Vec::new();
        let mut seen = vec![(from, false, false)];
        let mut work = vec![(from, upto, false, false)];
        while let Some((block, upto, mut read, mut read_vector)) = work.pop() {
            let list = &items[&block].0;
            let end = upto.unwrap_or(list.len());
            let write = list[..end].iter().rev().flat_map(|i| i.kinds.iter().rev()).find_map(|k| {
                let hit = match k {
                    // an integer the code went on to use is a step of the computation, not what the function returns
                    Kind::Assign { def, .. } if *def == int_ret && !read => Some(*def),
                    // nor is a vector that was stored or used: zeroing memory goes through `v0`
                    Kind::Assign { def, expr, .. } if fp_rets.contains(def) && !(read_vector && is_wide(expr)) => Some(*def),
                    Kind::Call { .. } => Some(int_ret),
                    _ => None,
                };
                if matches!(k, Kind::Assign { def, .. } if *def == int_ret) {
                    read = false;
                }
                read |= k.uses().iter().any(|(v, _)| *v == int_ret);
                read_vector |= k.uses().iter().any(|(v, _)| fp_rets.contains(v));
                hit
            });
            match write {
                Some(v) => found.push(v),
                None => {
                    for p in preds.get(&block).into_iter().flatten() {
                        if !seen.contains(&(*p, read, read_vector)) {
                            seen.push((*p, read, read_vector));
                            work.push((*p, None, read, read_vector));
                        }
                    }
                }
            }
        }
        found
    };
    let starts: Vec<u64> = items.keys().copied().collect();
    for start in starts {
        let Some(at) = items[&start]
            .0
            .iter()
            .position(|i| i.kinds.iter().any(|k| matches!(k, Kind::Return { val: Some(Expr::Use(r, _)) } if *r == int_ret)))
        else {
            continue;
        };
        let found = nearest(items, start, Some(at));
        let pick = found.first().copied().filter(|v| *v != int_ret && found.iter().all(|w| w == v));
        if let Some(v) = pick {
            for k in &mut items.get_mut(&start).expect("a block").0[at].kinds {
                if let Kind::Return { val } = k {
                    *val = Some(use_of(v));
                }
            }
        }
    }
}

/// How many floating-point variables an ISA has.
fn count(isa: Isa) -> u8 {
    if isa == Isa::Arm {
        48
    } else {
        32
    }
}

/// The floating-point registers a call destroys: all but the saved ones.
pub(crate) fn volatile(isa: Isa) -> Vec<Var> {
    let saved = saved(isa);
    (0..count(isa)).map(|n| FPBASE + n).filter(|v| !saved.contains(v)).collect()
}

/// The floating-point register a function returns in, of those that carry a result.
pub(crate) fn rets(isa: Isa) -> Vec<Var> {
    match isa {
        Isa::Arm => vec![arm_s(0), arm_d(0)],
        Isa::RiscV => vec![FPBASE + 10],
        Isa::Mips => vec![FPBASE],
        Isa::Ppc => vec![FPBASE + 1],
        Isa::A64 => vec![FPBASE],
        Isa::X86 => Vec::new(),
    }
}

/// A call returns a floating-point value when, of the registers it may return in, the code after it reads the
/// floating-point one first (the next call ends the search: its arguments read everything).
pub(super) fn float_call_results(items: &mut Items, isa: Isa, int_ret: Var) {
    let fp = rets(isa);
    for (list, _) in items.values_mut() {
        for at in 0..list.len() {
            let Some(k) = list[at].kinds.iter().position(|k| matches!(k, Kind::Call { ret: Some((r, _)), .. } if *r == int_ret)) else {
                continue;
            };
            let mut found = None;
            'scan: for item in &list[at + 1..] {
                for kind in &item.kinds {
                    if matches!(kind, Kind::Call { .. }) {
                        break 'scan;
                    }
                    let reads = kind.uses();
                    if reads.iter().any(|(v, _)| *v == int_ret) {
                        break 'scan;
                    }
                    if let Some((v, _)) = reads.iter().find(|(v, _)| fp.contains(v)) {
                        found = Some(*v);
                        break 'scan;
                    }
                    if matches!(kind, Kind::Assign { def, .. } if *def == int_ret || fp.contains(def)) {
                        break 'scan;
                    }
                }
            }
            if let (Some(v), Kind::Call { ret, clobbers, .. }) = (found, &mut list[at].kinds[k]) {
                clobbers.push((int_ret, 0));
                clobbers.retain(|c| c.0 != v);
                *ret = Some((v, 0));
            }
        }
    }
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
