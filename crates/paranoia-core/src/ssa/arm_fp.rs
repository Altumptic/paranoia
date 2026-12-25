//! VFP instructions of 32-bit ARM in the SSA IR: the scalar arithmetic, moves, loads and stores, conversions and
//! compares compilers emit. `arm.rs` decodes them as text (`vadd.f64 d0, d1, d2`); this reads that text. What
//! it does not model returns `None` and stays text.
//!
//! Single registers are `s0`–`s31` and doubles `d0`–`d15`, separate variables (see `float`). A single that holds an
//! integer (the operand of `vcvt.f64.s32`, the result of `vcvt.s32.f64`, what `vmov s0, r0` moves) is a
//! `f.from.s` / `f.to.s` of the integer, so the C reads `(double)(int)__to_s(s0)` unless a peephole removes the pair.

use super::float::{self, Fp};
use super::lower::{bin, use_of};
use super::{Expr, Kind, Var, RSP};

use crate::arm::Fp as Insn;

/// What an instruction does to the condition flags.
pub(super) enum Flow {
    Plain,
    /// `vcmp a, b`: the flags a following `vmrs APSR_nzcv, fpscr` copies.
    Compare,
    /// `vmrs APSR_nzcv, fpscr`: the integer flags become those of the last compare.
    CopiesFlags,
}

fn assign(def: Var, expr: Expr) -> Kind {
    super::lower::assign(def, 32, expr)
}

fn un(op: &'static str, e: Expr) -> Expr {
    Expr::Un(op, Box::new(e))
}

/// A VFP register operand: its variable and precision.
fn freg(t: &str) -> Option<(Var, Fp)> {
    let (kind, n) = t.split_at(1);
    let n: u8 = n.parse().ok()?;
    match kind {
        "s" if n < 32 => Some((float::arm_s(n), Fp::S)),
        "d" if n < 16 => Some((float::arm_d(n), Fp::D)),
        _ => None,
    }
}

/// A core register operand.
fn creg(t: &str) -> Option<Var> {
    let n: u8 = match t {
        "sp" => 13,
        "lr" => 14,
        "ip" => 12,
        _ => t.strip_prefix('r')?.parse().ok()?,
    };
    (n <= 14).then(|| super::arm::var(n))
}

/// The operands, split at the commas outside `[..]` and `{..}`.
fn split(operands: &str) -> Vec<&str> {
    let (mut out, mut depth, mut from) = (Vec::new(), 0i32, 0);
    for (i, c) in operands.char_indices() {
        match c {
            '[' | '{' => depth += 1,
            ']' | '}' => depth -= 1,
            ',' if depth == 0 => {
                out.push(operands[from..i].trim());
                from = i + 1;
            }
            _ => {}
        }
    }
    out.push(operands[from..].trim());
    out
}

/// `[r3, #8]`: the base register and the offset.
fn memory(t: &str) -> Option<(&str, i64)> {
    let inner = t.strip_prefix('[')?.strip_suffix(']')?;
    match inner.split_once(',') {
        Some((base, off)) => Some((base.trim(), off.trim().strip_prefix('#')?.parse().ok()?)),
        None => Some((inner.trim(), 0)),
    }
}

fn plus(e: Expr, off: i64) -> Expr {
    match off {
        0 => e,
        o if o < 0 => bin("-", e, Expr::Const(-o)),
        o => bin("+", e, Expr::Const(o)),
    }
}

/// `{d8-d15}`, `{s16}`: the registers in order.
fn list(t: &str) -> Option<Vec<(Var, Fp)>> {
    let inner = t.strip_prefix('{')?.strip_suffix('}')?;
    let (first, last) = inner.split_once('-').unwrap_or((inner, inner));
    let (kind, a) = first.split_at(1);
    let b = last.get(1..)?;
    let (a, b): (u8, u8) = (a.parse().ok()?, b.parse().ok()?);
    (a..=b).map(|n| freg(&format!("{kind}{n}"))).collect()
}

/// The bits of a constant as the integer the IR keeps.
fn bits(value: f64, fp: Fp) -> i64 {
    match fp {
        Fp::S => i64::from((value as f32).to_bits()),
        Fp::D | Fp::V => value.to_bits() as i64,
    }
}

/// Lifts a VFP instruction that runs unconditionally. `pc` is its `pc` (the address plus 8, or 4 in Thumb state).
pub(super) fn lift(f: &Insn, pc: u64, literal: &dyn Fn(u64) -> Option<u32>) -> Option<(Vec<Kind>, Flow)> {
    let ops = split(&f.operands);
    let (name, rest) = f.mnemonic.split_once('.').unwrap_or((&f.mnemonic, ""));
    let types: Vec<&str> = rest.split('.').collect();
    let plain = |k: Vec<Kind>| Some((k, Flow::Plain));
    match name {
        "vadd" | "vsub" | "vmul" | "vdiv" => {
            let [d, n, m] = ops[..] else { return None };
            let ((d, fp), (n, _), (m, _)) = (freg(d)?, freg(n)?, freg(m)?);
            let op = match name {
                "vadd" => "add",
                "vsub" => "sub",
                "vmul" => "mul",
                _ => "div",
            };
            plain(vec![assign(d, Expr::Bin(float::op(op, fp), Box::new(use_of(n)), Box::new(use_of(m))))])
        }
        "vmla" | "vmls" | "vnmla" | "vnmls" | "vnmul" => {
            let [d, n, m] = ops[..] else { return None };
            let ((d, fp), (n, _), (m, _)) = (freg(d)?, freg(n)?, freg(m)?);
            let product = Expr::Bin(float::op("mul", fp), Box::new(use_of(n)), Box::new(use_of(m)));
            let value = match name {
                "vmla" => Expr::Bin(float::op("add", fp), Box::new(use_of(d)), Box::new(product)),
                "vmls" => Expr::Bin(float::op("sub", fp), Box::new(use_of(d)), Box::new(product)),
                // -d - n * m, and -d + n * m
                "vnmla" => un(float::op("neg", fp), Expr::Bin(float::op("add", fp), Box::new(use_of(d)), Box::new(product))),
                "vnmls" => Expr::Bin(float::op("sub", fp), Box::new(product), Box::new(use_of(d))),
                _ => un(float::op("neg", fp), product),
            };
            plain(vec![assign(d, value)])
        }
        // fused: `d + n * m`; `vfms` negates `n`, `vfnma` both, `vfnms` the addend
        "vfma" | "vfms" | "vfnma" | "vfnms" => {
            let [d, n, m] = ops[..] else { return None };
            let ((d, fp), (n, _), (m, _)) = (freg(d)?, freg(n)?, freg(m)?);
            let neg = |e: Expr| un(float::op("neg", fp), e);
            let n = if matches!(name, "vfms" | "vfnma") { neg(use_of(n)) } else { use_of(n) };
            let a = if matches!(name, "vfnma" | "vfnms") { neg(use_of(d)) } else { use_of(d) };
            plain(vec![assign(d, float::fma(fp, n, use_of(m), a))])
        }
        "vabs" | "vneg" | "vsqrt" => {
            let [d, m] = ops[..] else { return None };
            let ((d, fp), (m, _)) = (freg(d)?, freg(m)?);
            let op = match name {
                "vabs" => "abs",
                "vneg" => "neg",
                _ => "sqrt",
            };
            plain(vec![assign(d, un(float::op(op, fp), use_of(m)))])
        }
        "vmov" => match ops[..] {
            // a register, or a constant
            [d, s] if types.len() == 1 && freg(d).is_some() && (freg(s).is_some() || s.starts_with('#')) => {
                let (d, fp) = freg(d)?;
                match s.strip_prefix('#') {
                    Some(c) => plain(vec![assign(d, un(float::op("from", fp), Expr::Const(bits(c.parse().ok()?, fp))))]),
                    None => plain(vec![assign(d, use_of(freg(s)?.0))]),
                }
            }
            // a core register into a single, and a single into a core register
            [d, s] if rest.is_empty() => match (freg(d), creg(s), creg(d), freg(s)) {
                (Some((d, Fp::S)), Some(r), _, _) => plain(vec![assign(d, un(float::op("from", Fp::S), use_of(r)))]),
                (_, _, Some(r), Some((s, Fp::S))) => plain(vec![assign(r, un(float::op("to", Fp::S), use_of(s)))]),
                _ => None,
            },
            _ => None,
        },
        "vldr" => {
            let [d, m] = ops[..] else { return None };
            let (d, fp) = freg(d)?;
            // a constant next to the code
            if let Some((off, size)) = f.literal {
                let at = (pc & !3).wrapping_add(off as u64);
                let word = literal(at)?;
                let value = if size == 8 { (i64::from(literal(at + 4)?) << 32) | i64::from(word) } else { i64::from(word) };
                return plain(vec![assign(d, un(float::op("from", fp), Expr::Const(value)))]);
            }
            let (base, off) = memory(m)?;
            let addr = plus(use_of(creg(base)?), off);
            plain(vec![assign(d, un(float::op("ld", fp), addr))])
        }
        "vstr" => {
            let [s, m] = ops[..] else { return None };
            let (s, fp) = freg(s)?;
            let (base, off) = memory(m)?;
            let addr = plus(use_of(creg(base)?), off);
            plain(vec![Kind::Store { size: fp.bytes(), addr, val: use_of(s) }])
        }
        "vpush" | "vpop" => {
            let regs = list(ops.first()?)?;
            let total: i64 = regs.iter().map(|(_, fp)| i64::from(fp.bytes())).sum();
            let mut at = 0;
            let slots: Vec<(i64, Var, Fp)> = regs
                .iter()
                .map(|(v, fp)| {
                    let slot = (at, *v, *fp);
                    at += i64::from(fp.bytes());
                    slot
                })
                .collect();
            let sp = || use_of(RSP);
            if name == "vpush" {
                let mut out = vec![assign(RSP, bin("-", sp(), Expr::Const(total)))];
                out.extend(slots.iter().map(|(off, v, fp)| Kind::Store { size: fp.bytes(), addr: plus(sp(), *off), val: use_of(*v) }));
                plain(out)
            } else {
                let mut out: Vec<Kind> = slots.iter().map(|(off, v, fp)| assign(*v, un(float::op("ld", *fp), plus(sp(), *off)))).collect();
                out.push(assign(RSP, bin("+", sp(), Expr::Const(total))));
                plain(out)
            }
        }
        "vcmp" | "vcmpe" => {
            let [a, b] = ops[..] else { return None };
            let (a, fp) = freg(a)?;
            let b = match b {
                "#0.0" => un(float::op("from", fp), Expr::Const(0)),
                b => use_of(freg(b)?.0),
            };
            Some((vec![assign(float::FPSCR_A, use_of(a)), assign(float::FPSCR_B, b)], Flow::Compare))
        }
        "vmrs" if f.sets_flags => Some((Vec::new(), Flow::CopiesFlags)),
        "vcvt" | "vcvtr" => {
            let [d, s] = ops[..] else { return None };
            let (d, ds) = (freg(d)?, freg(s)?);
            let (to, from) = (*types.first()?, *types.get(1)?);
            let value = match (to, from) {
                ("f32", "f64") => un(float::op("cvt", Fp::S), use_of(ds.0)),
                ("f64", "f32") => un(float::op("cvt", Fp::D), use_of(ds.0)),
                ("f32" | "f64", "s32" | "u32") => {
                    let fp = if to == "f32" { Fp::S } else { Fp::D };
                    let int = un(float::op("to", Fp::S), use_of(ds.0));
                    un(float::op(if from == "s32" { "i2f" } else { "u2f" }, fp), int)
                }
                ("s32" | "u32", "f32" | "f64") => {
                    let int = un(float::op(if to == "s32" { "f2i" } else { "f2u" }, ds.1), use_of(ds.0));
                    un(float::op("from", Fp::S), int)
                }
                _ => return None,
            };
            plain(vec![assign(d.0, value)])
        }
        _ => None,
    }
}
