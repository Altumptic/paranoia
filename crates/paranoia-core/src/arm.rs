//! 32-bit ARM instructions (ARM and Thumb-2): yaxpeax's decoder, and what it leaves out.
//!
//! In ARM state yaxpeax 0.5 does not decode the media instructions (`uxtb`, `ubfx`, `bfi`, `rev`, `sdiv`, …), and in
//! neither state the VFP ones. Compilers use both all the time, and a function would end at the first one, so they are
//! decoded here. Advanced SIMD (NEON) data processing in ARM state is recognised, not decoded: it is shown as `simd`
//! with its encoding.

use yaxpeax_arch::{Decoder as _, U8Reader};
use yaxpeax_arm::armv7::{ConditionCode, InstDecoder, Instruction, Opcode, Operand, Reg};

#[derive(Debug, Clone)]
pub enum Insn {
    /// An instruction of the core registers.
    Core(Instruction),
    Fp(Fp),
}

/// A floating-point or SIMD instruction: its text and the core registers it touches.
#[derive(Debug, Clone)]
pub struct Fp {
    pub condition: ConditionCode,
    pub mnemonic: String,
    pub operands: String,
    pub reads: Vec<u8>,
    pub writes: Vec<u8>,
    /// `vmrs APSR_nzcv, fpscr`: the flags are those of the last floating-point compare.
    pub sets_flags: bool,
    /// A constant next to the code: its distance from `pc` (rounded down to a word) and its size.
    pub literal: Option<(i64, u8)>,
}

impl std::fmt::Display for Insn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Insn::Core(i) => i.fmt(f),
            Insn::Fp(i) => i.fmt(f),
        }
    }
}

impl Insn {
    /// Gives an instruction in an `it` block its condition.
    pub fn set_condition(&mut self, c: ConditionCode) {
        match self {
            Insn::Core(i) => i.condition = c,
            Insn::Fp(i) => i.condition = c,
        }
    }

    /// The length in bytes.
    pub fn len(&self, thumb: bool) -> u64 {
        match self {
            Insn::Core(i) if thumb && !i.wide => 2,
            _ => 4,
        }
    }
}

/// The conditions of the instructions an `it` puts under one, in order.
pub fn it_conditions(i: &Instruction) -> Vec<ConditionCode> {
    let (Operand::Imm32(first), Operand::Imm32(mask)) = (&i.operands[0], &i.operands[1]) else { return Vec::new() };
    let mask = mask & 0xf;
    (0..4u32.saturating_sub(mask.trailing_zeros()))
        .map(|k| {
            // The first instruction runs on the condition; later ones on it or its inverse.
            let then = k == 0 || (mask >> (4 - k)) & 1 == first & 1;
            condition(if then { *first } else { first ^ 1 })
        })
        .collect()
}

impl std::fmt::Display for Fp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (base, ty) = self.mnemonic.split_once('.').unwrap_or((&self.mnemonic, ""));
        let dot = if ty.is_empty() { "" } else { "." };
        write!(f, "{base}{}{dot}{ty} {}", cond_suffix(self.condition), self.operands)
    }
}

fn cond_suffix(c: ConditionCode) -> String {
    if c == ConditionCode::AL {
        String::new()
    } else {
        format!("{c:?}").to_ascii_lowercase()
    }
}

/// The registers of Thumb `ldaex*` and `stlex*`, which yaxpeax names without operands.
fn acquire_release_operands(i: &mut Instruction, word: u32) {
    let reg = |at: u32| Operand::Reg(Reg::from_u8((word >> at) as u8 & 15));
    let base = Operand::RegDeref(Reg::from_u8((word >> 16) as u8 & 15));
    let (status, rt, rt2) = (reg(0), reg(12), reg(8));
    i.operands = match i.opcode {
        Opcode::LDAEX | Opcode::LDAEXB | Opcode::LDAEXH => [rt, base, Operand::Nothing, Operand::Nothing],
        Opcode::LDAEXD => [rt, rt2, base, Operand::Nothing],
        Opcode::STLEX | Opcode::STLEXB | Opcode::STLEXH => [status, rt, base, Operand::Nothing],
        Opcode::STLEXD => [status, rt, rt2, base],
        _ => return,
    };
}

/// Decodes one instruction; `bytes` holds all of it (little-endian).
pub fn decode(thumb: bool, bytes: &[u8]) -> Option<Insn> {
    let mut decoder = if thumb { InstDecoder::default_thumb() } else { InstDecoder::default() };
    // Reject UNPREDICTABLE encodings (e.g. ldrd with an odd/pc register pair) instead of decoding them; the decoder
    // panics on some of those.
    decoder.set_allow_nonconforming(false);
    if thumb {
        let wide = bytes.len() >= 4;
        let word = if wide {
            u32::from(u16::from_le_bytes([bytes[0], bytes[1]])) << 16 | u32::from(u16::from_le_bytes([bytes[2], bytes[3]]))
        } else {
            0
        };
        // The coprocessor space has the ARM encoding in Thumb, with the condition field 1110.
        if wide && word >> 28 == 0b1110 {
            if let Some(f) = vfp(word, ConditionCode::AL) {
                return Some(Insn::Fp(f));
            }
        }
        let mut i = decoder.decode(&mut U8Reader::new(bytes)).ok()?;
        // The width of a bit field, which yaxpeax gives as the field's top bit.
        if matches!(i.opcode, Opcode::BFI | Opcode::BFC) && wide {
            let lsb = ((word >> 10) & 0b11100) | ((word >> 6) & 0b11);
            i.operands[2] = Operand::Imm12(lsb as u16);
            i.operands[3] = Operand::Imm12(((word & 31) + 1).checked_sub(lsb)? as u16);
        }
        if wide {
            acquire_release_operands(&mut i, word);
        }
        return Some(Insn::Core(i));
    }
    let word = u32::from_le_bytes(bytes.get(..4)?.try_into().ok()?);
    let condition = condition(word >> 28);
    if word >> 28 != 15 {
        if let Some(f) = vfp(word, condition) {
            return Some(Insn::Fp(f));
        }
        if word & 0x0fff_ff00 == 0x0320_f000 {
            return Some(Insn::Core(Instruction { condition, ..plain(Opcode::NOP, [Operand::Nothing; 4]) }));
        }
        if (word >> 20) & 0xf9 == 0x10 && word & 0x90 == 0x80 {
            return Some(Insn::Core(Instruction { condition, ..halfword_multiply(word) }));
        }
        if (word >> 25) & 7 == 0b011 && word & 0x10 != 0 {
            return media(word, condition).map(Insn::Core);
        }
    } else if matches!((word >> 24) & 0xf, 2..=4) {
        return Some(Insn::Fp(simd(word)));
    }
    // `blx` to Thumb code: the target is a halfword address.
    if word >> 25 == 0b111_1101 {
        let off = ((word << 8) as i32 >> 7) | ((word >> 24) & 1) as i32;
        return Some(Insn::Core(plain(
            Opcode::BLX,
            [Operand::BranchThumbOffset(off), Operand::Nothing, Operand::Nothing, Operand::Nothing],
        )));
    }
    let mut i = decoder.decode(&mut U8Reader::new(&bytes[..4])).ok()?;
    // `mvn rd, #imm` comes with the register field that the encoding does not use.
    if i.opcode == Opcode::MVN && matches!(i.operands[2], Operand::Imm32(_)) {
        i.operands = [i.operands[0], i.operands[2], Operand::Nothing, Operand::Nothing];
    }
    Some(Insn::Core(i))
}

fn condition(n: u32) -> ConditionCode {
    use ConditionCode as C;
    [C::EQ, C::NE, C::HS, C::LO, C::MI, C::PL, C::VS, C::VC, C::HI, C::LS, C::GE, C::LT, C::GT, C::LE, C::AL][n.min(14) as usize]
}

fn plain(opcode: Opcode, operands: [Operand; 4]) -> Instruction {
    Instruction { opcode, operands, ..Instruction::default() }
}

/// The halfword multiplications of ARM state (ARM ARM, A5.2.7), where yaxpeax mixes up the halves and refuses a result in
/// a source register. The flags of the opcode say which half (`true`: the top one) of the first and second factor.
fn halfword_multiply(w: u32) -> Instruction {
    let reg = |lo: u32| Operand::Reg(Reg::from_u8(((w >> lo) & 15) as u8));
    let (first, second) = (w & 0x20 != 0, w & 0x40 != 0);
    let (d, n, m, a) = (reg(16), reg(0), reg(8), reg(12));
    match (w >> 21) & 3 {
        0 => plain(Opcode::SMLA(first, second), [d, n, m, a]),
        1 if first => plain(Opcode::SMULW(second), [d, n, m, Operand::Nothing]),
        1 => plain(Opcode::SMLAW(second), [d, n, m, a]),
        2 => plain(Opcode::SMLAL_halfword(first, second), [a, d, n, m]),
        _ => plain(Opcode::SMUL(first, second), [d, n, m, Operand::Nothing]),
    }
}

/// The media instructions of ARM state (ARM ARM, A5.4).
fn media(w: u32, condition: ConditionCode) -> Option<Instruction> {
    use Opcode as O;
    let field = |lo: u32| ((w >> lo) & 15) as u8;
    let reg = |lo: u32| Operand::Reg(Reg::from_u8(field(lo)));
    let none = Operand::Nothing;
    let (op1, op2) = ((w >> 20) & 31, (w >> 5) & 7);
    let rotate = (w >> 10) & 3;
    let ror = if rotate == 0 { none } else { Operand::Ror(8 * rotate as u8) };
    let lsb = (w >> 7) & 31;
    let msb = (w >> 16) & 31;
    let (opcode, operands) = match (op1 >> 3, op1 & 7, op2) {
        // parallel addition and subtraction
        (0, group @ (1..=3 | 5..=7), kind @ (0..=4 | 7)) => {
            let table = match group {
                1 => [O::SADD16, O::SASX, O::SSAX, O::SSUB16, O::SADD8, O::SSUB8],
                2 => [O::QADD16, O::QASX, O::QSAX, O::QSUB16, O::QADD8, O::QSUB8],
                3 => [O::SHADD16, O::SHASX, O::SHSAX, O::SHSUB16, O::SHADD8, O::SHSUB8],
                5 => [O::UADD16, O::UASX, O::USAX, O::USUB16, O::UADD8, O::USUB8],
                6 => [O::UQADD16, O::UQASX, O::UQSAX, O::UQSUB16, O::UQADD8, O::UQSUB8],
                _ => [O::UHADD16, O::UHASX, O::UHSAX, O::UHSUB16, O::UHADD8, O::UHSUB8],
            };
            (table[kind.min(5) as usize], [reg(12), reg(16), reg(0), none])
        }
        // sign and zero extension, with an addend unless its register is 15
        (1, op @ (0 | 2 | 3 | 4 | 6 | 7), 3) => {
            let (alone, added) = match op {
                0 => (O::SXTB16, O::SXTAB16),
                2 => (O::SXTB, O::SXTAB),
                3 => (O::SXTH, O::SXTAH),
                4 => (O::UXTB16, O::UXTAB16),
                6 => (O::UXTB, O::UXTAB),
                _ => (O::UXTH, O::UXTAH),
            };
            if field(16) == 15 {
                (alone, [reg(12), reg(0), ror, none])
            } else {
                (added, [reg(12), reg(16), reg(0), ror])
            }
        }
        (1, 3, 1) => (O::REV, [reg(12), reg(0), none, none]),
        (1, 3, 5) => (O::REV16, [reg(12), reg(0), none, none]),
        (1, 7, 1) => (O::RBIT, [reg(12), reg(0), none, none]),
        (1, 7, 5) => (O::REVSH, [reg(12), reg(0), none, none]),
        (1, 0, 5) => (O::SEL, [reg(12), reg(16), reg(0), none]),
        // (`pkhbt` and the saturations with a shift: only the forms without one, which is what an operand can say)
        (1, 0, 0) if lsb == 0 => (O::PKHBT, [reg(12), reg(16), reg(0), none]),
        (1, 2 | 3, 0) if lsb == 0 => (O::SSAT, [reg(12), Operand::Imm32(msb + 1), reg(0), none]),
        (1, 6 | 7, 0) if lsb == 0 => (O::USAT, [reg(12), Operand::Imm32(msb), reg(0), none]),
        // signed multiplications and division: the result is in bits 16–19
        (2, 1, 0) if field(12) == 15 => (O::SDIV, [reg(16), reg(0), reg(8), none]),
        (2, 3, 0) if field(12) == 15 => (O::UDIV, [reg(16), reg(0), reg(8), none]),
        (2, 5, 0) if field(12) == 15 => (O::SMMUL, [reg(16), reg(0), reg(8), none]),
        (2, 5, 0) => (O::SMMLA, [reg(16), reg(0), reg(8), reg(12)]),
        (2, 5, 1) if field(12) != 15 => (O::SMMLAR, [reg(16), reg(0), reg(8), reg(12)]),
        (2, 5, 6) => (O::SMMLS, [reg(16), reg(0), reg(8), reg(12)]),
        (2, 5, 7) => (O::SMMLSR, [reg(16), reg(0), reg(8), reg(12)]),
        (2, 0, 0) if field(12) == 15 => (O::SMUAD, [reg(16), reg(0), reg(8), none]),
        (2, 0, 0) => (O::SMLAD, [reg(16), reg(0), reg(8), reg(12)]),
        (2, 0, 2) if field(12) == 15 => (O::SMUSD, [reg(16), reg(0), reg(8), none]),
        (2, 0, 2) => (O::SMLSD, [reg(16), reg(0), reg(8), reg(12)]),
        (3, 0, 0) if field(12) == 15 => (O::USAD8, [reg(16), reg(0), reg(8), none]),
        (3, 0, 0) => (O::USADA8, [reg(16), reg(0), reg(8), reg(12)]),
        // bit fields: the lowest bit and the width
        (3, 2 | 3, 2 | 6) => (O::SBFX, [reg(12), reg(0), Operand::Imm12(lsb as u16), Operand::Imm12(msb as u16 + 1)]),
        (3, 6 | 7, 2 | 6) => (O::UBFX, [reg(12), reg(0), Operand::Imm12(lsb as u16), Operand::Imm12(msb as u16 + 1)]),
        (3, 4 | 5, 0 | 4) => {
            let width = Operand::Imm12((msb + 1).checked_sub(lsb)? as u16);
            let opcode = if field(0) == 15 { O::BFC } else { O::BFI };
            (opcode, [reg(12), reg(0), Operand::Imm12(lsb as u16), width])
        }
        (3, 7, 7) => (O::UDF, [Operand::Imm32((w >> 4) & 0xfff0 | w & 15), none, none, none]),
        _ => return None,
    };
    Some(Instruction { condition, ..plain(opcode, operands) })
}

const REGS: [&str; 16] = ["r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "sp", "lr", "pc"];

/// The VFP instructions (ARM ARM, A7.5 to A7.9): coprocessors 10 (single precision) and 11 (double precision).
fn vfp(w: u32, condition: ConditionCode) -> Option<Fp> {
    let top = (w >> 24) & 15;
    if !matches!(top, 0b1100..=0b1110) || (w >> 9) & 7 != 0b101 {
        return None;
    }
    let double = w & 0x100 != 0;
    let (vd, vn, vm, rt) = ((w >> 12) & 15, (w >> 16) & 15, w & 15, ((w >> 12) & 15) as u8);
    let (d, n, m) = ((w >> 22) & 1, (w >> 7) & 1, (w >> 5) & 1);
    let single = |v: u32, x: u32| format!("s{}", v << 1 | x);
    let pair = |v: u32, x: u32| format!("d{}", x << 4 | v);
    let reg = |v: u32, x: u32| if double { pair(v, x) } else { single(v, x) };
    let ty = if double { "f64" } else { "f32" };
    let made = |mnemonic: String, operands: String, reads: Vec<u8>, writes: Vec<u8>| {
        Some(Fp { condition, mnemonic, operands, reads, writes, sets_flags: false, literal: None })
    };
    let load = w & (1 << 20) != 0;
    if top != 0b1110 {
        let (p, u, wb) = (w & (1 << 24) != 0, w & (1 << 23) != 0, w & (1 << 21) != 0);
        let imm = w & 0xff;
        let base = vn as u8;
        if !p && !u && !wb {
            // two core registers to or from a double, or a pair of singles
            if d == 0 || w & 0xd0 != 0x10 {
                return None;
            }
            let fp = if double { pair(vm, m) } else { format!("{}, {}", single(vm, m), single(vm + (m & 1), m ^ 1)) };
            let (r1, r2) = (rt, vn as u8);
            let core = format!("{}, {}", REGS[usize::from(r1)], REGS[usize::from(r2)]);
            return if load {
                made("vmov".into(), format!("{core}, {fp}"), vec![], vec![r1, r2])
            } else {
                made("vmov".into(), format!("{fp}, {core}"), vec![r1, r2], vec![])
            };
        }
        if p && !wb {
            let off = 4 * imm as i64 * if u { 1 } else { -1 };
            let at = if off == 0 { String::new() } else { format!(", #{off}") };
            let m = if load { "vldr" } else { "vstr" };
            let mut f = made(m.into(), format!("{}, [{}{at}]", reg(vd, d), REGS[usize::from(base)]), vec![base], vec![])?;
            f.literal = (load && base == 15).then_some((off, if double { 8 } else { 4 }));
            return Some(f);
        }
        let count = if double { imm / 2 } else { imm };
        let first = if double { d << 4 | vd } else { vd << 1 | d };
        if count == 0 || first + count > 32 {
            return None;
        }
        let letter = if double { 'd' } else { 's' };
        let list = if count == 1 { format!("{{{letter}{first}}}") } else { format!("{{{letter}{first}-{letter}{}}}", first + count - 1) };
        let (m, text) = match (load, p, wb && base == 13) {
            (true, false, true) => ("vpop", list),
            (false, true, true) => ("vpush", list),
            _ => {
                let m = match (load, p) {
                    (true, true) => "vldmdb",
                    (true, false) => "vldmia",
                    (false, true) => "vstmdb",
                    _ => "vstmia",
                };
                (m, format!("{}{}, {list}", REGS[usize::from(base)], if wb { "!" } else { "" }))
            }
        };
        return made(m.into(), text, vec![base], if wb { vec![base] } else { vec![] });
    }
    if w & 0x10 != 0 {
        // one core register
        let core = REGS[usize::from(rt)];
        let kind = (w >> 21) & 7;
        return match (double, kind) {
            (false, 0) if load => made("vmov".into(), format!("{core}, {}", single(vn, n)), vec![], vec![rt]),
            (false, 0) => made("vmov".into(), format!("{}, {core}", single(vn, n)), vec![rt], vec![]),
            (false, 7) if load && rt == 15 => {
                let mut f = made("vmrs".into(), "APSR_nzcv, fpscr".into(), vec![], vec![])?;
                f.sets_flags = true;
                Some(f)
            }
            (false, 7) if load => made("vmrs".into(), format!("{core}, fpscr"), vec![], vec![rt]),
            (false, 7) => made("vmsr".into(), format!("fpscr, {core}"), vec![rt], vec![]),
            (true, 0 | 1) if w & 0x60 == 0 => {
                let lane = format!("{}[{kind}]", pair(vn, n));
                if load {
                    made("vmov.32".into(), format!("{core}, {lane}"), vec![], vec![rt])
                } else {
                    made("vmov.32".into(), format!("{lane}, {core}"), vec![rt], vec![])
                }
            }
            _ => None,
        };
    }
    let second = w & 0x40 != 0;
    let three = |name: &str| made(format!("{name}.{ty}"), format!("{}, {}, {}", reg(vd, d), reg(vn, n), reg(vm, m)), vec![], vec![]);
    let two = |name: String, to: String, from: String| made(name, format!("{to}, {from}"), vec![], vec![]);
    match ((w >> 20) & 0b1011, second) {
        (0b0000, false) => three("vmla"),
        (0b0000, true) => three("vmls"),
        (0b0001, false) => three("vnmls"),
        (0b0001, true) => three("vnmla"),
        (0b0010, false) => three("vmul"),
        (0b0010, true) => three("vnmul"),
        (0b0011, false) => three("vadd"),
        (0b0011, true) => three("vsub"),
        (0b1000, false) => three("vdiv"),
        (0b1001, false) => three("vfnms"),
        (0b1001, true) => three("vfnma"),
        (0b1010, false) => three("vfma"),
        (0b1010, true) => three("vfms"),
        (0b1011, false) => {
            // an 8-bit constant: sign, three bits of exponent, four of fraction
            let b = vn << 4 | vm;
            let exponent = ((b >> 4) & 3) as i32 + if b & 0x40 != 0 { -3 } else { 1 };
            let value = (1.0 + f64::from(b & 15) / 16.0) * 2f64.powi(exponent) * if b & 0x80 != 0 { -1.0 } else { 1.0 };
            two(format!("vmov.{ty}"), reg(vd, d), format!("#{value}"))
        }
        (0b1011, true) => {
            let high = n == 1;
            match vn {
                0 => two(format!("{}.{ty}", if high { "vabs" } else { "vmov" }), reg(vd, d), reg(vm, m)),
                1 => two(format!("{}.{ty}", if high { "vsqrt" } else { "vneg" }), reg(vd, d), reg(vm, m)),
                4 => two(format!("{}.{ty}", if high { "vcmpe" } else { "vcmp" }), reg(vd, d), reg(vm, m)),
                5 => two(format!("{}.{ty}", if high { "vcmpe" } else { "vcmp" }), reg(vd, d), "#0.0".into()),
                7 if high && double => two("vcvt.f32.f64".into(), single(vd, d), pair(vm, m)),
                7 if high => two("vcvt.f64.f32".into(), pair(vd, d), single(vm, m)),
                8 => two(format!("vcvt.{ty}.{}", if high { "s32" } else { "u32" }), reg(vd, d), single(vm, m)),
                12 | 13 => {
                    let to = if vn == 13 { "s32" } else { "u32" };
                    two(format!("{}.{to}.{ty}", if high { "vcvt" } else { "vcvtr" }), single(vd, d), reg(vm, m))
                }
                _ => None,
            }
        }
        _ => None,
    }
}

/// An Advanced SIMD instruction of ARM state, by its encoding. A structure load or store has a base register.
fn simd(w: u32) -> Fp {
    let mut f = Fp {
        condition: ConditionCode::AL,
        mnemonic: "simd".into(),
        operands: format!("{w:#010x}"),
        reads: Vec::new(),
        writes: Vec::new(),
        sets_flags: false,
        literal: None,
    };
    if (w >> 24) & 15 == 4 {
        let (rn, rm) = (((w >> 16) & 15) as u8, (w & 15) as u8);
        f.reads.push(rn);
        if rm < 13 {
            f.reads.push(rm);
        }
        if rm != 15 {
            f.writes.push(rn);
        }
    }
    f
}

#[cfg(test)]
mod tests {
    use super::*;

    fn arm(w: u32) -> String {
        match decode(false, &w.to_le_bytes()) {
            Some(Insn::Core(i)) => i.to_string(),
            Some(Insn::Fp(f)) => f.to_string(),
            None => "invalid".into(),
        }
    }

    #[test]
    fn media_instructions_match_objdump() {
        for (w, text) in [
            (0xe6bf_cf30, "rev ip, r0"),
            (0xe6ff_2072, "uxth r2, r2"),
            (0xe6a2_3073, "sxtab r3, r2, r3"),
            (0xe7e5_22d0, "ubfx r2, r0, 0x5, 0x6"),
            (0xe712_f110, "sdiv r2, r0, r1"),
            (0xe6ef_1071, "uxtb r1, r1"),
        ] {
            assert_eq!(arm(w), text, "{w:#x}");
        }
    }

    #[test]
    fn vfp_instructions_match_objdump() {
        for (w, text) in [
            (0xeeb7_7b08, "vmov.f64 d7, #1.5"),
            (0xeea0_7b01, "vfma.f64 d7, d0, d1"),
            (0xeeb0_0b47, "vmov.f64 d0, d7"),
            (0xed2d_8b02, "vpush {d8}"),
            (0xecbd_8b02, "vpop {d8}"),
            (0xed9f_7b03, "vldr d7, [pc, #12]"),
            (0xeef1_fa10, "vmrs APSR_nzcv, fpscr"),
            (0xee17_0a90, "vmov r0, s15"),
            (0xec41_0b17, "vmov d7, r0, r1"),
            (0x1eb8_0bc0, "vcvtne.f64.s32 d0, s0"),
        ] {
            assert_eq!(arm(w), text, "{w:#x}");
        }
    }

    #[test]
    fn every_word_decodes_or_not_without_a_panic() {
        let mut seed = 0x9e37_79b9u32;
        for _ in 0..200_000 {
            seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            let b = seed.to_le_bytes();
            for (thumb, bytes) in [(false, &b[..]), (true, &b[..]), (true, &b[..2])] {
                if thumb && (bytes.len() == 4) != matches!(b[1] >> 3, 0b11101..=0b11111) {
                    continue;
                }
                match decode(thumb, bytes) {
                    Some(Insn::Core(i)) => drop(i.to_string()),
                    Some(Insn::Fp(f)) => drop(f.to_string()),
                    None => {}
                }
            }
        }
    }
}
