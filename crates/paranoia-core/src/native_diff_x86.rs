//! Differential execution of x86-64 pseudocode against the processor itself.
//!
//! Random functions are assembled into a small static ELF, run natively (directly on x86-64 Linux, or in WSL on
//! Windows), and the same file is opened, analyzed and decompiled; the generated C text is executed by the
//! interpreter of `qemu_diff` and every result must agree. No emulator is involved: the reference is the CPU.
//!
//! The test runs only when `PARANOIA_X86_RUN` is set: the value is the command that runs a Linux program given its
//! path (`env` on Linux; `wsl -d kali --` on Windows, where the path is turned into `/mnt/d/...`).
//! `PARANOIA_X86_FUNCS` sets how many functions (default 120), `PARANOIA_X86_SEED` the seed,
//! `PARANOIA_X86_VIEW=ssa` checks the C·SSA view instead of the default C view, `PARANOIA_X86_FAMILY` picks the
//! instruction families to generate (see `FAMILIES`), `PARANOIA_X86_STRICT` fails on a function that cannot be compared.

use super::qemu_diff::{compile, run, Memory, Rng};
use iced_x86::code_asm::*;
use iced_x86::{Decoder, DecoderOptions, FlowControl};

const BASE: u64 = 0x40_0000;
/// The 64-byte buffer the functions read and write (`rdi`), in its own writable segment.
const BUF: u64 = 0x60_0000;
const SCRATCH: u64 = BUF + 0x800;
/// File offset (and `BASE` offset) of the print routine, the first function, and the room per function.
const PRINT: u64 = 0x1000;
const FUNCS: u64 = 0x2000;
const STRIDE: u64 = 0x800;
const DRIVER: u64 = 0x10_0000;

const R64: [AsmRegister64; 6] = [rax, rcx, rdx, rsi, r8, r10];
const R32: [AsmRegister32; 6] = [eax, ecx, edx, esi, r8d, r10d];
const R16: [AsmRegister16; 6] = [ax, cx, dx, si, r8w, r10w];
const R8: [AsmRegister8; 6] = [al, cl, dl, sil, r8b, r10b];

type R = Result<(), iced_x86::IcedError>;
/// A named instruction and the result expected of it (the tests of the C·SSA view).
#[cfg(test)]
type Case = (&'static str, Box<dyn Fn(&mut CodeAssembler) -> R>, u64);

/// Instruction families added to the generator beyond the original mix. Each can be measured on its own with
/// `PARANOIA_X86_FAMILY=<name>[,<name>]`; `base` alone is the original mix. The default is every family but `string`,
/// which C·SSA does not model (it stays an `__asm` block, so those functions are not comparable).
const FAMILIES: [(&str, u32); 6] = [("rotate", 1), ("narrow-shift", 2), ("carry", 4), ("narrow-arith", 8), ("bit", 16), ("string", 32)];

fn families() -> u32 {
    let Ok(v) = std::env::var("PARANOIA_X86_FAMILY") else {
        return FAMILIES.iter().filter(|f| f.0 != "string").fold(0, |m, f| m | f.1);
    };
    v.split(',')
        .filter(|n| *n != "base")
        .map(|n| FAMILIES.iter().find(|f| f.0 == n).unwrap_or_else(|| panic!("unknown PARANOIA_X86_FAMILY {n}")).1)
        .fold(0, |m, b| m | b)
}

struct Gen<'a> {
    rng: &'a mut Rng,
    in_loop: bool,
    /// The enabled families (bits of `FAMILIES`).
    fam: u32,
}

impl Gen<'_> {
    /// An instruction of one of the extra families; each call picks among the enabled ones.
    fn extra(&mut self, a: &mut CodeAssembler) -> R {
        let on: Vec<u32> = FAMILIES.iter().map(|f| f.1).filter(|b| self.fam & b != 0).collect();
        let (d, s, t) = (self.reg(), self.reg(), self.reg());
        let wide = self.rng.chance(55);
        let count = if wide { 1 + self.rng.below(63) as u32 } else { 1 + self.rng.below(31) as u32 };
        match on[self.rng.below(on.len())] {
            // rol / ror on 32 and 64 bits, by an immediate or by cl
            1 => {
                let by_cl = self.rng.chance(40);
                if by_cl {
                    a.mov(ecx, R32[s])?;
                }
                match (self.rng.below(2), wide, by_cl) {
                    (0, true, false) => a.rol(R64[d], count),
                    (1, true, false) => a.ror(R64[d], count),
                    (0, false, false) => a.rol(R32[d], count),
                    (1, false, false) => a.ror(R32[d], count),
                    (0, true, true) => a.rol(R64[d], cl),
                    (1, true, true) => a.ror(R64[d], cl),
                    (0, false, true) => a.rol(R32[d], cl),
                    (_, _, true) => a.ror(R32[d], cl),
                    _ => unreachable!(),
                }
            }
            // shifts and rotates of 8 and 16 bits
            2 => {
                let by_cl = self.rng.chance(40);
                if by_cl {
                    a.mov(ecx, R32[s])?;
                }
                let small = self.rng.chance(70);
                let n = 1 + self.rng.below(if small { 15 } else { 31 }) as u32;
                let w16 = self.rng.chance(50);
                match (self.rng.below(5), w16, by_cl) {
                    (0, true, false) => a.shl(R16[d], n),
                    (1, true, false) => a.shr(R16[d], n),
                    (2, true, false) => a.sar(R16[d], n),
                    (3, true, false) => a.rol(R16[d], n),
                    (_, true, false) => a.ror(R16[d], n),
                    (0, false, false) => a.shl(R8[d], n),
                    (1, false, false) => a.shr(R8[d], n),
                    (2, false, false) => a.sar(R8[d], n),
                    (3, false, false) => a.rol(R8[d], n),
                    (_, false, false) => a.ror(R8[d], n),
                    (0, true, true) => a.shl(R16[d], cl),
                    (1, true, true) => a.shr(R16[d], cl),
                    (2, true, true) => a.sar(R16[d], cl),
                    (3, true, true) => a.rol(R16[d], cl),
                    (_, true, true) => a.ror(R16[d], cl),
                    (0, false, true) => a.shl(R8[d], cl),
                    (1, false, true) => a.shr(R8[d], cl),
                    (2, false, true) => a.sar(R8[d], cl),
                    (3, false, true) => a.rol(R8[d], cl),
                    (_, false, true) => a.ror(R8[d], cl),
                }
            }
            // adc / sbb after something that sets the carry flag
            4 => {
                match self.rng.below(7) {
                    0 => {
                        if wide {
                            a.cmp(R64[s], R64[t])?
                        } else {
                            a.cmp(R32[s], R32[t])?
                        }
                    }
                    // (`sub` and `cmc` as the source of the carry are not generated: see docs/VERIFICATION.md)
                    1 => a.add(R64[s], R64[(t + usize::from(t == s)) % 6])?,
                    2 => a.add(R32[s], self.imm())?,
                    3 => a.stc()?,
                    4 => a.clc()?,
                    5 => a.bt(R32[s], count & 31)?,
                    _ => a.bt(R64[s], count)?,
                }
                let u = self.reg();
                match (self.rng.below(7), wide) {
                    (0, true) => a.adc(R64[d], R64[u]),
                    (1, true) => a.sbb(R64[d], R64[u]),
                    (2, true) => a.adc(R64[d], self.imm()),
                    (3, true) => a.sbb(R64[d], self.imm()),
                    (4, true) => a.sbb(R64[d], R64[d]),
                    (0, false) => a.adc(R32[d], R32[u]),
                    (1, false) => a.sbb(R32[d], R32[u]),
                    (2, false) => a.adc(R32[d], self.imm()),
                    (3, false) => a.sbb(R32[d], self.imm()),
                    (4, false) => a.sbb(R32[d], R32[d]),
                    (5, _) => a.adc(R8[d], R8[u]),
                    _ => a.sbb(R16[d], R16[u]),
                }
            }
            // arithmetic on 8 and 16 bits
            8 => {
                let w16 = self.rng.chance(50);
                let i8 = i32::from(self.imm() as i8);
                let i16 = i32::from(self.imm() as i16);
                match (self.rng.below(9), w16) {
                    (0, true) => a.add(R16[d], R16[s]),
                    (1, true) => a.sub(R16[d], R16[s]),
                    (2, true) => a.and(R16[d], R16[s]),
                    (3, true) => a.xor(R16[d], i16),
                    (4, true) => a.or(R16[d], R16[s]),
                    (5, true) => a.neg(R16[d]),
                    (6, true) => a.not(R16[d]),
                    (7, true) => a.inc(R16[d]),
                    (_, true) => a.imul_2(R16[d], R16[s]),
                    (0, false) => a.sub(R8[d], R8[s]),
                    (1, false) => a.and(R8[d], R8[s]),
                    (2, false) => a.or(R8[d], i8),
                    (3, false) => a.xor(R8[d], R8[s]),
                    (4, false) => a.add(R8[d], i8),
                    (5, false) => a.neg(R8[d]),
                    (6, false) => a.not(R8[d]),
                    (7, false) => a.inc(R8[d]),
                    (_, false) => a.dec(R8[d]),
                }
            }
            // byte swap, exchange, bit test and set
            // (`xchg`, and `setcc` / `cmovcc` / `jcc` after `bt`, are not generated: see docs/VERIFICATION.md)
            16 => match (self.rng.below(6), wide) {
                (0, true) => a.bswap(R64[d]),
                (0, false) => a.bswap(R32[d]),
                (1, true) => a.bts(R64[d], count),
                (1, false) => a.btr(R32[d], count),
                (2, true) => a.btc(R64[d], count),
                (2, false) => a.bts(R32[d], count),
                (3, true) => a.btr(R64[d], count),
                (3, false) => a.btc(R32[d], count),
                (_, true) => {
                    a.bt(R64[s], R64[t])?;
                    a.sbb(R64[d], R64[d])
                }
                (_, false) => {
                    a.bt(R32[s], R32[t])?;
                    a.adc(R32[d], R32[s])
                }
            },
            // string instructions on the buffer: rdi and rsi are saved around them
            _ => {
                let at = self.rng.below(2) as i32 * 8;
                let n = 1 + self.rng.below(2) as i32;
                a.push(rdi)?;
                a.push(rsi)?;
                a.lea(rdi, ptr(rdi + at))?;
                match self.rng.below(5) {
                    0 | 1 => {
                        a.mov(ecx, n * 4)?;
                        a.rep().stosb()
                    }
                    2 => {
                        a.mov(ecx, n)?;
                        a.rep().stosq()
                    }
                    3 => {
                        a.lea(rsi, ptr(rdi + 32))?;
                        a.mov(ecx, n * 4)?;
                        a.rep().movsb()
                    }
                    _ => {
                        a.lea(rsi, ptr(rdi + 32))?;
                        a.mov(ecx, n)?;
                        a.rep().movsq()
                    }
                }?;
                a.pop(rsi)?;
                a.pop(rdi)
            }
        }
    }

    fn reg(&mut self) -> usize {
        self.rng.below(R64.len())
    }

    fn imm(&mut self) -> i32 {
        let edge = [0, 1, 2, 3, 7, 8, 0x7f, 0x80, 0xff, 0x100, 0xffff, 0x7fff_ffff, i32::MIN, -1, -2, -128];
        if self.rng.chance(65) {
            edge[self.rng.below(edge.len())]
        } else {
            self.rng.next() as i32
        }
    }

    /// One straight-line instruction (or a short fixed sequence such as a division with its set-up).
    fn plain(&mut self, a: &mut CodeAssembler) -> R {
        if self.fam != 0 && self.rng.chance(30) {
            return self.extra(a);
        }
        let (d, s) = (self.reg(), self.reg());
        let wide = self.rng.chance(55);
        // `[rdi + off]`, aligned to the access size
        let slot = self.rng.below(7) as i32 * 8;
        match self.rng.below(100) {
            0..=5 => {
                if wide {
                    a.mov(R64[d], R64[s])
                } else {
                    a.mov(R32[d], R32[s])
                }
            }
            6..=9 => {
                if wide {
                    let v = if self.rng.chance(50) { self.rng.next() } else { i64::from(self.imm()) as u64 };
                    a.mov(R64[d], v)
                } else {
                    a.mov(R32[d], self.imm())
                }
            }
            10..=25 => {
                let op = self.rng.below(5);
                if self.rng.chance(60) {
                    match (op, wide) {
                        (0, true) => a.add(R64[d], R64[s]),
                        (1, true) => a.sub(R64[d], R64[s]),
                        (2, true) => a.and(R64[d], R64[s]),
                        (3, true) => a.or(R64[d], R64[s]),
                        (_, true) => a.xor(R64[d], R64[s]),
                        (0, false) => a.add(R32[d], R32[s]),
                        (1, false) => a.sub(R32[d], R32[s]),
                        (2, false) => a.and(R32[d], R32[s]),
                        (3, false) => a.or(R32[d], R32[s]),
                        (_, false) => a.xor(R32[d], R32[s]),
                    }
                } else {
                    let v = self.imm();
                    match (op, wide) {
                        (0, true) => a.add(R64[d], v),
                        (1, true) => a.sub(R64[d], v),
                        (2, true) => a.and(R64[d], v),
                        (3, true) => a.or(R64[d], v),
                        (_, true) => a.xor(R64[d], v),
                        (0, false) => a.add(R32[d], v),
                        (1, false) => a.sub(R32[d], v),
                        (2, false) => a.and(R32[d], v),
                        (3, false) => a.or(R32[d], v),
                        (_, false) => a.xor(R32[d], v),
                    }
                }
            }
            26..=35 => {
                let op = self.rng.below(3);
                let n = 1 + self.rng.below(if wide { 63 } else { 31 }) as u32;
                match (op, wide) {
                    (0, true) => a.shl(R64[d], n),
                    (1, true) => a.shr(R64[d], n),
                    (_, true) => a.sar(R64[d], n),
                    (0, false) => a.shl(R32[d], n),
                    (1, false) => a.shr(R32[d], n),
                    (_, false) => a.sar(R32[d], n),
                }
            }
            36..=40 => {
                a.mov(ecx, R32[s])?;
                match (self.rng.below(3), wide) {
                    (0, true) => a.shl(R64[d], cl),
                    (1, true) => a.shr(R64[d], cl),
                    (_, true) => a.sar(R64[d], cl),
                    (0, false) => a.shl(R32[d], cl),
                    (1, false) => a.shr(R32[d], cl),
                    (_, false) => a.sar(R32[d], cl),
                }
            }
            41..=45 => match (self.rng.below(2), wide) {
                (0, true) => a.imul_2(R64[d], R64[s]),
                (0, false) => a.imul_2(R32[d], R32[s]),
                (_, true) => a.imul_3(R64[d], R64[s], self.imm()),
                (_, false) => a.imul_3(R32[d], R32[s], self.imm()),
            },
            46..=50 => match (self.rng.below(4), wide) {
                (0, true) => a.neg(R64[d]),
                (1, true) => a.not(R64[d]),
                (2, true) => a.inc(R64[d]),
                (_, true) => a.dec(R64[d]),
                (0, false) => a.neg(R32[d]),
                (1, false) => a.not(R32[d]),
                (2, false) => a.inc(R32[d]),
                (_, false) => a.dec(R32[d]),
            },
            51..=56 => {
                let disp = if self.rng.chance(50) { self.rng.below(256) as i32 - 128 } else { 0 };
                let t = self.reg();
                let m = match self.rng.below(4) {
                    0 => R64[s] + R64[t] + disp,
                    1 => R64[s] + R64[t] * 2 + disp,
                    2 => R64[s] + R64[t] * 4 + disp,
                    _ => R64[s] + R64[t] * 8 + disp,
                };
                if wide {
                    a.lea(R64[d], ptr(m))
                } else {
                    a.lea(R32[d], ptr(m))
                }
            }
            // widening moves from a narrow register
            57..=63 => match self.rng.below(6) {
                0 => a.movzx(R32[d], R8[s]),
                1 => a.movzx(R32[d], R16[s]),
                2 => a.movsx(R32[d], R8[s]),
                3 => a.movsx(R32[d], R16[s]),
                4 => a.movsx(R64[d], R8[s]),
                _ => a.movsxd(R64[d], R32[s]),
            },
            // partial register writes keep the rest of the register
            64..=67 => match self.rng.below(3) {
                0 => a.mov(R8[d], R8[s]),
                1 => a.mov(R16[d], R16[s]),
                _ => a.add(R8[d], R8[s]),
            },
            // loads
            68..=76 => match self.rng.below(6) {
                0 => a.mov(R64[d], qword_ptr(rdi + slot)),
                1 => a.mov(R32[d], dword_ptr(rdi + slot)),
                2 => a.movzx(R32[d], word_ptr(rdi + slot)),
                3 => a.movzx(R32[d], byte_ptr(rdi + slot)),
                4 => a.movsx(R32[d], byte_ptr(rdi + slot)),
                _ => a.movsxd(R64[d], dword_ptr(rdi + slot)),
            },
            // stores
            77..=84 => match self.rng.below(4) {
                0 => a.mov(qword_ptr(rdi + slot), R64[s]),
                1 => a.mov(dword_ptr(rdi + slot), R32[s]),
                2 => a.mov(word_ptr(rdi + slot), R16[s]),
                _ => a.mov(byte_ptr(rdi + slot), R8[s]),
            },
            // division, with a divisor that cannot trap (positive, non-zero)
            85..=89 => {
                a.mov(ecx, R32[s])?;
                a.and(ecx, 0x7fff_ffff)?;
                a.or(ecx, 1)?;
                match (self.rng.below(2), wide) {
                    (0, true) => {
                        a.xor(edx, edx)?;
                        a.div(rcx)
                    }
                    (0, false) => {
                        a.xor(edx, edx)?;
                        a.div(ecx)
                    }
                    (_, true) => {
                        a.cqo()?;
                        a.idiv(rcx)
                    }
                    (_, false) => {
                        a.cdq()?;
                        a.idiv(ecx)
                    }
                }
            }
            // setcc / cmovcc after a compare
            _ => {
                let t = self.reg();
                if wide {
                    a.cmp(R64[s], R64[t])?;
                } else {
                    a.cmp(R32[s], R32[t])?;
                }
                if self.rng.chance(50) {
                    match self.rng.below(6) {
                        0 => a.sete(R8[d]),
                        1 => a.setne(R8[d]),
                        2 => a.setl(R8[d]),
                        3 => a.setg(R8[d]),
                        4 => a.setb(R8[d]),
                        _ => a.seta(R8[d]),
                    }
                } else {
                    let u = self.reg();
                    match (self.rng.below(6), wide) {
                        (0, true) => a.cmove(R64[d], R64[u]),
                        (1, true) => a.cmovne(R64[d], R64[u]),
                        (2, true) => a.cmovl(R64[d], R64[u]),
                        (3, true) => a.cmovge(R64[d], R64[u]),
                        (4, true) => a.cmovb(R64[d], R64[u]),
                        (_, true) => a.cmova(R64[d], R64[u]),
                        (0, false) => a.cmove(R32[d], R32[u]),
                        (1, false) => a.cmovne(R32[d], R32[u]),
                        (2, false) => a.cmovl(R32[d], R32[u]),
                        (3, false) => a.cmovge(R32[d], R32[u]),
                        (4, false) => a.cmovb(R32[d], R32[u]),
                        (_, false) => a.cmova(R32[d], R32[u]),
                    }
                }
            }
        }
    }

    /// Sets the flags, then jumps to `skip` on a random condition.
    fn branch(&mut self, a: &mut CodeAssembler, skip: CodeLabel) -> R {
        let (s, t) = (self.reg(), self.reg());
        let wide = self.rng.chance(55);
        let logical = match self.rng.below(5) {
            0 => {
                if wide {
                    a.cmp(R64[s], self.imm())?;
                } else {
                    a.cmp(R32[s], self.imm())?;
                }
                false
            }
            1 | 2 => {
                if wide {
                    a.cmp(R64[s], R64[t])?;
                } else {
                    a.cmp(R32[s], R32[t])?;
                }
                false
            }
            3 => {
                if wide {
                    a.test(R64[s], R64[t])?;
                } else {
                    a.test(R32[s], R32[t])?;
                }
                true
            }
            _ => {
                // flag-setting arithmetic read by the branch
                match (self.rng.below(3), wide) {
                    (0, true) => a.sub(R64[s], R64[t])?,
                    (1, true) => a.add(R64[s], R64[t])?,
                    (_, true) => a.and(R64[s], R64[t])?,
                    (0, false) => a.sub(R32[s], R32[t])?,
                    (1, false) => a.add(R32[s], R32[t])?,
                    (_, false) => a.and(R32[s], R32[t])?,
                }
                true
            }
        };
        // after arithmetic and `test` only the conditions that read the result itself
        match self.rng.below(if logical { 4 } else { 12 }) {
            0 => a.je(skip),
            1 => a.jne(skip),
            2 => a.js(skip),
            3 => a.jns(skip),
            4 => a.jl(skip),
            5 => a.jge(skip),
            6 => a.jle(skip),
            7 => a.jg(skip),
            8 => a.jb(skip),
            9 => a.jae(skip),
            10 => a.jbe(skip),
            _ => a.ja(skip),
        }
    }

    fn block(&mut self, a: &mut CodeAssembler, len: usize, depth: usize) -> R {
        for _ in 0..len {
            match if depth == 0 { 0 } else { self.rng.below(12) } {
                7 | 8 => {
                    let mut end = a.create_label();
                    self.branch(a, end)?;
                    let n = 1 + self.rng.below(4);
                    self.block(a, n, depth - 1)?;
                    a.set_label(&mut end)?;
                    // a label needs an instruction after it
                    self.plain(a)?;
                }
                9 => {
                    let (mut other, mut end) = (a.create_label(), a.create_label());
                    self.branch(a, other)?;
                    let n = 1 + self.rng.below(3);
                    self.block(a, n, depth - 1)?;
                    a.jmp(end)?;
                    a.set_label(&mut other)?;
                    let n = 1 + self.rng.below(3);
                    self.block(a, n, depth - 1)?;
                    a.set_label(&mut end)?;
                    self.plain(a)?;
                }
                10 if !self.in_loop => {
                    self.in_loop = true;
                    let mut top = a.create_label();
                    a.mov(r11d, 1 + self.rng.below(5) as i32)?;
                    a.set_label(&mut top)?;
                    let n = 1 + self.rng.below(3);
                    self.block(a, n, depth - 1)?;
                    a.dec(r11d)?;
                    a.jne(top)?;
                    self.in_loop = false;
                }
                _ => self.plain(a)?,
            }
        }
        Ok(())
    }

    /// `f(buf, x, y)`: rdi is the buffer and is never written.
    fn function(&mut self, at: u64) -> Result<Vec<u8>, iced_x86::IcedError> {
        let mut a = CodeAssembler::new(64)?;
        let framed = self.rng.chance(30);
        if framed {
            a.push(rbx)?;
            a.mov(rbx, rsi)?;
        }
        // every temporary is set before it is read
        a.mov(rax, rsi)?;
        a.mov(rcx, rdx)?;
        a.mov(r8d, self.imm())?;
        a.mov(r10, rdx)?;
        let n = 3 + self.rng.below(9);
        self.block(&mut a, n, 2)?;
        if framed {
            a.add(rax, rbx)?;
            a.pop(rbx)?;
        }
        // the result: a 64-bit register, or a 32-bit one
        let s = self.reg();
        if self.rng.chance(60) {
            a.mov(rax, R64[s])?;
        } else {
            a.mov(eax, R32[s])?;
        }
        a.ret()?;
        a.assemble(at)
    }
}

/// Prints `rax` as sixteen letters A-P (a nibble each) and a newline with the `write` system call.
fn print_routine() -> Result<Vec<u8>, iced_x86::IcedError> {
    let mut a = CodeAssembler::new(64)?;
    let mut top = a.create_label();
    a.mov(r8, SCRATCH)?;
    a.xor(ecx, ecx)?;
    a.set_label(&mut top)?;
    a.rol(rax, 4u32)?;
    a.mov(edx, eax)?;
    a.and(edx, 15)?;
    a.add(edx, 'A' as i32)?;
    a.mov(byte_ptr(r8 + rcx), dl)?;
    a.inc(ecx)?;
    a.cmp(ecx, 16)?;
    a.jne(top)?;
    a.mov(byte_ptr(r8 + 16), 10)?;
    a.mov(eax, 1)?;
    a.mov(edi, 1)?;
    a.mov(rsi, r8)?;
    a.mov(edx, 17)?;
    a.syscall()?;
    a.ret()?;
    a.assemble(BASE + PRINT)
}

/// A static ELF with the driver as its entry point.
fn build_image(funcs: &[Vec<u8>], cases: &[[u64; 3]]) -> Result<Vec<u8>, iced_x86::IcedError> {
    assert!(FUNCS + STRIDE * funcs.len() as u64 <= DRIVER);
    let mut d = CodeAssembler::new(64)?;
    for i in 0..funcs.len() as u64 {
        // clear the buffer
        d.mov(r9, BUF)?;
        for off in 0..8 {
            d.mov(qword_ptr(r9 + off * 8), 0)?;
        }
        for c in cases {
            d.mov(rdi, BUF)?;
            d.mov(rsi, c[0])?;
            d.mov(rdx, c[1])?;
            d.mov(rcx, c[2])?;
            d.call(BASE + FUNCS + STRIDE * i)?;
            d.call(BASE + PRINT)?;
        }
    }
    d.mov(eax, 60)?;
    d.xor(edi, edi)?;
    d.syscall()?;
    let driver = d.assemble(BASE + DRIVER)?;

    let mut img = vec![0xCCu8; DRIVER as usize + driver.len()];
    img[..0x1000].fill(0);
    let mut put = |at: u64, bytes: &[u8]| img[at as usize..at as usize + bytes.len()].copy_from_slice(bytes);
    put(PRINT, &print_routine()?);
    for (i, f) in funcs.iter().enumerate() {
        assert!((f.len() as u64) < STRIDE, "a generated function is too long");
        put(FUNCS + STRIDE * i as u64, f);
    }
    put(DRIVER, &driver);

    // ELF64 header and two program headers: code (read, execute) and the buffer (read, write, zero-filled)
    let size = DRIVER + driver.len() as u64;
    let mut h = Vec::new();
    h.extend_from_slice(b"\x7fELF\x02\x01\x01\0\0\0\0\0\0\0\0\0");
    h.extend_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    h.extend_from_slice(&62u16.to_le_bytes()); // x86-64
    h.extend_from_slice(&1u32.to_le_bytes());
    h.extend_from_slice(&(BASE + DRIVER).to_le_bytes());
    h.extend_from_slice(&64u64.to_le_bytes()); // program headers
    h.extend_from_slice(&0u64.to_le_bytes()); // no sections
    h.extend_from_slice(&0u32.to_le_bytes());
    for v in [64u16, 56, 2, 64, 0, 0] {
        h.extend_from_slice(&v.to_le_bytes());
    }
    for (flags, offset, va, filesz, memsz) in [(5u32, 0u64, BASE, size, size), (6, 0, BUF, 0, 0x1000)] {
        h.extend_from_slice(&1u32.to_le_bytes()); // PT_LOAD
        h.extend_from_slice(&flags.to_le_bytes());
        for v in [offset, va, va, filesz, memsz, 0x1000] {
            h.extend_from_slice(&v.to_le_bytes());
        }
    }
    img[..h.len()].copy_from_slice(&h);
    Ok(img)
}

/// Runs the image and returns what it printed.
fn run_native(command: &str, image: &[u8], outputs: usize) -> Result<Vec<u64>, String> {
    let mut parts = command.split_whitespace();
    let program = parts.next().ok_or("empty PARANOIA_X86_RUN")?;
    static COUNTER: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let file = std::env::temp_dir().join(format!(
        "paranoia-x86-{}-{}.elf",
        std::process::id(),
        COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    std::fs::write(&file, image).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o700)).map_err(|e| e.to_string())?;
    }
    let mut path = file.to_string_lossy().replace('\\', "/");
    if cfg!(windows) {
        // D:/x/y -> /mnt/d/x/y
        let (drive, rest) = path.split_at(1);
        path = format!("/mnt/{}{}", drive.to_lowercase(), &rest[1..]);
    }
    let out = std::process::Command::new(program).args(parts).arg(path).stdin(std::process::Stdio::null()).output();
    let _ = std::fs::remove_file(&file);
    let out = out.map_err(|e| format!("cannot start {program}: {e}"))?;
    let words: Vec<u64> = out
        .stdout
        .split(|b| *b == b'\n')
        .filter(|l| l.len() == 16)
        .map(|l| l.iter().fold(0u64, |a, b| a << 4 | u64::from(b.wrapping_sub(b'A'))))
        .collect();
    if !out.status.success() || words.len() != outputs {
        return Err(format!(
            "{} of {outputs} results, {}; {}",
            words.len(),
            out.status,
            String::from_utf8_lossy(&out.stderr).chars().take(500).collect::<String>()
        ));
    }
    Ok(words)
}

enum Outcome {
    Agree,
    Differ { detail: String, lines: Vec<String> },
    Skipped { why: String, lines: Vec<String> },
}

fn make_cases(rng: &mut Rng) -> Vec<[u64; 3]> {
    let edge = [
        0u64,
        1,
        2,
        7,
        0x7f,
        0x80,
        0xff,
        0xffff,
        0x7fff_ffff,
        0x8000_0000,
        0xffff_ffff,
        0x1_0000_0000,
        0x7fff_ffff_ffff_ffff,
        0x8000_0000_0000_0000,
        u64::MAX,
        0x1234_5678_9abc_def0,
    ];
    (0..10)
        .map(|k| {
            let pick = |rng: &mut Rng| if rng.chance(65) { edge[rng.below(edge.len())] } else { rng.next() };
            [if k == 0 { 0 } else { pick(rng) }, if k == 1 { 1 } else { pick(rng) }, pick(rng)]
        })
        .collect()
}

fn make_funcs(seed: u64, n: usize) -> (Vec<Vec<u8>>, Vec<[u64; 3]>) {
    let mut rng = Rng(seed);
    let funcs = (0..n)
        .map(|i| Gen { rng: &mut rng, in_loop: false, fam: families() }.function(BASE + FUNCS + STRIDE * i as u64).expect("assemble"))
        .collect();
    let cases = make_cases(&mut rng);
    (funcs, cases)
}

/// Runs every function on the processor and as the text of its pseudocode.
fn compare(command: &str, funcs: &[Vec<u8>], cases: &[[u64; 3]], ssa_view: bool) -> Vec<Outcome> {
    let mut out = Vec::new();
    for chunk in funcs.chunks(100) {
        // the functions of a later chunk move to the start of the table: relative branches inside them still hold
        let image = build_image(chunk, cases).expect("assemble");
        if let Ok(keep) = std::env::var("PARANOIA_X86_KEEP") {
            std::fs::write(keep, &image).unwrap();
        }
        let expect = run_native(command, &image, chunk.len() * cases.len()).expect("native run");
        let mut bin = crate::Binary::load("x86.elf", image).unwrap();
        bin.analyze();
        for fi in 0..chunk.len() {
            let addr = BASE + FUNCS + STRIDE * fi as u64;
            let pc = if ssa_view { bin.pseudocode_from_ssa(addr) } else { bin.pseudocode(addr) };
            let Some(pc) = pc.filter(|p| p.address == addr) else {
                out.push(Outcome::Skipped { why: "no pseudocode for the function".into(), lines: Vec::new() });
                continue;
            };
            let lines: Vec<String> = pc.lines.iter().map(|l| l.tokens.iter().map(|t| t.t.as_str()).collect()).collect();
            let prog = match compile(&lines) {
                Ok(p) => p,
                Err(why) => {
                    out.push(Outcome::Skipped { why, lines });
                    continue;
                }
            };
            let mut mem = Memory::new(BUF, 0x1000);
            let mut outcome = Outcome::Agree;
            for (ci, c) in cases.iter().enumerate() {
                let want = expect[fi * cases.len() + ci];
                let args = [BUF, c[0], c[1], c[2]];
                let got = match run(&prog, &args, &mut mem) {
                    // An `int` result says the upper half is zero (a 32-bit write) or the sign (a cast).
                    Ok(Some(v)) if prog.ret_w == 32 => {
                        let low = v.conv(32, true).v;
                        if want == low & 0xffff_ffff || want == low as u32 as i32 as u64 {
                            continue;
                        }
                        Some(low & 0xffff_ffff)
                    }
                    Ok(Some(v)) => Some(v.conv(64, true).v),
                    Ok(None) => None,
                    Err(e) => {
                        outcome = Outcome::Skipped { why: e, lines: lines.clone() };
                        break;
                    }
                };
                if got != Some(want) {
                    outcome =
                        Outcome::Differ { detail: format!("case {ci} {args:x?}: machine {want:#x}, C {got:x?}"), lines: lines.clone() };
                    break;
                }
            }
            out.push(outcome);
        }
    }
    out
}

fn listing(code: &[u8]) -> String {
    use iced_x86::{Formatter as _, IntelFormatter};
    let mut f = IntelFormatter::new();
    Decoder::with_ip(64, code, 0, DecoderOptions::NONE)
        .iter()
        .map(|i| {
            let mut s = String::new();
            f.format(&i, &mut s);
            format!("  {:4x}  {s}", i.ip())
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Replaces one instruction at a time by `nop`s while the function still fails in the way `still` describes.
fn shrink(command: &str, mut code: Vec<u8>, cases: &[[u64; 3]], ssa_view: bool, still: &dyn Fn(&Outcome) -> bool) -> Vec<u8> {
    for _ in 0..200 {
        let variants: Vec<Vec<u8>> = Decoder::with_ip(64, &code, 0, DecoderOptions::NONE)
            .iter()
            .filter(|i| {
                let keeps_shape = i.flow_control() != FlowControl::Next
                    || matches!(
                        i.mnemonic(),
                        iced_x86::Mnemonic::Nop | iced_x86::Mnemonic::Push | iced_x86::Mnemonic::Pop | iced_x86::Mnemonic::Cmp | iced_x86::Mnemonic::Test
                    )
                    // the loop counter, and the divisor's set-up (without it the program would trap)
                    || i.op0_register() == iced_x86::Register::R11D
                    || i.op0_register() == iced_x86::Register::ECX
                    || matches!(i.mnemonic(), iced_x86::Mnemonic::Cdq | iced_x86::Mnemonic::Cqo)
                    // the pointers of a string instruction
                    || (i.mnemonic() == iced_x86::Mnemonic::Lea
                        && matches!(i.op0_register(), iced_x86::Register::RDI | iced_x86::Register::RSI))
                    || (i.mnemonic() == iced_x86::Mnemonic::Xor && i.op0_register() == iced_x86::Register::EDX);
                !keeps_shape
            })
            .map(|i| {
                let mut v = code.clone();
                v[i.ip() as usize..i.next_ip() as usize].fill(0x90);
                v
            })
            .collect();
        let found = variants.chunks(100).find_map(|chunk| {
            let results = compare(command, chunk, cases, ssa_view);
            results.iter().position(still).map(|k| chunk[k].clone())
        });
        match found {
            Some(v) => code = v,
            None => break,
        }
    }
    code
}

#[test]
fn x86_the_image_is_a_loadable_elf() {
    let (funcs, cases) = make_funcs(1, 3);
    let mut bin = crate::Binary::load("x86.elf", build_image(&funcs, &cases).unwrap()).unwrap();
    bin.analyze();
    for i in 0..3 {
        let addr = BASE + FUNCS + STRIDE * i;
        assert_eq!(bin.pseudocode(addr).map(|p| p.address), Some(addr), "function {i} was not found");
    }
}

/// Every family the generator offers shows up in its functions (a family that never fires would measure nothing).
#[test]
fn x86_generator_emits_every_family() {
    use iced_x86::Mnemonic as M;
    let wanted: [(&str, &[M]); 6] = [
        ("rotate", &[M::Rol, M::Ror]),
        ("narrow-shift", &[M::Shl, M::Sar]),
        ("carry", &[M::Adc, M::Sbb, M::Stc, M::Clc]),
        ("narrow-arith", &[M::Neg, M::Not, M::Inc, M::Dec]),
        ("bit", &[M::Bswap, M::Bts, M::Btr, M::Btc, M::Bt]),
        ("string", &[M::Stosb, M::Stosq, M::Movsb, M::Movsq]),
    ];
    for (name, mnemonics) in wanted {
        let mut seen = std::collections::BTreeSet::new();
        let mut rng = Rng(77);
        let fam = FAMILIES.iter().find(|f| f.0 == name).expect("family").1;
        for i in 0..300 {
            let code = Gen { rng: &mut rng, in_loop: false, fam }.function(BASE + FUNCS + STRIDE * i).expect("assemble");
            for ins in Decoder::with_ip(64, &code, 0, DecoderOptions::NONE).iter() {
                seen.insert(ins.mnemonic());
            }
        }
        for m in mnemonics {
            assert!(seen.contains(m), "{name}: {m:?} is never generated");
        }
    }
    // the shifts and rotates of the narrow family are really of 8 and 16 bits
    let mut narrow = false;
    let mut rng = Rng(78);
    for i in 0..300 {
        let code = Gen { rng: &mut rng, in_loop: false, fam: 2 }.function(BASE + FUNCS + STRIDE * i).expect("assemble");
        for ins in Decoder::with_ip(64, &code, 0, DecoderOptions::NONE).iter() {
            narrow |=
                matches!(ins.mnemonic(), M::Rol | M::Ror) && ins.op_kind(0) == iced_x86::OpKind::Register && ins.op0_register().size() <= 2;
        }
    }
    assert!(narrow, "no rol / ror of 8 or 16 bits");
}

/// The C view of a short hand-written function.
fn c_text(write: impl Fn(&mut CodeAssembler) -> R) -> String {
    let mut a = CodeAssembler::new(64).unwrap();
    write(&mut a).unwrap();
    a.ret().unwrap();
    let image = build_image(&[a.assemble(BASE + FUNCS).unwrap()], &[[0; 3]]).unwrap();
    let mut bin = crate::Binary::load("x86.elf", image).unwrap();
    bin.analyze();
    let pc = bin.pseudocode(BASE + FUNCS).unwrap();
    pc.lines.iter().map(|l| l.tokens.iter().map(|t| t.t.as_str()).collect::<String>()).collect::<Vec<_>>().join(
        "
",
    )
}

/// Defects the comparison found in the C view; this runs everywhere, without executing anything.
#[test]
fn x86_c_view_keeps_signedness_division_and_zeroing() {
    // sign extension reads a signed value
    let s = c_text(|a| a.movsx(eax, byte_ptr(rdi + 16)));
    assert!(s.contains("*(int8_t *)"), "{s}");
    // a logical shift of a (signed) variable names the unsigned type
    let s = c_text(|a| {
        a.mov(rax, rsi)?;
        a.shr(rax, 5u32)
    });
    assert!(s.contains("(uint64_t)"), "{s}");
    // division by a register is C, not an `__asm` block
    let s = c_text(|a| {
        a.mov(rax, rsi)?;
        a.mov(rcx, rdx)?;
        a.xor(edx, edx)?;
        a.div(rcx)
    });
    assert!(!s.contains("__asm") && s.contains(" / (uint64_t)"), "{s}");
    let s = c_text(|a| {
        a.mov(eax, esi)?;
        a.mov(ecx, edx)?;
        a.cdq()?;
        a.idiv(ecx)
    });
    assert!(!s.contains("__asm") && s.contains(" / (int32_t)"), "{s}");
    // a 32-bit write zero-extends, so its negative constant is the unsigned value in a 64-bit use
    let s = c_text(|a| {
        a.mov(rax, rsi)?;
        a.mov(r8d, -1)?;
        a.or(rax, r8)
    });
    assert!(s.contains("0xffffffff") && !s.contains("-1"), "{s}");
    // `sub r, r` is zero and reads nothing
    let s = c_text(|a| {
        a.mov(rax, rsi)?;
        a.sub(ecx, ecx)?;
        a.add(rax, rcx)
    });
    assert!(!s.contains("-="), "{s}");
    // the sign of a compare is written out, not left as a flag
    let s = c_text(|a| {
        let mut end = a.create_label();
        a.mov(rax, rsi)?;
        a.cmp(rsi, rdx)?;
        a.js(end)?;
        a.mov(rax, rdx)?;
        a.set_label(&mut end)?;
        a.add(rax, rdi)
    });
    assert!(!s.contains("__flags") && s.contains("(int64_t)"), "{s}");
}

#[test]
fn x86_pseudocode_matches_the_processor() {
    let Ok(command) = std::env::var("PARANOIA_X86_RUN") else {
        eprintln!("skipped: PARANOIA_X86_RUN is not set");
        return;
    };
    let n: usize = std::env::var("PARANOIA_X86_FUNCS").ok().and_then(|v| v.parse().ok()).unwrap_or(120);
    let seed: u64 = std::env::var("PARANOIA_X86_SEED").ok().and_then(|v| v.parse().ok()).unwrap_or(0x51a7_c0de_9e37_79b9);
    let ssa_view = std::env::var("PARANOIA_X86_VIEW").is_ok_and(|v| v == "ssa");
    let (funcs, cases) = make_funcs(seed, n);
    let results = compare(&command, &funcs, &cases, ssa_view);
    let (mut ok, mut wrong, mut skipped) = (0usize, 0usize, 0usize);
    let mut reasons: std::collections::BTreeMap<String, (usize, usize)> = Default::default();
    for (i, outcome) in results.iter().enumerate() {
        match outcome {
            Outcome::Agree => ok += 1,
            Outcome::Skipped { why, .. } => {
                skipped += 1;
                let e = reasons.entry(why.chars().take(70).collect()).or_insert((0, i));
                e.0 += 1;
            }
            Outcome::Differ { .. } => {
                wrong += 1;
                reasons.entry("different result".into()).or_insert((0, i)).0 += 1;
            }
        }
    }
    eprintln!(
        "x86-64 {} vs the processor: {n} functions, {} cases each: {ok} agree, {wrong} differ, {skipped} not comparable",
        if ssa_view { "C·SSA" } else { "C" },
        cases.len()
    );
    for (why, (count, first)) in &reasons {
        eprintln!("  {count:5}  (first: function {first})  {why}");
    }
    // the first mismatch, or with `PARANOIA_X86_SHOW=<text>` the first function not comparable for such a reason,
    // reduced to the instructions that matter
    let wanted = std::env::var("PARANOIA_X86_SHOW").ok();
    let still = |o: &Outcome| match (&wanted, o) {
        (Some(w), Outcome::Skipped { why, .. }) => why.contains(w.as_str()),
        (None, Outcome::Differ { detail, .. }) => detail.contains("C Some"),
        _ => false,
    };
    if let Some(i) = results.iter().position(&still) {
        let small = shrink(&command, funcs[i].clone(), &cases, ssa_view, &still);
        let live: Vec<String> = listing(&small).lines().filter(|l| !l.ends_with("  nop")).map(String::from).collect();
        match compare(&command, &[small], &cases, ssa_view).pop() {
            Some(Outcome::Differ { detail, lines }) | Some(Outcome::Skipped { why: detail, lines }) => {
                eprintln!(
                    "--- function {i} of seed {seed}, reduced: {detail}
{}
{}",
                    live.join(
                        "
"
                    ),
                    lines.join(
                        "
"
                    )
                );
            }
            _ => {}
        }
    }
    assert_eq!(wrong, 0, "pseudocode and machine code disagree");
    if std::env::var("PARANOIA_X86_STRICT").is_ok() {
        assert_eq!(skipped, 0, "functions the interpreter could not run (see the reasons above)");
    }
}

/// The C·SSA text of a short hand-written function, run by the interpreter on the given `rsi`, `rdx`, `rcx`.
fn ssa_run(write: impl Fn(&mut CodeAssembler) -> R, input: [u64; 3]) -> (u64, String) {
    let mut a = CodeAssembler::new(64).unwrap();
    write(&mut a).unwrap();
    a.ret().unwrap();
    let image = build_image(&[a.assemble(BASE + FUNCS).unwrap()], &[[0; 3]]).unwrap();
    let mut bin = crate::Binary::load("x86.elf", image).unwrap();
    bin.analyze();
    let pc = bin.pseudocode_from_ssa(BASE + FUNCS).unwrap();
    let lines: Vec<String> = pc.lines.iter().map(|l| l.tokens.iter().map(|t| t.t.as_str()).collect()).collect();
    let text = lines.join("\n");
    let prog = compile(&lines).unwrap_or_else(|e| panic!("{e}\n{text}"));
    let mut mem = Memory::new(BUF, 0x1000);
    let got = run(&prog, &[BUF, input[0], input[1], input[2]], &mut mem).unwrap_or_else(|e| panic!("{e}\n{text}"));
    (got.expect("a result").conv(64, true).v, text)
}

/// Defects the comparison found in C·SSA; like the C view test this runs everywhere, executing only the text.
#[test]
fn x86_ssa_view_unsigned_32_bit_compare_and_sign_extended_shift() {
    // `cmp edx, 0x80000000` holds the sign-extended immediate: a literal `-0x80000000LL` in an unsigned 32-bit
    // comparison made it a signed 64-bit one that was never true
    let skip_add = |a: &mut CodeAssembler| {
        let mut end = a.create_label();
        a.mov(rax, rsi)?;
        a.cmp(edx, 0x8000_0000u32 as i32)?;
        a.jae(end)?;
        a.add(rax, 0x100)?;
        a.set_label(&mut end)?;
        a.add(rax, rdi)
    };
    for (x, want) in [(1u64, 5 + 0x100), (0x7fff_ffff, 5 + 0x100), (0x8000_0000, 5), (0xffff_ffff, 5), (0x1_0000_0001, 5 + 0x100)] {
        let (got, text) = ssa_run(skip_add, [5, x, 0]);
        assert_eq!(got, want + BUF, "edx {x:#x}\n{text}");
    }
    // the same immediate, read through the sign flag: bit 31 of the 32-bit difference
    let skip_if_not_negative = |a: &mut CodeAssembler| {
        let mut end = a.create_label();
        a.mov(rax, rsi)?;
        a.cmp(edx, 0x8000_0000u32 as i32)?;
        a.jns(end)?;
        a.add(rax, 0x100)?;
        a.set_label(&mut end)?;
        a.add(rax, rdi)
    };
    for (x, want) in
        [(1u64, 5 + 0x100), (0x4000_0000, 5 + 0x100), (0x7fff_ffff, 5 + 0x100), (0x8000_0000, 5), (0x9000_0000, 5), (0xffff_ffff, 5)]
    {
        let (got, text) = ssa_run(skip_if_not_negative, [5, x, 0]);
        assert_eq!(got, want + BUF, "edx {x:#x}\n{text}");
    }
    // a 64-bit compare with the same sign-extended immediate keeps its 64-bit difference
    let skip_if_not_negative_64 = |a: &mut CodeAssembler| {
        let mut end = a.create_label();
        a.mov(rax, rsi)?;
        a.cmp(rdx, 0x8000_0000u32 as i32)?;
        a.jns(end)?;
        a.add(rax, 0x100)?;
        a.set_label(&mut end)?;
        a.add(rax, rdi)
    };
    for (x, want) in
        [(1u64, 5), (0x7fff_ffff, 5), (0x1_0000_0000, 5), (u64::MAX, 5), (0xffff_ffff_8000_0000, 5), (0xffff_ffff_7fff_ffff, 5 + 0x100)]
    {
        let (got, text) = ssa_run(skip_if_not_negative_64, [5, x, 0]);
        assert_eq!(got, want + BUF, "rdx {x:#x}\n{text}");
    }
    // `movsxd` gives a 64-bit value: its shift is not a shift of an `int`
    let (got, text) = ssa_run(
        |a| {
            a.movsxd(rax, esi)?;
            a.shl(rax, 56u32)
        },
        [0x8000_0001, 0, 0],
    );
    assert_eq!(got, (0x8000_0001u32 as i32 as i64 as u64) << 56, "{text}");
    let (got, text) = ssa_run(
        |a| {
            a.movsxd(rax, esi)?;
            a.sar(rax, 20u32)
        },
        [0x8000_0001, 0, 0],
    );
    assert_eq!(got, (0x8000_0001u32 as i32 as i64 >> 20) as u64, "{text}");
    // and its arithmetic: `movsxd rdx, esi; sub rdx, imm` is a 64-bit subtraction
    let (got, text) = ssa_run(
        |a| {
            a.movsxd(rax, esi)?;
            a.sub(rax, 0x3402_3d7a)
        },
        [0x8000_0000, 0, 0],
    );
    assert_eq!(got, (i64::from(i32::MIN) - 0x3402_3d7a) as u64, "{text}");
}

/// 8- and 16-bit shifts and rotates: the count is reduced modulo 32, the rest of the register stays, and a constant
/// that is shifted is a 64-bit literal.
#[test]
fn x86_ssa_view_narrow_shifts_and_rotates() {
    // all of these are constants in the end: the shifted literal must be a `long long`
    let f = |a: &mut CodeAssembler| {
        a.mov(r8d, 0x1A59_9A56)?;
        a.movsx(r8d, r8w)?;
        a.mov(ecx, edx)?;
        a.sar(r8b, cl)?;
        a.mov(rax, r8)
    };
    for (count, want) in [(2u64, 0xffff_9a15u64), (12, 0xffff_9a00), (34, 0xffff_9a15)] {
        let (got, text) = ssa_run(f, [0, count, 0]);
        assert_eq!(got, want, "count {count}\n{text}");
    }
    // a value from outside: every operation on `al` / `ax` keeps the upper bits
    let input = 0x1234_5678_9abc_de93u64;
    let low = |v: u64, bits: u32| v & ((1u64 << bits) - 1);
    let merge = |v: u64, bits: u32, new: u64| (v & !((1u64 << bits) - 1)) | low(new, bits);
    for count in [1u64, 3, 7, 8, 9, 15, 16, 17, 31, 33] {
        let c = (count & 31) as u32;
        let cases: [Case; 8] = [
            ("shl al", Box::new(|a| a.shl(al, cl)), merge(input, 8, if c < 64 { input << c } else { 0 })),
            ("shr ax", Box::new(|a| a.shr(ax, cl)), merge(input, 16, low(input, 16) >> c)),
            ("sar al", Box::new(|a| a.sar(al, cl)), merge(input, 8, ((low(input, 8) as u8 as i8 as i64) >> c.min(63)) as u64)),
            ("sar ax", Box::new(|a| a.sar(ax, cl)), merge(input, 16, ((low(input, 16) as u16 as i16 as i64) >> c.min(63)) as u64)),
            ("rol al", Box::new(|a| a.rol(al, cl)), merge(input, 8, u64::from((low(input, 8) as u8).rotate_left(c % 8)))),
            ("ror al", Box::new(|a| a.ror(al, cl)), merge(input, 8, u64::from((low(input, 8) as u8).rotate_right(c % 8)))),
            ("rol ax", Box::new(|a| a.rol(ax, cl)), merge(input, 16, u64::from((low(input, 16) as u16).rotate_left(c % 16)))),
            ("ror ax", Box::new(|a| a.ror(ax, cl)), merge(input, 16, u64::from((low(input, 16) as u16).rotate_right(c % 16)))),
        ];
        for (name, op, want) in cases {
            let (got, text) = ssa_run(
                |a| {
                    a.mov(rax, rsi)?;
                    a.mov(ecx, edx)?;
                    op(a)
                },
                [input, count, 0],
            );
            assert_eq!(got, want, "{name} by {count}\n{text}");
        }
    }
}

/// `rol` / `ror`, `adc` / `sbb` (the carry from `cmp`, `stc`, `clc`, `add` and `bt`), `bswap`, `bts` / `btr` / `btc`.
#[test]
fn x86_ssa_view_rotates_carry_and_bit_instructions() {
    let x = 0x1234_5678_9abc_def1u64;
    let y = 0xfedc_ba98_7654_3210u64;
    for count in [0u64, 1, 4, 13, 31, 32, 33, 63, 64] {
        let (got, text) = ssa_run(|a| a.mov(rax, rsi).and_then(|_| a.rol(rax, cl)), [x, 0, count]);
        assert_eq!(got, x.rotate_left((count & 63) as u32), "rol rax, cl, {count}\n{text}");
        let (got, text) = ssa_run(|a| a.mov(rax, rsi).and_then(|_| a.ror(eax, cl)), [x, 0, count]);
        assert_eq!(got, u64::from((x as u32).rotate_right((count & 31) as u32)), "ror eax, cl, {count}\n{text}");
        let (got, text) = ssa_run(|a| a.mov(rax, rsi).and_then(|_| a.rol(eax, 7)), [x, 0, count]);
        assert_eq!(got, u64::from((x as u32).rotate_left(7)), "rol eax, 7\n{text}");
    }
    // the carry of `cmp` feeds `adc` and `sbb`; `sbb r, r` is the mask idiom
    for (p, q) in [(1u64, 2u64), (2, 1), (5, 5), (0, u64::MAX), (u64::MAX, 0), (0x8000_0000, 1), (1, 0x8000_0000)] {
        let (got, text) = ssa_run(
            |a| {
                a.mov(rax, rdx)?;
                a.cmp(rsi, rdx)?;
                a.adc(rax, 10)
            },
            [p, q, 0],
        );
        assert_eq!(got, q.wrapping_add(10).wrapping_add(u64::from(p < q)), "cmp/adc {p:#x} {q:#x}\n{text}");
        let (got, text) = ssa_run(
            |a| {
                a.cmp(esi, edx)?;
                a.sbb(eax, eax)
            },
            [p, q, 0],
        );
        assert_eq!(got, if (p as u32) < (q as u32) { 0xffff_ffff } else { 0 }, "cmp/sbb {p:#x} {q:#x}\n{text}");
        let (got, text) = ssa_run(
            |a| {
                a.mov(rax, rsi)?;
                a.add(rax, rdx)?;
                a.mov(rcx, 0u64)?;
                a.adc(rcx, 0)?;
                a.mov(rax, rcx)
            },
            [p, q, 0],
        );
        assert_eq!(got, u64::from(p.overflowing_add(q).1), "add/adc {p:#x} {q:#x}\n{text}");
    }
    let (got, text) = ssa_run(|a| a.stc().and_then(|_| a.mov(rax, 5u64)).and_then(|_| a.adc(rax, 1)), [0, 0, 0]);
    assert_eq!(got, 7, "stc/adc\n{text}");
    let (got, text) = ssa_run(|a| a.clc().and_then(|_| a.mov(rax, 5u64)).and_then(|_| a.sbb(rax, 1)), [0, 0, 0]);
    assert_eq!(got, 4, "clc/sbb\n{text}");
    for bit in [0u32, 5, 31, 32, 63] {
        let (got, text) = ssa_run(
            |a| {
                a.bt(rsi, bit)?;
                a.mov(rax, 0u64)?;
                a.adc(rax, rax)
            },
            [x, 0, 0],
        );
        assert_eq!(got, (x >> bit) & 1, "bt rsi, {bit}\n{text}");
    }
    let (got, text) = ssa_run(|a| a.mov(rax, rsi).and_then(|_| a.bswap(rax)), [x, 0, 0]);
    assert_eq!(got, x.swap_bytes(), "bswap rax\n{text}");
    let (got, text) = ssa_run(|a| a.mov(rax, rsi).and_then(|_| a.bswap(eax)), [x, 0, 0]);
    assert_eq!(got, u64::from((x as u32).swap_bytes()), "bswap eax\n{text}");
    let (got, text) =
        ssa_run(|a| a.mov(rax, rsi).and_then(|_| a.bts(rax, 63)).and_then(|_| a.btr(rax, 0)).and_then(|_| a.btc(rax, 4)), [x, 0, 0]);
    assert_eq!(got, ((x | 1 << 63) & !1) ^ 16, "bts/btr/btc\n{text}");
    // 8- and 16-bit arithmetic keeps the rest of the register
    let low = |v: u64, bits: u32| v & ((1u64 << bits) - 1);
    let merge = |v: u64, bits: u32, new: u64| (v & !((1u64 << bits) - 1)) | low(new, bits);
    let cases: [Case; 6] = [
        ("neg al", Box::new(|a| a.neg(al)), merge(y, 8, (y as u8).wrapping_neg().into())),
        ("not ax", Box::new(|a| a.not(ax)), merge(y, 16, !y)),
        ("inc al", Box::new(|a| a.inc(al)), merge(y, 8, y.wrapping_add(1))),
        ("dec ax", Box::new(|a| a.dec(ax)), merge(y, 16, y.wrapping_sub(1))),
        ("imul ax, si", Box::new(|a| a.imul_2(ax, si)), merge(y, 16, y.wrapping_mul(x))),
        ("adc al, sil", Box::new(|a| a.stc().and_then(|_| a.adc(al, sil))), merge(y, 8, y.wrapping_add(x).wrapping_add(1))),
    ];
    for (name, op, want) in cases {
        let (got, text) = ssa_run(
            |a| {
                a.mov(rax, rdx)?;
                op(a)
            },
            [x, y, 0],
        );
        assert_eq!(got, want, "{name}\n{text}");
    }
}

/// The sign of a compare of two constants: 32 bits wide for `cmp r32`, 64 bits for `cmp r64` (the C text must say which).
#[test]
fn x86_ssa_view_sign_of_a_compare_of_constants_keeps_its_width() {
    for (wide, value, imm, negative) in [
        (false, 0x7fff_ffffu32 as i32, 0x8000_0000u32 as i32, true),
        (true, 0x7fff_ffff, 0x8000_0000u32 as i32, false),
        (true, 0x7fff_ffff, 5, false),
        (true, 0x1ab0_2e6a, 0x87e5_a0f6u32 as i32, false),
        (false, 0x1ab0_2e6a, 0x87e5_a0f6u32 as i32, true),
        (true, 5, 0x7fff_ffff, true),
    ] {
        let (got, text) = ssa_run(
            |a| {
                let mut end = a.create_label();
                a.mov(esi, value)?;
                a.mov(rax, rdx)?;
                if wide {
                    a.cmp(rsi, imm)?;
                } else {
                    a.cmp(esi, imm)?;
                }
                a.js(end)?;
                a.add(rax, 0x100)?;
                a.set_label(&mut end)?;
                a.add(rax, rdi)
            },
            [1, 2, 3],
        );
        assert_eq!(got, BUF + 2 + if negative { 0 } else { 0x100 }, "wide {wide} {value:#x} {imm:#x}\n{text}");
    }
}

/// Two negations in a row must not print as the decrement operator; a flag merged into a register by `setcc` is a
/// 64-bit value when it is shifted.
#[test]
fn x86_ssa_view_double_negation_and_shifted_flag_merge() {
    let (got, text) = ssa_run(
        |a| {
            a.mov(rax, rsi)?;
            a.neg(rax)?;
            a.neg(eax)
        },
        [0x1_0000_0005, 0, 0],
    );
    assert_eq!(got, 5, "{text}");
    assert!(!text.contains("--"), "{text}");
    // `setb r8b` into a register holding 0x100, then a shift by 38
    let f = |a: &mut CodeAssembler| {
        a.mov(r8d, 0x100)?;
        a.cmp(edx, ecx)?;
        a.setb(r8b)?;
        a.shl(r8, 38u32)?;
        a.mov(rax, r8)
    };
    let (got, text) = ssa_run(f, [0, 1, 2]);
    assert_eq!(got, 0x101u64 << 38, "{text}");
    let (got, text) = ssa_run(f, [0, 2, 1]);
    assert_eq!(got, 0x100u64 << 38, "{text}");
    // a signed remainder by a divisor that contains a logical shift: C types the divisor `uint64_t`, which would
    // make the remainder unsigned (`idiv` leaves a negative one)
    let x = 0xf364_6e70_656e_3041u64;
    let (got, text) = ssa_run(
        |a| {
            a.mov(rax, rsi)?;
            a.shr(rsi, 61u32)?;
            a.mov(ecx, esi)?;
            a.and(ecx, 0x7fff_ffff)?;
            a.or(ecx, 1)?;
            a.cqo()?;
            a.idiv(rcx)?;
            a.mov(eax, edx)
        },
        [x, 0, 0],
    );
    assert_eq!(got, u64::from((x as i64 % 7) as u32), "{text}");
}

/// A value written in place stands for its expression, so the variables that expression reads must not be assigned
/// between the definition and the use.
#[test]
fn x86_ssa_view_inlined_divisor_is_not_read_after_its_register_is_reused() {
    let f = |a: &mut CodeAssembler| {
        let mut skip = a.create_label();
        a.mov(rax, rsi)?;
        a.mov(r8d, 5)?;
        a.cmp(rsi, 100)?;
        a.jl(skip)?;
        a.and(ecx, 0x7fff_ffff)?;
        a.or(ecx, 1)?;
        a.xor(edx, edx)?;
        a.div(rcx)?;
        a.mov(ecx, r8d)?;
        a.add(rax, rsi)?;
        a.set_label(&mut skip)?;
        a.add(rax, rcx)
    };
    let (got, text) = ssa_run(f, [1000, 0, 0x20]);
    assert_eq!(got, 1000 / 0x21 + 1000 + 5, "{text}");
    let (got, text) = ssa_run(f, [50, 0, 0x20]);
    assert_eq!(got, 50 + 0x20, "{text}");
}
