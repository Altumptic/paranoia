//! Differential execution of Thumb-2 pseudocode against real hardware semantics (QEMU).
//!
//! Random Thumb functions are assembled, run under QEMU's Cortex-M model with random inputs, and the same
//! machine code is opened as a raw image, decompiled, and the *generated C text* is executed by a small
//! interpreter of the C subset the generator writes. Every result must agree. This measures whether the
//! pseudocode computes what the code computes, not just whether it looks plausible.
//!
//! The test runs only when `PARANOIA_QEMU` names a QEMU (for example `qemu-system-arm`, or on Windows with
//! WSL `wsl -d kali -- qemu-system-arm` plus `PARANOIA_QEMU_WSL=1` to turn paths into `/mnt/d/...`).
//! `PARANOIA_QEMU_FUNCS` sets how many functions (default 120), `PARANOIA_QEMU_SEED` the seed.

use std::collections::HashMap;

// ------------------------------------------------------------------------------------------------
// A small deterministic generator
// ------------------------------------------------------------------------------------------------

pub(super) struct Rng(pub u64);
impl Rng {
    pub(super) fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    pub(super) fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }
    pub(super) fn chance(&mut self, percent: usize) -> bool {
        self.below(100) < percent
    }
}

// ------------------------------------------------------------------------------------------------
// Thumb encoders (16-bit forms, low registers) and the generator
// ------------------------------------------------------------------------------------------------

fn movs_imm(rd: u16, imm: u16) -> u16 {
    0x2000 | rd << 8 | imm
}
fn add_sub_reg(sub: bool, rd: u16, rn: u16, rm: u16) -> u16 {
    0x1800 | (sub as u16) << 9 | rm << 6 | rn << 3 | rd
}
fn add_sub_imm3(sub: bool, rd: u16, rn: u16, imm: u16) -> u16 {
    0x1C00 | (sub as u16) << 9 | imm << 6 | rn << 3 | rd
}
fn add_sub_imm8(sub: bool, rd: u16, imm: u16) -> u16 {
    0x3000 | (sub as u16) << 11 | rd << 8 | imm
}
/// `lsls` (0), `lsrs` (1), `asrs` (2) by an immediate.
fn shift_imm(op: u16, rd: u16, rm: u16, imm: u16) -> u16 {
    op << 11 | imm << 6 | rm << 3 | rd
}
fn alu(op: u16, rd: u16, rm: u16) -> u16 {
    0x4000 | op << 6 | rm << 3 | rd
}
fn cmp_imm(rn: u16, imm: u16) -> u16 {
    0x2800 | rn << 8 | imm
}
fn mem(op: u16, rt: u16, rn: u16, imm5: u16) -> u16 {
    op | imm5 << 6 | rn << 3 | rt
}
const STR: u16 = 0x6000;
const LDR: u16 = 0x6800;
const STRB: u16 = 0x7000;
const LDRB: u16 = 0x7800;
const STRH: u16 = 0x8000;
const LDRH: u16 = 0x8800;
const BX_LR: u16 = 0x4770;
/// `b<cond>` over `skip` halfwords that follow it (`skip >= 1`).
fn bcc(cond: u16, skip: usize) -> u16 {
    0xD000 | cond << 8 | ((skip as i16 - 1) as u16 & 0xff)
}
/// `b` over `skip` halfwords that follow it.
fn b(skip: usize) -> u16 {
    0xE000 | ((skip as i16 - 1) as u16 & 0x7ff)
}
/// `bl` from `at` to `to`.
fn bl(at: u32, to: u32) -> [u16; 2] {
    let off = to.wrapping_sub(at + 4) as i32;
    let v = off >> 1;
    let s = ((v >> 23) & 1) as u16;
    let (i1, i2) = (((v >> 22) & 1) as u16, ((v >> 21) & 1) as u16);
    let (imm10, imm11) = (((v >> 11) & 0x3ff) as u16, (v & 0x7ff) as u16);
    let (j1, j2) = (!(i1 ^ s) & 1, !(i2 ^ s) & 1);
    [0xF000 | s << 10 | imm10, 0xD000 | j1 << 13 | j2 << 11 | imm11]
}

/// 32-bit encodings: `movw`/`movt`, data processing with a shifted register, `addw`/`subw`, the `ldr`/`str` family
/// with a 12-bit offset or an index with write-back, `mul`/`mla`/`udiv`/`sdiv`.
fn wide(hw1: u16, hw2: u16) -> Vec<u16> {
    vec![hw1, hw2]
}
fn movw_movt(top: bool, rd: u16, imm16: u16) -> Vec<u16> {
    let (imm4, i, imm3, imm8) = (imm16 >> 12, (imm16 >> 11) & 1, (imm16 >> 8) & 7, imm16 & 0xff);
    wide(if top { 0xF2C0 } else { 0xF240 } | i << 10 | imm4, imm3 << 12 | rd << 8 | imm8)
}
/// `op.w rd, rn, rm, <shift> #n`: op AND 0, BIC 1, ORR 2, EOR 4, ADD 8, SUB 13, RSB 14; shift LSL 0, LSR 1, ASR 2.
fn shifted(op: u16, s: bool, rd: u16, rn: u16, rm: u16, shift: u16, n: u16) -> Vec<u16> {
    wide(0xEA00 | op << 5 | (s as u16) << 4 | rn, (n >> 2) << 12 | rd << 8 | (n & 3) << 6 | shift << 4 | rm)
}
fn addw_subw(sub: bool, rd: u16, rn: u16, imm12: u16) -> Vec<u16> {
    wide(if sub { 0xF2A0 } else { 0xF200 } | (imm12 >> 11) << 10 | rn, ((imm12 >> 8) & 7) << 12 | rd << 8 | imm12 & 0xff)
}
/// `ldr.w`/`str.w` family with a 12-bit offset: hw1 base 0xF8C0 (str.w) / 0xF8D0 (ldr.w), byte 0xF880/0xF890,
/// half 0xF8A0/0xF8B0, signed byte 0xF990, signed half 0xF9B0.
fn mem_w(hw1: u16, rt: u16, rn: u16, imm12: u16) -> Vec<u16> {
    wide(hw1 | rn, rt << 12 | imm12)
}
/// The indexed form: `[rn, #±imm8]!` (pre) or `[rn], #±imm8` (post), hw1 0xF840 | size bits | load bit.
fn mem_idx(hw1: u16, rt: u16, rn: u16, imm8: u16, pre: bool, add: bool) -> Vec<u16> {
    wide(hw1 | rn, rt << 12 | 1 << 11 | (pre as u16) << 10 | (add as u16) << 9 | 1 << 8 | imm8)
}
fn mul_w(rd: u16, rn: u16, rm: u16) -> Vec<u16> {
    wide(0xFB00 | rn, 0xF000 | rd << 8 | rm)
}
fn mla_w(rd: u16, rn: u16, rm: u16, ra: u16) -> Vec<u16> {
    wide(0xFB00 | rn, ra << 12 | rd << 8 | rm)
}
fn div_w(signed: bool, rd: u16, rn: u16, rm: u16) -> Vec<u16> {
    wide(if signed { 0xFB90 } else { 0xFBB0 } | rn, 0xF0F0 | rd << 8 | rm)
}
/// `cbz`/`cbnz rn` over `skip` halfwords (1..=64).
/// `cbz`/`cbnz` over `skip` halfwords (1 to 64): the offset is `i:imm5`, with `i` in bit 9.
fn cbz(nonzero: bool, rn: u16, skip: usize) -> u16 {
    let off = skip as u16 - 1;
    0xB100 | (nonzero as u16) << 11 | (off >> 5) << 9 | (off & 31) << 3 | rn
}

/// How far the short branches reach forward, in halfwords: `cbz` 64, a 16-bit `b<cc>` 128.
const CBZ_REACH: usize = 64;
const BCC_REACH: usize = 128;

/// Conditions after which the lifter's reading of the flags is exact. After `cmp` every condition; after other
/// flag-setting instructions only the ones the result alone decides.
const COND_EQ: u16 = 0;
const COND_NE: u16 = 1;
const COND_MI: u16 = 4;
const COND_PL: u16 = 5;
/// Every condition after a compare except overflow set / clear (vs, vc), which the pseudocode writes as `__flags_o`.
const ALL_CONDS: [u16; 12] = [0, 1, 2, 3, 4, 5, 8, 9, 10, 11, 12, 13];

struct Gen<'a> {
    rng: &'a mut Rng,
    /// `r4` is a variable of this function (it has a frame that saves it and has been set).
    r4: bool,
    /// Generate `it` blocks too (off for the seeds measured before they were modelled, so those keep
    /// producing the same functions).
    it_blocks: bool,
}

impl Gen<'_> {
    fn dst(&mut self) -> u16 {
        if self.r4 && self.rng.chance(20) {
            4
        } else {
            self.rng.below(3) as u16
        }
    }
    fn src(&mut self) -> u16 {
        if self.r4 && self.rng.chance(15) {
            4
        } else {
            self.rng.below(4) as u16
        }
    }
    /// One plain instruction; the flag says it sets the flags (so a branch may use eq/ne/mi/pl right after it).
    fn plain(&mut self) -> Vec<u16> {
        if self.rng.chance(30) {
            return self.wide_plain();
        }
        vec![self.plain16().0]
    }

    fn plain16(&mut self) -> (u16, bool) {
        let (rd, rn, rm) = (self.dst(), self.src(), self.src());
        match self.rng.below(100) {
            0..=9 => (movs_imm(rd, self.rng.below(256) as u16), true),
            10..=21 => (add_sub_reg(false, rd, rn, rm), true),
            22..=31 => (add_sub_reg(true, rd, rn, rm), true),
            32..=36 => (add_sub_imm3(self.rng.chance(50), rd, rn, self.rng.below(8) as u16), true),
            37..=43 => (add_sub_imm8(self.rng.chance(50), rd, self.rng.below(256) as u16), true),
            44..=51 => {
                let op = self.rng.below(3) as u16;
                let imm = if op == 0 { self.rng.below(32) } else { 1 + self.rng.below(31) } as u16;
                (shift_imm(op, rd, rn, imm), true)
            }
            // ands, eors, orrs, bics, muls, mvns, negs: two registers, N and Z from the result.
            52..=71 => {
                let op = [0, 1, 12, 14, 13, 15, 9][self.rng.below(7)];
                (alu(op, rd, rn), true)
            }
            // mov rd, rm (no flags)
            72..=74 => (0x4600 | rn << 3 | rd, false),
            // loads and stores through the buffer pointer r3
            75..=79 => (mem(LDR, rd, 3, self.rng.below(16) as u16), false),
            80..=83 => (mem(STR, rn, 3, self.rng.below(16) as u16), false),
            84..=86 => (mem(LDRB, rd, 3, self.rng.below(32) as u16), false),
            87..=89 => (mem(STRB, rn, 3, self.rng.below(32) as u16), false),
            90..=93 => (mem(LDRH, rd, 3, self.rng.below(32) as u16), false),
            94..=96 => (mem(STRH, rn, 3, self.rng.below(32) as u16), false),
            _ => (alu(8, rn, rm), true), // tst
        }
    }

    /// One 32-bit instruction (or a short sequence) from the forms the lifter models.
    fn wide_plain(&mut self) -> Vec<u16> {
        let (rd, rn, rm, ra) = (self.dst(), self.src(), self.src(), self.src());
        match self.rng.below(16) {
            0 => movw_movt(false, rd, self.rng.next() as u16),
            1 => movw_movt(true, rd, self.rng.next() as u16),
            2..=4 => {
                let op = [0, 1, 2, 4, 8, 13, 14][self.rng.below(7)];
                let shift = self.rng.below(3) as u16;
                let n = if shift == 0 { self.rng.below(32) } else { 1 + self.rng.below(31) } as u16;
                shifted(op, self.rng.chance(30), rd, rn, rm, shift, n)
            }
            5 => addw_subw(self.rng.chance(50), rd, rn, self.rng.below(4096) as u16),
            6 => {
                // loads and stores with a 12-bit offset through r3
                let (hw1, scale) = [(0xF8D0, 4), (0xF8C0, 4), (0xF890, 1), (0xF880, 1), (0xF8B0, 2), (0xF8A0, 2), (0xF990, 1), (0xF9B0, 2)]
                    [self.rng.below(8)];
                let slot = self.rng.below((64 / scale) as usize) as u16;
                mem_w(hw1, if hw1 & 0x10 != 0 { rd } else { rn }, 3, slot * scale)
            }
            7 | 8 => mul_w(rd, rn, rm),
            9 => mla_w(rd, rn, rm, ra),
            10 => div_w(self.rng.chance(50), rd, rn, rm),
            11 => vec![[0xB2C0, 0xB280, 0xB240, 0xB200][self.rng.below(4)] | rn << 3 | rd], // uxtb uxth sxtb sxth
            12 => {
                // indexed access keeps r3 inside the buffer: a pre-index store/load of a small step, undone afterwards
                let step = 4 * (1 + self.rng.below(4)) as u16;
                let load = self.rng.chance(50);
                // (the register is never r3: a transfer register equal to the written-back base is unpredictable)
                let mut v = mem_idx(if load { 0xF850 } else { 0xF840 }, rd, 3, step, true, true);
                // the second moves back down: net r3 unchanged after a post-index of -step
                v.extend(mem_idx(if load { 0xF850 } else { 0xF840 }, rd, 3, step, false, false));
                v
            }
            13 => {
                // r3 is the buffer pointer: a post-indexed load then a subtraction back
                let step = 4 * (1 + self.rng.below(3)) as u16;
                let mut v = mem_idx(0xF850, rd, 3, step, false, true);
                v.extend(addw_subw(true, 3, 3, step));
                v
            }
            _ => shifted(self.rng.below(2) as u16 * 8, false, rd, rn, rm, 0, 0),
        }
    }

    /// A compare (or a flag-setting instruction) and the conditions that may follow it.
    fn test(&mut self) -> (Vec<u16>, Vec<u16>) {
        let rn = self.src();
        match self.rng.below(5) {
            0 => (vec![cmp_imm(rn, self.rng.below(256) as u16)], ALL_CONDS.to_vec()),
            1 | 2 => (vec![alu(10, rn, self.src())], ALL_CONDS.to_vec()),
            3 => (vec![alu(8, rn, self.src())], vec![COND_EQ, COND_NE, COND_MI, COND_PL]),
            _ => {
                let rd = self.dst();
                let m = self.src();
                (vec![add_sub_reg(self.rng.chance(50), rd, rn, m)], vec![COND_EQ, COND_NE, COND_MI, COND_PL])
            }
        }
    }

    /// An instruction that is allowed inside an `it` block and that the lifter models as one assignment:
    /// the 16-bit data instructions, which do not set the flags there (`movs` is `mov` inside the block).
    fn in_it(&mut self) -> u16 {
        let (rd, rn, rm) = (self.dst(), self.src(), self.src());
        match self.rng.below(6) {
            0 => movs_imm(rd, self.rng.below(256) as u16),
            1 => add_sub_reg(self.rng.chance(50), rd, rn, rm),
            2 => add_sub_imm3(self.rng.chance(50), rd, rn, self.rng.below(8) as u16),
            3 => add_sub_imm8(self.rng.chance(50), rd, self.rng.below(256) as u16),
            4 => {
                let op = self.rng.below(3) as u16;
                shift_imm(op, rd, rn, 1 + self.rng.below(31) as u16)
            }
            _ => alu([0, 1, 12, 14, 13, 15][self.rng.below(6)], rd, rn),
        }
    }

    /// `cmp`/`tst`, then `it`, `itt` or `ite` over one or two instructions.
    fn it_block(&mut self) -> Vec<u16> {
        let rn = self.src();
        let (t, conds) = match self.rng.below(3) {
            0 => (cmp_imm(rn, self.rng.below(256) as u16), ALL_CONDS.to_vec()),
            1 => (alu(10, rn, self.src()), ALL_CONDS.to_vec()),
            _ => (alu(8, rn, self.src()), vec![COND_EQ, COND_NE, COND_MI, COND_PL]),
        };
        let first = conds[self.rng.below(conds.len())];
        let mut code = vec![t];
        match self.rng.below(3) {
            0 => code.push(0xBF00 | first << 4 | 0b1000),
            // itt: the second runs on the same condition; ite: on its inverse.
            1 => code.push(0xBF00 | first << 4 | (first & 1) << 3 | 0b0100),
            _ => code.push(0xBF00 | first << 4 | ((first & 1) ^ 1) << 3 | 0b0100),
        }
        let n = if code[1] & 0b1000 != 0 && code[1] & 0b0111 == 0 { 1 } else { 2 };
        for _ in 0..n {
            code.push(self.in_it());
        }
        code
    }

    /// A sequence of statements: plain instructions, `if`, `if`/`else`, `it` blocks, and counting loops (when
    /// `r4` is free to count). `depth` limits nesting.
    fn block(&mut self, len: usize, depth: usize) -> Vec<u16> {
        let mut code = Vec::new();
        for _ in 0..len {
            match if depth == 0 { 0 } else { self.rng.below(12) } {
                0 if self.it_blocks && self.rng.chance(35) => code.extend(self.it_block()),
                0..=6 => code.extend(self.plain()),
                7 | 8 => {
                    let (t, conds) = self.test();
                    let cond = conds[self.rng.below(conds.len())];
                    let n = 1 + self.rng.below(3);
                    let body = self.block(n, depth - 1);
                    if body.len() > BCC_REACH {
                        code.extend(body);
                        continue;
                    }
                    code.extend(t);
                    code.push(bcc(cond, body.len()));
                    code.extend(body);
                }
                11 if depth > 0 && self.rng.chance(40) => {
                    let n = 1 + self.rng.below(3);
                    let body = self.block(n, depth - 1);
                    let rn = self.rng.below(3) as u16;
                    if body.len() > CBZ_REACH {
                        code.extend(body);
                        continue;
                    }
                    code.push(cbz(self.rng.chance(50), rn, body.len()));
                    code.extend(body);
                }
                9 | 10 => {
                    let (t, conds) = self.test();
                    let cond = conds[self.rng.below(conds.len())];
                    let (na, ne) = (1 + self.rng.below(3), 1 + self.rng.below(3));
                    let (a, e) = (self.block(na, depth - 1), self.block(ne, depth - 1));
                    if a.len() + 1 > BCC_REACH || e.len() > 1024 {
                        code.extend(a);
                        code.extend(e);
                        continue;
                    }
                    code.extend(t);
                    code.push(bcc(cond, a.len() + 1));
                    code.extend(a);
                    code.push(b(e.len()));
                    code.extend(e);
                }
                _ if self.r4 => {
                    // r4 counts down from 1..4 and the body leaves it alone.
                    let n = 1 + self.rng.below(4) as u16;
                    self.r4 = false;
                    let k = 1 + self.rng.below(3);
                    let body = self.block(k, depth - 1);
                    self.r4 = true;
                    code.push(movs_imm(4, n));
                    let len = body.len() as i16;
                    if self.rng.chance(50) {
                        // do { body; r4--; } while (r4 != 0)
                        code.extend(body);
                        code.push(add_sub_imm8(true, 4, 1));
                        code.push(0xD000 | COND_NE << 8 | ((-(len + 3)) as u16 & 0xff));
                    } else {
                        // while (r4 != 0) { body; r4--; }  tested at the top, jumping back with `b`
                        code.push(cmp_imm(4, 0));
                        code.push(bcc(COND_EQ, body.len() + 2));
                        code.extend(body);
                        code.push(add_sub_imm8(true, 4, 1));
                        code.push(0xE000 | ((-(len + 5)) as u16 & 0x7ff));
                    }
                }
                _ => code.extend(self.plain()),
            }
        }
        code
    }

    fn function(&mut self) -> Vec<u16> {
        let framed = self.rng.chance(40);
        let mut code: Vec<u16> = Vec::new();
        if framed {
            // push {r4, r5, lr}: r5 is the driver's, so it is saved; r4 becomes a variable, set first.
            code.push(0xB530);
            let from = self.rng.below(4) as u16;
            code.push(if self.rng.chance(50) { 0x4600 | from << 3 | 4 } else { movs_imm(4, self.rng.below(256) as u16) });
            self.r4 = true;
        }
        let len = 3 + self.rng.below(7);
        code.extend(self.block(len, 2));
        // Make the buffer's contents count: fold the first words into r0.
        if self.rng.chance(60) {
            code.extend([mem(LDR, 1, 3, 0), mem(LDR, 2, 3, 1), add_sub_reg(false, 0, 0, 1), alu(1, 0, 2)]);
        }
        // Compilers compute the result last: most functions end with an instruction that writes r0.
        if self.rng.chance(85) {
            let (rn, rm) = (self.src(), self.src());
            code.push(match self.rng.below(3) {
                0 => add_sub_reg(self.rng.chance(50), 0, rn, rm),
                1 => movs_imm(0, self.rng.below(256) as u16),
                _ => alu([0, 1, 12][self.rng.below(3)], 0, rn),
            });
        }
        code.push(if framed { 0xBD30 } else { BX_LR }); // pop {r4, r5, pc}
        code
    }
}

// ------------------------------------------------------------------------------------------------
// The test image: vector table, a driver that calls every function with every input set, a print routine
// ------------------------------------------------------------------------------------------------

const RAM: u32 = 0x2000_0000;
const BUF: u32 = RAM + 0x1000;
const DRIVER: u32 = 0x100;
const PRINT: u32 = 0x8000;
const TABLE: u32 = 0x8100;
const FUNCS: u32 = 0x9000;
// The driver builds the table and buffer addresses by hand (`movs` and shifts).
const _: () = assert!(TABLE & 0xff == 0 && TABLE >> 8 < 256 && BUF == 0x2000_1000);
const STRIDE: u32 = 0x400;

struct Image {
    bytes: Vec<u8>,
    funcs: Vec<u32>,
    cases: Vec<[u32; 4]>,
}

fn put16(img: &mut [u8], at: u32, h: u16) {
    img[at as usize..at as usize + 2].copy_from_slice(&h.to_le_bytes());
}
fn put32(img: &mut [u8], at: u32, w: u32) {
    img[at as usize..at as usize + 4].copy_from_slice(&w.to_le_bytes());
}

fn build_image(funcs: &[Vec<u16>], cases: &[[u32; 4]]) -> Image {
    let size = (FUNCS + STRIDE * funcs.len() as u32 + 0x100) as usize;
    let mut img = vec![0u8; size.max(0x8000)];
    put32(&mut img, 0, RAM + 0x10000);
    put32(&mut img, 4, DRIVER | 1);
    for i in 2..16 {
        put32(&mut img, i * 4, (PRINT - 4) | 1); // a `b .` for every other vector
    }
    put16(&mut img, PRINT - 4, 0xE7FE);
    // print: r0 as eight letters A-P (a nibble each) and a newline on the UART.
    let p = PRINT;
    let code = [
        0x4800 | 7 << 8 | 5, // ldr r7, [pc, #20]  (the literal after the code)
        movs_imm(3, 8),
        shift_imm(1, 2, 0, 28),       // lsrs r2, r0, #28
        add_sub_imm8(false, 2, 0x41), // adds r2, #'A'
        0x7000 | 7 << 3 | 2,          // strb r2, [r7]
        shift_imm(0, 0, 0, 4),        // lsls r0, r0, #4
        add_sub_imm8(true, 3, 1),     // subs r3, #1
        0xD100 | 0xF9,                // bne <loop>
        movs_imm(2, 10),
        0x7000 | 7 << 3 | 2,
        BX_LR,
    ];
    for (i, h) in code.iter().enumerate() {
        put16(&mut img, p + 2 * i as u32, *h);
    }
    put32(&mut img, p + 24, 0x4000_C000);
    // the input table
    for (i, c) in cases.iter().enumerate() {
        for (k, w) in c.iter().enumerate() {
            put32(&mut img, TABLE + 16 * i as u32 + 4 * k as u32, *w);
        }
    }
    // the functions
    let mut addrs = Vec::new();
    for (i, f) in funcs.iter().enumerate() {
        let at = FUNCS + STRIDE * i as u32;
        assert!(f.len() * 2 < STRIDE as usize);
        for (k, h) in f.iter().enumerate() {
            put16(&mut img, at + 2 * k as u32, *h);
        }
        addrs.push(at);
    }
    // the driver: for every function the scratch buffer is cleared, then r5 walks the input table; every input
    // set runs the function and prints its r0. Constants are built with `movs` and shifts (a literal pool would
    // be out of reach of the later functions).
    let mut at = DRIVER;
    let emit = |img: &mut Vec<u8>, h: u16, at: &mut u32| {
        put16(img, *at, h);
        *at += 2;
    };
    for &f in &addrs {
        for h in [movs_imm(5, (TABLE >> 8) as u16), shift_imm(0, 5, 5, 8)] {
            emit(&mut img, h, &mut at); // r5 = the table
        }
        for h in [movs_imm(4, 0x20), shift_imm(0, 4, 4, 16), add_sub_imm8(false, 4, 0x10), shift_imm(0, 4, 4, 8)] {
            emit(&mut img, h, &mut at); // r4 = the buffer
        }
        for r in 0..4 {
            emit(&mut img, movs_imm(r, 0), &mut at);
        }
        for _ in 0..4 {
            emit(&mut img, 0xC000 | 4 << 8 | 0x0F, &mut at); // stmia r4!, {r0-r3}: 16 bytes of zeros
        }
        for _ in cases {
            emit(&mut img, 0xC800 | 5 << 8 | 0x0F, &mut at); // ldmia r5!, {r0-r3}
            for h in bl(at, f) {
                emit(&mut img, h, &mut at);
            }
            for h in bl(at, PRINT) {
                emit(&mut img, h, &mut at);
            }
        }
    }
    emit(&mut img, 0xE7FE, &mut at);
    assert!(at <= PRINT - 4, "the driver ({at:#x}) runs into the print routine");
    Image { bytes: img, funcs: addrs, cases: cases.to_vec() }
}

// ------------------------------------------------------------------------------------------------
// QEMU
// ------------------------------------------------------------------------------------------------

/// `machine` is QEMU's `-M`/`-cpu` arguments and `load` the arguments that load the image (`{}` is its path). Each result is printed as `letters` letters A-P (a nibble each).
pub(super) fn run_qemu(
    command: &str,
    image: &[u8],
    outputs: usize,
    machine: &[&str],
    load: &str,
    letters: usize,
) -> Result<Vec<u64>, String> {
    use std::io::Read;
    let mut parts = command.split_whitespace();
    let program = parts.next().ok_or("empty PARANOIA_QEMU")?;
    let dir = std::env::var("PARANOIA_QEMU_DIR").map(std::path::PathBuf::from).unwrap_or_else(|_| std::env::temp_dir());
    // one file per call: the comparisons run in parallel threads of one process
    static COUNTER: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let file = dir.join(format!("paranoia-qemu-{}-{}.bin", std::process::id(), COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed)));
    std::fs::write(&file, image).map_err(|e| e.to_string())?;
    let mut path = file.to_string_lossy().replace('\\', "/");
    if std::env::var_os("PARANOIA_QEMU_WSL").is_some() {
        // D:/x/y -> /mnt/d/x/y
        let (drive, rest) = path.split_at(1);
        path = format!("/mnt/{}{}", drive.to_lowercase(), &rest[1..]);
    }
    let debug = std::env::var_os("PARANOIA_QEMU_DEBUG").is_some();
    let mut child = std::process::Command::new(program)
        .args(parts)
        .args(machine)
        .args(load.replace("{}", &path).split_whitespace())
        .args(["-display", "none", "-monitor", "none", "-serial", "stdio"])
        .args(if debug { vec!["-d", "int,guest_errors,unimp"] } else { vec![] })
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| format!("cannot start {program}: {e}"))?;
    let mut out = child.stdout.take().unwrap();
    // QEMU's own messages: kept for the failure report (`PARANOIA_QEMU_DEBUG=1` also asks it to log exceptions).
    let mut err_pipe = child.stderr.take().unwrap();
    let err_log = std::sync::Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
    let err_log2 = err_log.clone();
    std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        while let Ok(n) = err_pipe.read(&mut buf) {
            if n == 0 {
                break;
            }
            let mut log = err_log2.lock().unwrap();
            if log.len() < 4096 {
                log.extend_from_slice(&buf[..n]);
            }
        }
    });
    let (tx, rx) = std::sync::mpsc::channel::<Vec<u8>>();
    std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        while let Ok(n) = out.read(&mut buf) {
            if n == 0 || tx.send(buf[..n].to_vec()).is_err() {
                break;
            }
        }
    });
    let mut text = Vec::new();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(120);
    while text.iter().filter(|b| **b == b'\n').count() < outputs && std::time::Instant::now() < deadline {
        if let Ok(chunk) = rx.recv_timeout(std::time::Duration::from_millis(200)) {
            text.extend(chunk);
        }
    }
    let _ = child.kill();
    let _ = child.wait();
    let _ = std::fs::remove_file(&file);
    let mut words = Vec::new();
    for line in text.split(|b| *b == b'\n').filter(|l| !l.is_empty()) {
        let line: Vec<u8> = line.iter().copied().filter(|b| b.is_ascii_uppercase()).collect();
        if line.len() != letters {
            return Err(format!("bad output line {:?}", String::from_utf8_lossy(&line)));
        }
        words.push(line.iter().fold(0u64, |a, b| a << 4 | u64::from(b - b'A')));
    }
    if words.len() < outputs {
        let log = String::from_utf8_lossy(&err_log.lock().unwrap()).chars().take(1500).collect::<String>();
        return Err(format!("QEMU printed {} of {outputs} results; its messages: {log:?}", words.len()));
    }
    Ok(words)
}

// ------------------------------------------------------------------------------------------------
// An interpreter for the C the generator writes (32- and 64-bit integers, C's conversion rules)
// ------------------------------------------------------------------------------------------------

/// A C integer: its bits (zero-extended to `w`), its width (32 or 64) and signedness. Comparisons, `>>`, `/` and
/// widening depend on the signedness.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) struct V {
    pub v: u64,
    pub w: u8,
    pub unsigned: bool,
}

impl V {
    fn new(v: u64, w: u8, unsigned: bool) -> V {
        V { v: if w == 32 { v & 0xffff_ffff } else { v }, w, unsigned }
    }
    fn int(v: i64) -> V {
        V::new(v as u64, 32, false)
    }
    fn signed(self) -> i64 {
        if self.w == 32 {
            self.v as u32 as i32 as i64
        } else {
            self.v as i64
        }
    }
    /// The value converted to another integer type: widening extends by this value's own signedness.
    pub(super) fn conv(self, w: u8, unsigned: bool) -> V {
        let wide = if self.unsigned || self.w >= w { self.v } else { self.signed() as u64 };
        V::new(wide, w, unsigned)
    }
}

/// A C type as the generator spells it: width, signedness, and for `uint8_t`/`uint16_t` the number of bits kept
/// (the result promotes to `int`).
#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) struct CT {
    w: u8,
    unsigned: bool,
    narrow: Option<u8>,
    /// `int8_t`, `int16_t`, `char`, `short` without `unsigned`: the kept bits are sign-extended.
    narrow_signed: bool,
}

impl CT {
    /// What an integer of a narrow type holds after promotion to `int`.
    fn narrowed(self, v: u64, bits: u8) -> V {
        let low = v & ((1u64 << bits) - 1);
        if self.narrow_signed && low >> (bits - 1) != 0 {
            V::new(low | !((1u64 << bits) - 1), 32, false)
        } else {
            V::new(low, 32, false)
        }
    }
}

const TYPE_WORDS: [&str; 20] = [
    "int", "unsigned", "uint8_t", "uint16_t", "uint32_t", "uint64_t", "int8_t", "int16_t", "int32_t", "int64_t", "size_t", "__int64",
    "long", "short", "char", "const", "signed", "__int8", "__int16", "__int32",
];

fn ctype(words: &[&str]) -> CT {
    let has = |w: &str| words.contains(&w);
    let wide = has("__int64") || has("int64_t") || has("uint64_t") || has("size_t") || has("long");
    let narrow = if has("uint8_t") || has("int8_t") || has("char") || has("__int8") {
        Some(8)
    } else if has("uint16_t") || has("int16_t") || has("short") || has("__int16") {
        Some(16)
    } else {
        None
    };
    let unsigned = has("unsigned") || has("uint32_t") || has("uint64_t") || has("size_t");
    let narrow_signed = narrow.is_some() && !unsigned && !has("uint8_t") && !has("uint16_t");
    CT { w: if wide { 64 } else { 32 }, unsigned: unsigned && narrow.is_none(), narrow, narrow_signed }
}

#[derive(Debug, Clone)]
pub(super) enum E {
    Num(V),
    Var(String),
    Un(char, Box<E>),
    Bin(String, Box<E>, Box<E>),
    Cast(CT, Box<E>),
    Load(u8, bool, Box<E>),
    /// `c ? a : b`
    Cond(Box<E>, Box<E>, Box<E>),
}

fn tokenize(s: &str) -> Result<Vec<String>, String> {
    let c: Vec<char> = s.chars().collect();
    let (mut i, mut out) = (0, Vec::new());
    while i < c.len() {
        let ch = c[i];
        if ch.is_whitespace() {
            i += 1;
        } else if ch.is_ascii_alphanumeric() || ch == '_' {
            let st = i;
            while i < c.len() && (c[i].is_ascii_alphanumeric() || c[i] == '_') {
                i += 1;
            }
            out.push(c[st..i].iter().collect());
        } else {
            let two: String = c[i..(i + 2).min(c.len())].iter().collect();
            if ["<<", ">>", "==", "!=", "<=", ">=", "&&", "||", "++", "--", "+=", "-=", "|=", "&=", "^="].contains(&two.as_str()) {
                out.push(two);
                i += 2;
            } else if "+-*/%&|^~!<>=()[];,:?{}".contains(ch) {
                out.push(ch.to_string());
                i += 1;
            } else {
                return Err(format!("unexpected character {ch:?}"));
            }
        }
    }
    Ok(out)
}

struct P {
    t: Vec<String>,
    i: usize,
}

impl P {
    fn peek(&self) -> Option<&str> {
        self.t.get(self.i).map(String::as_str)
    }
    fn eat(&mut self, s: &str) -> bool {
        if self.peek() == Some(s) {
            self.i += 1;
            true
        } else {
            false
        }
    }
    fn expr(&mut self, min: u8) -> Result<E, String> {
        let mut l = self.unary()?;
        while let Some(op) = self.peek().map(str::to_string) {
            let p = match op.as_str() {
                "||" => 1,
                "&&" => 2,
                "|" => 3,
                "^" => 4,
                "&" => 5,
                "==" | "!=" => 6,
                "<" | "<=" | ">" | ">=" => 7,
                "<<" | ">>" => 8,
                "+" | "-" => 9,
                "*" | "/" | "%" => 10,
                _ => break,
            };
            if p < min {
                break;
            }
            self.i += 1;
            let r = self.expr(p + 1)?;
            l = E::Bin(op, Box::new(l), Box::new(r));
        }
        if min <= 1 && self.eat("?") {
            let a = self.expr(1)?;
            if !self.eat(":") {
                return Err("a `?` without `:`".into());
            }
            let b = self.expr(1)?;
            l = E::Cond(Box::new(l), Box::new(a), Box::new(b));
        }
        Ok(l)
    }
    /// The type words starting at `i`: how many, and whether a `)` follows them.
    fn type_run(&self, i: usize) -> (usize, bool) {
        let n = self.t[i.min(self.t.len())..].iter().take_while(|t| TYPE_WORDS.contains(&t.as_str())).count();
        (n, n > 0 && self.t.get(i + n).map(String::as_str) == Some(")"))
    }
    fn unary(&mut self) -> Result<E, String> {
        let Some(t) = self.peek().map(str::to_string) else { return Err("expression ends early".into()) };
        match t.as_str() {
            "-" | "!" | "~" => {
                self.i += 1;
                Ok(E::Un(t.chars().next().unwrap(), Box::new(self.unary()?)))
            }
            "*" => {
                // *(uintN_t *)(addr) or *(uintN_t *)x
                self.i += 1;
                if !self.eat("(") {
                    return Err("a dereference needs a cast".into());
                }
                let n = self.t[self.i..].iter().take_while(|t| TYPE_WORDS.contains(&t.as_str())).count();
                let words: Vec<String> = self.t[self.i..self.i + n].to_vec();
                self.i += n;
                if !self.eat("*") || !self.eat(")") {
                    return Err("bad pointer cast".into());
                }
                let w: Vec<&str> = words.iter().map(String::as_str).collect();
                let ty = ctype(&w);
                let size = match ty.narrow {
                    Some(b) => b / 8,
                    None => ty.w / 8,
                };
                Ok(E::Load(
                    size,
                    ty.narrow_signed || (!ty.unsigned && ty.narrow.is_none() && words.iter().any(|x| x.starts_with("int"))),
                    Box::new(self.unary()?),
                ))
            }
            "(" => {
                let (n, closed) = self.type_run(self.i + 1);
                if closed {
                    let words: Vec<String> = self.t[self.i + 1..self.i + 1 + n].to_vec();
                    let w: Vec<&str> = words.iter().map(String::as_str).collect();
                    self.i += n + 2;
                    return Ok(E::Cast(ctype(&w), Box::new(self.unary()?)));
                }
                self.i += 1;
                let e = self.expr(1)?;
                if !self.eat(")") {
                    return Err("missing )".into());
                }
                Ok(e)
            }
            _ => {
                self.i += 1;
                let number = |v: u64, hex: bool| {
                    // C's rule for a literal without a suffix: the first of int, (unsigned for hex), long, unsigned long that fits.
                    if v <= 0x7fff_ffff {
                        V::new(v, 32, false)
                    } else if hex && v <= 0xffff_ffff {
                        V::new(v, 32, true)
                    } else if v <= i64::MAX as u64 {
                        V::new(v, 64, false)
                    } else {
                        V::new(v, 64, true)
                    }
                };
                // `LL` / `ULL`: a 64-bit literal
                let (digits, long, ulong) = if let Some(d) = t.strip_suffix("ULL") {
                    (d, true, true)
                } else if let Some(d) = t.strip_suffix("LL") {
                    (d, true, false)
                } else {
                    (t.as_str(), false, false)
                };
                let literal = |v: u64, hex: bool| if long { V::new(v, 64, ulong) } else { number(v, hex) };
                if let Some(h) = digits.strip_prefix("0x").or_else(|| digits.strip_prefix("0X")) {
                    let v = u64::from_str_radix(h, 16).map_err(|_| format!("bad number {t}"))?;
                    return Ok(E::Num(literal(v, true)));
                }
                if digits.chars().next().is_some_and(|c| c.is_ascii_digit()) {
                    let v: u64 = digits.parse().map_err(|_| format!("bad number {t}"))?;
                    return Ok(E::Num(literal(v, false)));
                }
                // `__umulh(a, b)` / `__mulh(a, b)`: the high half of a 64-bit product
                if matches!(t.as_str(), "__umulh" | "__mulh") && self.eat("(") {
                    let a = self.expr(1)?;
                    if !self.eat(",") {
                        return Err("a call needs two arguments".into());
                    }
                    let b = self.expr(1)?;
                    if !self.eat(")") {
                        return Err("missing )".into());
                    }
                    return Ok(E::Bin(t[2..].to_string(), Box::new(a), Box::new(b)));
                }
                // `__clz32(x)` / `__clz64(x)`: the number of leading zero bits (all of them for 0)
                if matches!(t.as_str(), "__clz32" | "__clz64") && self.eat("(") {
                    let e = self.expr(1)?;
                    if !self.eat(")") {
                        return Err("missing )".into());
                    }
                    return Ok(E::Un(if t == "__clz32" { 'c' } else { 'C' }, Box::new(e)));
                }
                if let Some(ty) = part_type(&t) {
                    if self.eat("(") {
                        let e = self.expr(1)?;
                        if !self.eat(")") {
                            return Err("missing )".into());
                        }
                        return Ok(E::Cast(ty, Box::new(e)));
                    }
                }
                if t.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                    return Ok(E::Var(t));
                }
                Err(format!("unexpected token {t}"))
            }
        }
    }
}

/// The type of the part an IDA access macro names.
fn part_type(name: &str) -> Option<CT> {
    match name {
        "LOBYTE" => Some(ctype(&["uint8_t"])),
        "LOWORD" => Some(ctype(&["uint16_t"])),
        "LODWORD" => Some(ctype(&["uint32_t"])),
        _ => None,
    }
}

/// One statement without control flow: `x = e`, `x op= e`, `x++`, a store, or an assignment to the low part of a
/// variable (`LOBYTE(x) = e`).
fn simple(text: &str) -> Result<Op, String> {
    const COMPOUND: [&str; 10] = ["<<=", ">>=", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^="];
    let (lhs, rhs) = if let Some((l, r)) = text.split_once(" = ") {
        (l.to_string(), r.to_string())
    } else if let Some((op, (l, r))) = COMPOUND.iter().find_map(|op| text.split_once(&format!(" {op} ")).map(|p| (*op, p))) {
        (l.to_string(), format!("{l} {} ({r})", &op[..op.len() - 1]))
    } else if let Some(l) = text.strip_suffix("++").or_else(|| text.strip_prefix("++")) {
        (l.to_string(), format!("{l} + 1"))
    } else if let Some(l) = text.strip_suffix("--").or_else(|| text.strip_prefix("--")) {
        (l.to_string(), format!("{l} - 1"))
    } else {
        return Err(format!("unsupported statement: {text}"));
    };
    let name = |s: &str| !s.is_empty() && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
    if lhs.starts_with('*') {
        let E::Load(size, _, addr) = parse_expr(&lhs)? else { return Err(format!("bad store target {lhs}")) };
        return Ok(Op::Store(size, *addr, parse_expr(&rhs)?));
    }
    if let Some((part, inner)) = lhs.split_once('(').and_then(|(m, r)| Some((part_type(m)?, r.strip_suffix(')')?))) {
        if !name(inner) {
            return Err(format!("unsupported assignment target: {text}"));
        }
        // the rest of the variable stays
        let mask = match part.narrow {
            Some(bits) => E::Num(V::int(-(1i64 << bits))),
            None => E::Num(V::new(0xffff_ffff_0000_0000, 64, false)),
        };
        let kept = E::Bin("&".into(), Box::new(E::Var(inner.to_string())), Box::new(mask));
        let low = E::Cast(part, Box::new(parse_expr(&rhs)?));
        return Ok(Op::Assign(inner.to_string(), E::Bin("|".into(), Box::new(kept), Box::new(low))));
    }
    if !name(&lhs) {
        return Err(format!("unsupported assignment target: {text}"));
    }
    Ok(Op::Assign(lhs, parse_expr(&rhs)?))
}

/// `if (c) statement`: the condition and the statement, split at the parenthesis that closes the condition.
fn split_if(rest: &str) -> Option<(&str, &str)> {
    let body = rest.strip_prefix("if (")?;
    let mut depth = 1;
    for (i, c) in body.char_indices() {
        depth += match c {
            '(' => 1,
            ')' => -1,
            _ => 0,
        };
        if depth == 0 {
            return Some((&body[..i], body[i + 1..].trim()));
        }
    }
    None
}

fn parse_expr(s: &str) -> Result<E, String> {
    let mut p = P { t: tokenize(s)?, i: 0 };
    let e = p.expr(1)?;
    if p.i != p.t.len() {
        return Err(format!("trailing tokens in `{s}`"));
    }
    Ok(e)
}

#[derive(Debug, Clone)]
enum Op {
    Assign(String, E),
    Store(u8, E, E),
    Jz(E, usize),
    Jmp(usize),
    Ret(Option<E>),
    /// The value, the cases with their labels, and where to go on when none matches.
    Switch(E, Vec<(Vec<u32>, String)>, usize),
}

pub(super) struct Program {
    params: Vec<String>,
    code: Vec<Op>,
    labels: HashMap<String, usize>,
    var_types: HashMap<String, CT>,
    pub returns_value: bool,
    /// Width of the declared return type (32 for `int`, 64 for `__int64`).
    pub ret_w: u8,
}

enum Frame {
    If(usize),
    Else(usize),
    While(usize, usize),
    Do(usize),
    For(usize, usize, Option<(String, E)>),
    Switch,
    Body,
}

pub(super) fn compile(lines: &[String]) -> Result<Program, String> {
    let mut prog = Program {
        params: Vec::new(),
        code: Vec::new(),
        labels: HashMap::new(),
        var_types: HashMap::new(),
        returns_value: false,
        ret_w: 32,
    };
    let mut stack: Vec<Frame> = Vec::new();
    let mut cases: Vec<(Vec<u32>, String)> = Vec::new();
    let mut switch_op: Vec<usize> = Vec::new();
    let mut gotos: Vec<(usize, String)> = Vec::new();
    // `break;` in each open switch, to point past its end
    let mut breaks: Vec<Vec<usize>> = Vec::new();
    let mut started = false;
    let mut closed = false;
    for raw in lines {
        // a trailing comment (the register a local stands for) is not part of the statement
        let l = raw.find("//").map_or(raw.as_str(), |at| &raw[..at]).trim();
        if l.is_empty() {
            continue;
        }
        if !started {
            // `int f(int a1, int a2)` / `__int64 f(...)` / `void f()`
            if l.contains('(') && !l.ends_with(';') && l != "{" {
                prog.returns_value = !l.starts_with("void");
                prog.ret_w = if l.starts_with("__int64") { 64 } else { 32 };
                let args = l.split_once('(').unwrap().1.trim_end_matches(')');
                for a in args.split(',').map(str::trim).filter(|a| !a.is_empty()) {
                    let words: Vec<&str> = a.split([' ', '*']).filter(|w| !w.is_empty()).collect();
                    let name = words.last().ok_or("an empty parameter")?.to_string();
                    let ty = ctype(&words[..words.len() - 1]);
                    prog.var_types.insert(name.clone(), ty);
                    prog.params.push(name);
                }
                continue;
            }
            if l == "{" {
                started = true;
                stack.push(Frame::Body);
                continue;
            }
        }
        let here = prog.code.len();
        // `case 0: case 2:` in front of a `goto`, of another statement or of a body on the lines that follow
        let mut l = l;
        if l.starts_with("case ") {
            let mut nums = Vec::new();
            while let Some(x) = l.strip_prefix("case ") {
                let (n, tail) = x.split_once(':').ok_or("bad case")?;
                nums.push(n.trim().parse::<u32>().map_err(|_| "bad case number")?);
                l = tail.trim();
            }
            if let Some(label) = l.strip_prefix("goto ").and_then(|r| r.strip_suffix(';')) {
                cases.push((nums, label.trim().to_string()));
                continue;
            }
            let label = format!("case#{here}#{}", nums.first().ok_or("bad case")?);
            prog.labels.insert(label.clone(), here);
            cases.push((nums, label));
            if l.is_empty() {
                continue;
            }
        }
        if let Some(rest) = l.strip_suffix(';') {
            // declarations: `__int64 v1, v2;`, `unsigned v3;`
            let words: Vec<&str> = rest.split_whitespace().collect();
            let n = words.iter().take_while(|w| TYPE_WORDS.contains(w)).count();
            if n > 0 && !rest.contains('=') && !rest.contains('(') {
                let ty = ctype(&words[..n]);
                for v in words[n..].join(" ").split(',').map(|v| v.trim().trim_start_matches('*')) {
                    prog.var_types.insert(v.to_string(), ty);
                }
                continue;
            }
            if let Some(cond) = rest.strip_prefix("} while (").and_then(|r| r.strip_suffix(')')) {
                let Some(Frame::Do(start)) = stack.pop() else { return Err("} while without do".into()) };
                prog.code.push(Op::Jz(parse_expr(cond)?, prog.code.len() + 2));
                prog.code.push(Op::Jmp(start));
                continue;
            }
            if let Some(label) = rest.strip_prefix("goto ") {
                gotos.push((here, label.trim().to_string()));
                prog.code.push(Op::Jmp(0));
                continue;
            }
            if rest == "break" {
                if stack
                    .iter()
                    .rev()
                    .find(|f| matches!(f, Frame::Switch | Frame::While(..) | Frame::Do(_) | Frame::For(..)))
                    .is_none_or(|f| !matches!(f, Frame::Switch))
                {
                    return Err("break outside a switch".into());
                }
                breaks.last_mut().ok_or("switch bookkeeping")?.push(here);
                prog.code.push(Op::Jmp(0));
                continue;
            }
            if rest == "return" {
                prog.code.push(Op::Ret(None));
                continue;
            }
            if let Some(v) = rest.strip_prefix("return ") {
                prog.code.push(Op::Ret(Some(parse_expr(v)?)));
                continue;
            }
            if let Some(g) = rest.strip_prefix("if (").and_then(|r| r.split_once(") goto ")) {
                // `if (c) goto L;` jumps when c holds: Jz over a Jmp.
                prog.code.push(Op::Jz(parse_expr(g.0)?, here + 2));
                gotos.push((here + 1, g.1.trim().to_string()));
                prog.code.push(Op::Jmp(0));
                continue;
            }
            // `if (c) return v;`
            if let Some((cond, v)) = rest.strip_prefix("if (").and_then(|r| r.split_once(") return")) {
                prog.code.push(Op::Jz(parse_expr(cond)?, here + 2));
                prog.code.push(Op::Ret(if v.trim().is_empty() { None } else { Some(parse_expr(v.trim())?) }));
                continue;
            }
            if rest.contains("__asm") {
                return Err(format!("unsupported: {l}"));
            }
            // an assignment, alone or under a one-line `if`
            match split_if(rest) {
                Some((cond, statement)) => {
                    let op = simple(statement)?;
                    prog.code.push(Op::Jz(parse_expr(cond)?, here + 2));
                    prog.code.push(op);
                }
                None => prog.code.push(simple(rest)?),
            }
            continue;
        }
        if let Some(label) = l.strip_suffix(':') {
            prog.labels.insert(label.to_string(), here);
            continue;
        }
        if l == "}" {
            match stack.pop() {
                Some(Frame::If(j)) => {
                    let end = prog.code.len();
                    if let Op::Jz(_, t) = &mut prog.code[j] {
                        *t = end;
                    }
                }
                Some(Frame::Else(j)) => {
                    let end = prog.code.len();
                    prog.code[j] = Op::Jmp(end);
                }
                Some(Frame::While(start, j)) => {
                    prog.code.push(Op::Jmp(start));
                    let end = prog.code.len();
                    if let Op::Jz(_, t) = &mut prog.code[j] {
                        *t = end;
                    }
                }
                Some(Frame::For(start, j, step)) => {
                    if let Some((v, e)) = step {
                        prog.code.push(Op::Assign(v, e));
                    }
                    prog.code.push(Op::Jmp(start));
                    let end = prog.code.len();
                    if let Op::Jz(_, t) = &mut prog.code[j] {
                        *t = end;
                    }
                }
                Some(Frame::Switch) => {
                    let at = switch_op.pop().ok_or("switch bookkeeping")?;
                    let end = prog.code.len();
                    if let Op::Switch(_, c, after) = &mut prog.code[at] {
                        *c = std::mem::take(&mut cases);
                        // a switch of `goto`s only goes on behind its line; one with bodies, behind its brace
                        if end > at + 1 {
                            *after = end;
                        }
                    }
                    for b in breaks.pop().ok_or("switch bookkeeping")? {
                        prog.code[b] = Op::Jmp(end);
                    }
                }
                Some(Frame::Body) => closed = true,
                Some(Frame::Do(_)) => {}
                None => return Err("unbalanced braces".into()),
            }
            continue;
        }
        if l == "} else {" {
            let Some(Frame::If(j)) = stack.pop() else { return Err("else without if".into()) };
            let jmp = prog.code.len();
            prog.code.push(Op::Jmp(0));
            let end = prog.code.len();
            if let Op::Jz(_, t) = &mut prog.code[j] {
                *t = end;
            }
            stack.push(Frame::Else(jmp));
            continue;
        }
        if let Some(c) = l.strip_prefix("if (").and_then(|r| r.strip_suffix(") {")) {
            prog.code.push(Op::Jz(parse_expr(c)?, 0));
            stack.push(Frame::If(here));
            continue;
        }
        if let Some(c) = l.strip_prefix("while (").and_then(|r| r.strip_suffix(") {")) {
            prog.code.push(Op::Jz(parse_expr(c)?, 0));
            stack.push(Frame::While(here, here));
            continue;
        }
        if l == "do {" {
            stack.push(Frame::Do(here));
            continue;
        }
        if let Some(h) = l.strip_prefix("for (").and_then(|r| r.strip_suffix(") {")) {
            let parts: Vec<&str> = h.split(';').map(str::trim).collect();
            if parts.len() != 3 {
                return Err(format!("unsupported for: {l}"));
            }
            if let Some((v, e)) = parts[0].split_once(" = ") {
                prog.code.push(Op::Assign(v.trim().to_string(), parse_expr(e)?));
            }
            let start = prog.code.len();
            let j = prog.code.len();
            prog.code.push(Op::Jz(parse_expr(parts[1])?, 0));
            let step = if let Some((v, e)) = parts[2].split_once(" = ") {
                Some((v.trim().to_string(), parse_expr(e)?))
            } else if let Some(v) = parts[2].strip_suffix("++") {
                Some((v.to_string(), parse_expr(&format!("{v} + 1"))?))
            } else if let Some(v) = parts[2].strip_suffix("--") {
                Some((v.to_string(), parse_expr(&format!("{v} - 1"))?))
            } else if parts[2].is_empty() {
                None
            } else {
                return Err(format!("unsupported for step: {l}"));
            };
            stack.push(Frame::For(start, j, step));
            continue;
        }
        if let Some(e) = l.strip_prefix("switch (").and_then(|r| r.strip_suffix(") {")) {
            switch_op.push(here);
            prog.code.push(Op::Switch(parse_expr(e)?, Vec::new(), here + 1));
            breaks.push(Vec::new());
            stack.push(Frame::Switch);
            continue;
        }
        return Err(format!("unsupported line: {l}"));
    }
    if !closed || !stack.is_empty() {
        return Err("unbalanced braces at the end".into());
    }
    for (at, label) in gotos {
        let t = *prog.labels.get(&label).ok_or_else(|| format!("goto {label} without a label"))?;
        prog.code[at] = Op::Jmp(t);
    }
    for op in &mut prog.code {
        if let Op::Switch(_, cs, _) = op {
            for c in cs.iter() {
                if !prog.labels.contains_key(&c.1) {
                    return Err(format!("case goto {} without a label", c.1));
                }
            }
        }
    }
    Ok(prog)
}

impl Program {
    /// Whether every way out is a bare `return;` (or the end of the text).
    pub(super) fn returns_nothing(&self) -> bool {
        !self.code.iter().any(|o| matches!(o, Op::Ret(Some(_))))
    }
}

/// RAM the program may touch: reads and writes outside it are errors.
pub(super) struct Memory {
    range: std::ops::Range<u64>,
    bytes: HashMap<u64, u8>,
    /// Big-endian memory (MIPS, PowerPC).
    pub big: bool,
}

impl Memory {
    pub(super) fn new(start: u64, len: u64) -> Memory {
        Memory { range: start..start + len, bytes: HashMap::new(), big: false }
    }
    fn check(&self, addr: u64, size: u8) -> Result<(), String> {
        let last = addr.wrapping_add(size as u64 - 1);
        if self.range.contains(&addr) && self.range.contains(&last) {
            Ok(())
        } else {
            Err(format!("access outside RAM at {addr:#x}"))
        }
    }
    fn read(&self, addr: u64, size: u8) -> Result<u64, String> {
        self.check(addr, size)?;
        let at = |i: u64| if self.big { u64::from(size) - 1 - i } else { i };
        Ok((0..size as u64).fold(0u64, |a, i| a | u64::from(*self.bytes.get(&(addr + i)).unwrap_or(&0)) << (8 * at(i))))
    }
    pub(super) fn write(&mut self, addr: u64, size: u8, v: u64) -> Result<(), String> {
        self.check(addr, size)?;
        for i in 0..size as u64 {
            let at = if self.big { u64::from(size) - 1 - i } else { i };
            self.bytes.insert(addr + i, (v >> (8 * at)) as u8);
        }
        Ok(())
    }
}

fn eval(e: &E, vars: &HashMap<String, V>, mem: &Memory) -> Result<V, String> {
    Ok(match e {
        E::Num(v) => *v,
        E::Var(n) => match vars.get(n) {
            Some(v) => *v,
            // A scratch register's value on entry is undefined: a function that only uses part of it (`setae al`
            // then a result of 8 bits) reads the rest without depending on it. It is 0 here; if the function did
            // depend on it, the result would differ from the machine's.
            None if ["rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"]
                .contains(&n.as_str()) =>
            {
                V::new(0, 64, false)
            }
            None => return Err(format!("read of {n} before it is set")),
        },
        E::Un(op, a) => {
            let a = eval(a, vars, mem)?;
            // integer promotion: narrower than int becomes int (everything here is at least 32 bits)
            match op {
                '-' => V::new(a.v.wrapping_neg(), a.w, a.unsigned),
                '~' => V::new(!a.v, a.w, a.unsigned),
                'c' => V::int(i64::from((a.v as u32).leading_zeros())),
                'C' => V::int(i64::from(a.conv(64, a.unsigned).v.leading_zeros())),
                _ => V::int(i64::from(a.v == 0)),
            }
        }
        E::Cond(c, a, b) => {
            let taken = eval(c, vars, mem)?.v != 0;
            let chosen = eval(if taken { a } else { b }, vars, mem)?;
            // the result has the type both branches are converted to (the unchosen one is only typed, never read)
            let other = eval(if taken { b } else { a }, vars, mem).ok();
            match other {
                Some(o) if o.w > chosen.w => chosen.conv(o.w, o.unsigned),
                Some(o) if o.w == chosen.w && o.unsigned => chosen.conv(o.w, true),
                _ => chosen,
            }
        }
        E::Cast(ty, a) => {
            let a = eval(a, vars, mem)?;
            match ty.narrow {
                Some(bits) => ty.narrowed(a.v, bits),
                None => a.conv(ty.w, ty.unsigned),
            }
        }
        E::Load(size, signed, a) => {
            let addr = eval(a, vars, mem)?.v;
            let raw = mem.read(addr, *size)?;
            match size {
                // narrow values promote to int: zero- or sign-extended by the type
                1 if *signed => V::new(raw as u8 as i8 as u64, 32, false),
                2 if *signed => V::new(raw as u16 as i16 as u64, 32, false),
                1 | 2 => V::new(raw, 32, false),
                4 => V::new(raw, 32, !*signed),
                _ => V::new(raw, 64, !*signed),
            }
        }
        E::Bin(op, a, b) => {
            // && and || short-circuit
            if op == "&&" || op == "||" {
                let x = eval(a, vars, mem)?.v != 0;
                if (op == "&&" && !x) || (op == "||" && x) {
                    return Ok(V::int(i64::from(x)));
                }
                return Ok(V::int(i64::from(eval(b, vars, mem)?.v != 0)));
            }
            let (x, y) = (eval(a, vars, mem)?, eval(b, vars, mem)?);
            let bool_v = |c: bool| V::int(i64::from(c));
            // the high half of a 64-bit product (the operands are converted to 64 bits first)
            if op == "umulh" {
                return Ok(V::new(((u128::from(x.conv(64, true).v) * u128::from(y.conv(64, true).v)) >> 64) as u64, 64, true));
            }
            if op == "mulh" {
                let (p, q) = (i128::from(x.conv(64, false).signed()), i128::from(y.conv(64, false).signed()));
                return Ok(V::new(((p * q) >> 64) as u64, 64, false));
            }
            if op == "<<" || op == ">>" {
                // The result has the type of the left operand; a count of its width or more is undefined.
                if y.v >= x.w as u64 {
                    return Err(format!("shift by {} is undefined in C", y.v));
                }
                let r = match (op.as_str(), x.unsigned) {
                    ("<<", _) => x.v << y.v,
                    (_, true) => x.v >> y.v,
                    (_, false) => (x.signed() >> y.v) as u64,
                };
                return Ok(V::new(r, x.w, x.unsigned));
            }
            // the usual arithmetic conversions
            let w = x.w.max(y.w);
            let unsigned = if x.w == y.w {
                x.unsigned || y.unsigned
            } else if x.w > y.w {
                x.unsigned
            } else {
                y.unsigned
            };
            let (x, y) = (x.conv(w, unsigned), y.conv(w, unsigned));
            let (sx, sy) = (x.signed(), y.signed());
            match op.as_str() {
                "+" => V::new(x.v.wrapping_add(y.v), w, unsigned),
                "-" => V::new(x.v.wrapping_sub(y.v), w, unsigned),
                "*" => V::new(x.v.wrapping_mul(y.v), w, unsigned),
                "/" | "%" => {
                    if y.v == 0 {
                        // Undefined in C; the machine gives 0 (Cortex-M and AArch64 do not trap).
                        return Ok(V::new(0, w, unsigned));
                    }
                    let r = match (unsigned, op.as_str()) {
                        (true, "/") => x.v / y.v,
                        (true, _) => x.v % y.v,
                        (false, "/") => sx.wrapping_div(sy) as u64,
                        (false, _) => sx.wrapping_rem(sy) as u64,
                    };
                    V::new(r, w, unsigned)
                }
                "&" => V::new(x.v & y.v, w, unsigned),
                "|" => V::new(x.v | y.v, w, unsigned),
                "^" => V::new(x.v ^ y.v, w, unsigned),
                "==" => bool_v(x.v == y.v),
                "!=" => bool_v(x.v != y.v),
                "<" => bool_v(if unsigned { x.v < y.v } else { sx < sy }),
                "<=" => bool_v(if unsigned { x.v <= y.v } else { sx <= sy }),
                ">" => bool_v(if unsigned { x.v > y.v } else { sx > sy }),
                ">=" => bool_v(if unsigned { x.v >= y.v } else { sx >= sy }),
                other => return Err(format!("operator {other}")),
            }
        }
    })
}

/// Runs the program with `args` as its parameters (converted to their declared types); returns its result
/// (`None` for `return;`).
pub(super) fn run(p: &Program, args: &[u64], mem: &mut Memory) -> Result<Option<V>, String> {
    let mut vars: HashMap<String, V> = HashMap::new();
    // `r8` to `r12` of a program without 64-bit variables are ARM's: 32 bits (see `eval` for why they are read at all).
    if !p.var_types.is_empty() && p.var_types.values().all(|t| t.w == 32) {
        vars.extend((8..=12).map(|r| (format!("r{r}"), V::new(0, 32, false))));
    }
    for (k, name) in p.params.iter().enumerate() {
        let ty = p.var_types.get(name).copied().unwrap_or(CT { w: 32, unsigned: false, narrow: None, narrow_signed: false });
        let raw = *args.get(k).ok_or("more parameters than inputs")?;
        vars.insert(name.clone(), V::new(raw, ty.w, ty.unsigned));
    }
    let (mut pc, mut steps) = (0usize, 0u32);
    while pc < p.code.len() {
        steps += 1;
        if steps > 200_000 {
            return Err("did not finish".into());
        }
        match &p.code[pc] {
            Op::Assign(n, e) => {
                let v = eval(e, &vars, mem)?;
                // A variable keeps its declared type: the value is converted to it.
                let v = match p.var_types.get(n) {
                    Some(ty) => match ty.narrow {
                        Some(bits) => ty.narrowed(v.v, bits),
                        None => v.conv(ty.w, ty.unsigned),
                    },
                    None => v,
                };
                vars.insert(n.clone(), v);
                pc += 1;
            }
            Op::Store(size, a, e) => {
                let (addr, v) = (eval(a, &vars, mem)?.v, eval(e, &vars, mem)?);
                // Assigning to a `uint64_t` lvalue converts the value: an `int` is sign-extended.
                let bits = if *size == 8 { v.conv(64, true).v } else { v.v };
                mem.write(addr, *size, bits)?;
                pc += 1;
            }
            Op::Jz(c, t) => pc = if eval(c, &vars, mem)?.v == 0 { *t } else { pc + 1 },
            Op::Jmp(t) => pc = *t,
            Op::Ret(e) => return e.as_ref().map(|e| eval(e, &vars, mem)).transpose(),
            Op::Switch(e, cases, after) => {
                let x = eval(e, &vars, mem)?.v as u32;
                match cases.iter().find(|(n, _)| n.contains(&x)) {
                    Some((_, l)) => pc = p.labels[l],
                    None => pc = *after,
                }
            }
        }
    }
    Ok(None)
}

// ------------------------------------------------------------------------------------------------
// Tests
// ------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::firmware::RawOptions;

    fn c_text(lines: &[crate::PseudoLine]) -> Vec<String> {
        lines.iter().map(|l| l.tokens.iter().map(|t| t.t.as_str()).collect::<String>()).collect()
    }

    fn run_text(text: &str, args: &[u32]) -> Result<Option<u32>, String> {
        let lines: Vec<String> = text.lines().map(str::to_string).collect();
        let args: Vec<u64> = args.iter().map(|a| u64::from(*a)).collect();
        run(&compile(&lines)?, &args, &mut Memory::new(u64::from(RAM), 0x10000)).map(|r| r.map(|v| v.v as u32))
    }

    #[test]
    fn the_interpreter_follows_c_semantics() {
        let t =
            "int f(int a1, int a2)\n{\n  int v1;\n  if (a1 > a2) {\n    v1 = a1 - a2;\n  } else {\n    v1 = a2 >> 1;\n  }\n  return v1;\n}";
        assert_eq!(run_text(t, &[9, 4]), Ok(Some(5)));
        assert_eq!(run_text(t, &[0xffff_fff0, 0xffff_fff0]), Ok(Some(0xffff_fff8)), "`>>` on an int is arithmetic");
        let u = "int f(int a1)\n{\n  return (unsigned)a1 >> 4;\n}";
        assert_eq!(run_text(u, &[0xf000_0000]), Ok(Some(0x0f00_0000)));
        let l =
            "int f(int a1)\n{\n  int v1;\n  v1 = 0;\n  do {\n    v1 = v1 + a1;\n    a1 = a1 - 1;\n  } while (a1 != 0);\n  return v1;\n}";
        assert_eq!(run_text(l, &[4]), Ok(Some(10)));
        let g = "int f(int a1)\n{\n  if (a1 == 0) goto loc_1;\n  return 7;\nloc_1:\n  return 9;\n}";
        assert_eq!((run_text(g, &[0]), run_text(g, &[1])), (Ok(Some(9)), Ok(Some(7))));
        let m = "int f(int a1)\n{\n  *(uint32_t *)(a1) = 0x12345678;\n  return *(uint8_t *)(a1 + 1);\n}";
        assert_eq!(run_text(m, &[RAM + 8]), Ok(Some(0x56)));
        assert!(run_text("int f()\n{\n  return 1 << 40;\n}", &[]).is_err());
        assert!(compile(&["int f()".into(), "{".into(), "  x = __asm(\"nop\");".into(), "}".into()]).is_err());
    }

    #[test]
    fn the_assembler_matches_the_disassembler() {
        // A few encodings checked against what the decoder reads back.
        use yaxpeax_arch::{Decoder as _, U8Reader};
        let d = yaxpeax_arm::armv7::InstDecoder::default_thumb();
        let text = |h: u16| d.decode(&mut U8Reader::new(&h.to_le_bytes())).unwrap().to_string();
        assert_eq!(text(movs_imm(1, 7)), "movs r1, 0x7");
        assert_eq!(text(add_sub_reg(false, 0, 1, 2)), "adds r0, r1, r2");
        assert_eq!(text(add_sub_reg(true, 2, 0, 1)), "subs r2, r0, r1");
        assert_eq!(text(shift_imm(1, 0, 1, 3)), "lsrs r0, r1, 0x3");
        assert_eq!(text(mem(LDR, 0, 3, 2)), "ldr r0, [r3, 0x8]");
        assert_eq!(text(mem(STRB, 1, 3, 5)), "strb r1, [r3, 0x5]");
        assert_eq!(text(alu(12, 0, 1)), "orrs r0, r1");
        assert_eq!(text(cmp_imm(2, 9)), "cmp r2, 0x9");
        assert_eq!(text(BX_LR), "bx lr");
    }

    #[test]
    fn thumb_pseudocode_matches_qemu() {
        if std::env::var_os("PARANOIA_QEMU").is_none() {
            eprintln!("skipped: PARANOIA_QEMU is not set");
            return;
        }
        let n: usize = std::env::var("PARANOIA_QEMU_FUNCS").ok().and_then(|v| v.parse().ok()).unwrap_or(120);
        let seed: u64 = std::env::var("PARANOIA_QEMU_SEED").ok().and_then(|v| v.parse().ok()).unwrap_or(0x7a3c_91d5_2b4e_6f08);
        let mut rng = Rng(seed);
        // `PARANOIA_QEMU_IT=1` adds `it` blocks (conditional instructions) to the generated functions.
        let it_blocks = std::env::var_os("PARANOIA_QEMU_IT").is_some();
        let funcs: Vec<Vec<u16>> = (0..n).map(|_| Gen { rng: &mut rng, r4: false, it_blocks }.function()).collect();
        // Inputs: edge values and random ones; r3 is the address of the scratch buffer.
        let edge = [0u32, 1, 2, 3, 7, 0x7f, 0x80, 0xff, 0x100, 0x7fff_ffff, 0x8000_0000, 0xffff_ffff, 0xffff_fffe, 0x1234_5678];
        let cases: Vec<[u32; 4]> = (0..10)
            .map(|k| {
                let pick = |rng: &mut Rng| if rng.chance(60) { edge[rng.below(edge.len())] } else { rng.next() as u32 };
                [if k == 0 { 0 } else { pick(&mut rng) }, if k == 1 { 1 } else { pick(&mut rng) }, pick(&mut rng), BUF]
            })
            .collect();
        let opts = RawOptions::for_arch("thumb", 0).unwrap();
        let (mut ok, mut wrong, mut skipped, mut void) = (0usize, 0usize, 0usize, 0usize);
        let mut reasons: HashMap<String, usize> = HashMap::new();
        let mut shown = 0;
        // One image holds at most ~200 functions (the driver calls each with every input set).
        for chunk in funcs.chunks(120) {
            let image = build_image(chunk, &cases);
            if let Ok(keep) = std::env::var("PARANOIA_QEMU_KEEP") {
                std::fs::write(keep, &image.bytes).unwrap();
            }
            let expect: Vec<u32> = run_qemu(
                &std::env::var("PARANOIA_QEMU").unwrap(),
                &image.bytes,
                chunk.len() * cases.len(),
                &["-M", "lm3s6965evb"],
                "-kernel {}",
                8,
            )
            .expect("QEMU")
            .into_iter()
            .map(|w| w as u32)
            .collect();
            let mut bin = crate::Binary::load_raw("qemu.bin", image.bytes.clone(), &opts).unwrap();
            bin.analyze();
            for (fi, &addr) in image.funcs.iter().enumerate() {
                let listing = chunk[fi].iter().map(|h| format!("{h:04x}")).collect::<Vec<_>>().join(" ");
                let Some(pc) = bin.pseudocode(addr as u64) else {
                    skipped += 1;
                    *reasons.entry("no pseudocode".into()).or_default() += 1;
                    continue;
                };
                let lines = c_text(&pc.lines);
                let prog = match compile(&lines) {
                    Ok(p) => p,
                    Err(e) => {
                        skipped += 1;
                        *reasons.entry(format!("cannot read the C: {}", e.split(':').next().unwrap_or(""))).or_default() += 1;
                        if shown < 3 {
                            shown += 1;
                            eprintln!(
                                "--- skipped ({e}): {listing}
{}",
                                lines.join(
                                    "
"
                                )
                            );
                        }
                        continue;
                    }
                };
                // The driver clears the buffer before every function and the cases run in order, so each function
                // gets fresh memory that persists across its cases, on both sides.
                let mut function_ok = true;
                let mut mem = Memory::new(u64::from(RAM), 0x10000);
                let mut detail = String::new();
                for (ci, case) in image.cases.iter().enumerate() {
                    let want = expect[fi * image.cases.len() + ci];
                    let args: Vec<u64> = case.iter().map(|a| u64::from(*a)).collect();
                    let got = match run(&prog, &args, &mut mem) {
                        Ok(Some(v)) => Some(v.v as u32),
                        Ok(None) if !prog.returns_value => {
                            // The pseudocode says the function returns nothing: r0 was not written last, so the return
                            // value is a guess and not comparable; its memory effects still replay.
                            void += 1;
                            continue;
                        }
                        Ok(None) => None,
                        Err(e) => {
                            detail = format!("case {ci} {case:x?}: {e}");
                            function_ok = false;
                            *reasons.entry(format!("C failed: {}", e.split(' ').take(3).collect::<Vec<_>>().join(" "))).or_default() += 1;
                            break;
                        }
                    };
                    if got != Some(want) {
                        detail = format!("case {ci} {case:x?}: machine {want:#x}, C {got:x?}");
                        function_ok = false;
                        *reasons.entry("different result".into()).or_default() += 1;
                        break;
                    }
                }
                if function_ok {
                    ok += 1;
                } else {
                    wrong += 1;
                    if shown < 6 {
                        shown += 1;
                        eprintln!(
                            "--- MISMATCH {detail}
    code: {listing}
{}",
                            lines.join(
                                "
"
                            )
                        );
                    }
                }
            }
        }
        let with_it = funcs.iter().filter(|f| f.iter().any(|h| h & 0xff00 == 0xbf00 && h & 0x000f != 0)).count();
        eprintln!(
            "Thumb vs QEMU: {n} functions ({with_it} with it blocks), {} cases each: {ok} agree, {wrong} differ, {skipped} not comparable ({void} void case runs skipped); {reasons:?}",
            cases.len()
        );
        assert_eq!(wrong, 0, "pseudocode and machine code disagree");
    }
}
