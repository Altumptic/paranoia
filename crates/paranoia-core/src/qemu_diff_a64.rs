//! The same comparison as `qemu_diff` for AArch64 (64-bit registers): random functions run in QEMU's `virt`
//! machine (`qemu-system-aarch64`, Cortex-A57) and, as the text of their pseudocode, in the C interpreter; every
//! result must agree. See `docs/VERIFICATION.md`.
//!
//! The functions use the 64-bit (`x`) forms. The 32-bit (`w`) forms are not generated: the pseudocode does not
//! yet say which width an operation had (`cmp w0, #0` and `cmp x0, #0` are the same comparison there), so they
//! cannot be compared. Run with `PARANOIA_QEMU_A64` naming `qemu-system-aarch64` (see `qemu_diff` for the WSL
//! variables); `PARANOIA_QEMU_FUNCS` and `PARANOIA_QEMU_SEED` work as there.

use std::collections::HashMap;

use super::qemu_diff::{compile, run, run_qemu, Memory, Rng};

// ------------------------------------------------------------------------------------------------
// Encoders (64-bit forms)
// ------------------------------------------------------------------------------------------------

const XZR: u32 = 31;

fn movz(rd: u32, imm16: u32, hw: u32) -> u32 {
    0xD280_0000 | hw << 21 | (imm16 & 0xffff) << 5 | rd
}
fn movk(rd: u32, imm16: u32, hw: u32) -> u32 {
    0xF280_0000 | hw << 21 | (imm16 & 0xffff) << 5 | rd
}
/// `rd = v`, from a `movz` and `movk`s of the non-zero 16-bit pieces.
fn mov64(rd: u32, v: u64) -> Vec<u32> {
    let mut out = vec![movz(rd, v as u32 & 0xffff, 0)];
    for hw in 1..4 {
        let piece = (v >> (16 * hw)) as u32 & 0xffff;
        if piece != 0 {
            out.push(movk(rd, piece, hw));
        }
    }
    out
}
fn add_sub_imm(sub: bool, set: bool, rd: u32, rn: u32, imm12: u32) -> u32 {
    0x9100_0000 | (sub as u32) << 30 | (set as u32) << 29 | imm12 << 10 | rn << 5 | rd
}
/// `add`/`sub`/`adds`/`subs rd, rn, rm, <shift> #amt` (shift LSL 0, LSR 1, ASR 2).
fn add_sub_reg(sub: bool, set: bool, rd: u32, rn: u32, rm: u32, shift: u32, amt: u32) -> u32 {
    0x8B00_0000 | (sub as u32) << 30 | (set as u32) << 29 | shift << 22 | rm << 16 | amt << 10 | rn << 5 | rd
}
/// `and`/`orr`/`eor`/`ands` (opc 0..3), `n` inverts rm (`bic`, `orn`, `eon`, `bics`).
fn logic_reg(opc: u32, n: bool, rd: u32, rn: u32, rm: u32, shift: u32, amt: u32) -> u32 {
    0x8A00_0000 | opc << 29 | shift << 22 | (n as u32) << 21 | rm << 16 | amt << 10 | rn << 5 | rd
}
fn ubfm(rd: u32, rn: u32, immr: u32, imms: u32) -> u32 {
    0xD340_0000 | immr << 16 | imms << 10 | rn << 5 | rd
}
fn sbfm(rd: u32, rn: u32, immr: u32, imms: u32) -> u32 {
    0x9340_0000 | immr << 16 | imms << 10 | rn << 5 | rd
}
fn madd(sub: bool, rd: u32, rn: u32, rm: u32, ra: u32) -> u32 {
    0x9B00_0000 | (sub as u32) << 15 | rm << 16 | ra << 10 | rn << 5 | rd
}
fn div(signed: bool, rd: u32, rn: u32, rm: u32) -> u32 {
    0x9AC0_0800 | (signed as u32) << 10 | rm << 16 | rn << 5 | rd
}
/// Load/store with an unsigned scaled offset: `size` 0 byte, 1 half, 2 word, 3 double; `opc` 0 store, 1 load,
/// 2 load sign-extended to 64 bits.
fn ldst(size: u32, opc: u32, rt: u32, rn: u32, slot: u32) -> u32 {
    0x3900_0000 | size << 30 | opc << 22 | slot << 10 | rn << 5 | rt
}
fn ldp_stp(load: bool, rt: u32, rt2: u32, rn: u32, byte_off: i32) -> u32 {
    (if load { 0xA940_0000 } else { 0xA900_0000 }) | (((byte_off / 8) as u32) & 0x7f) << 15 | rt2 << 10 | rn << 5 | rt
}
/// The 32-bit (`w`) form of a data-processing encoding: `sf` cleared.
fn w(inst: u32) -> u32 {
    inst & 0x7fff_ffff
}
fn ubfm_w(rd: u32, rn: u32, immr: u32, imms: u32) -> u32 {
    0x5300_0000 | immr << 16 | imms << 10 | rn << 5 | rd
}
fn sbfm_w(rd: u32, rn: u32, immr: u32, imms: u32) -> u32 {
    0x1300_0000 | immr << 16 | imms << 10 | rn << 5 | rd
}
/// `lslv`/`lsrv`/`asrv` (op 0, 1, 2): shift by a register.
fn shift_reg(op: u32, rd: u32, rn: u32, rm: u32) -> u32 {
    0x9AC0_2000 | op << 10 | rm << 16 | rn << 5 | rd
}
const RET: u32 = 0xD65F_03C0;
const STP_FRAME: u32 = 0xA9BF_7BFD; // stp x29, x30, [sp, #-16]!
const LDP_FRAME: u32 = 0xA8C1_7BFD; // ldp x29, x30, [sp], #16
fn bcond(cond: u32, skip: usize) -> u32 {
    0x5400_0000 | ((skip as u32 + 1) & 0x7ffff) << 5 | cond
}
fn b_back(insns: usize) -> u32 {
    0x1400_0000 | (-(insns as i32) as u32 & 0x03ff_ffff)
}
fn b_fwd(skip: usize) -> u32 {
    0x1400_0000 | (skip as u32 + 1)
}
fn bl(from: u32, to: u32) -> u32 {
    0x9400_0000 | ((to.wrapping_sub(from) as i32 >> 2) as u32 & 0x03ff_ffff)
}
fn cbz(nonzero: bool, rt: u32, skip: usize) -> u32 {
    0xB400_0000 | (nonzero as u32) << 24 | ((skip as u32 + 1) & 0x7ffff) << 5 | rt
}
fn tbz(nonzero: bool, rt: u32, bit: u32, skip: usize) -> u32 {
    0x3600_0000 | (bit >> 5) << 31 | (nonzero as u32) << 24 | (bit & 31) << 19 | ((skip as u32 + 1) & 0x3fff) << 5 | rt
}

// ------------------------------------------------------------------------------------------------
// The generator
// ------------------------------------------------------------------------------------------------

const COND_EQ: u32 = 0;
const COND_NE: u32 = 1;
const COND_MI: u32 = 4;
const COND_PL: u32 = 5;
/// After a compare every condition except overflow set / clear (the pseudocode writes `__flags_o`).
const ALL_CONDS: [u32; 12] = [0, 1, 2, 3, 4, 5, 8, 9, 10, 11, 12, 13];

struct Gen<'a> {
    rng: &'a mut Rng,
    /// Inside a counting loop: no second loop (they share the counter x9).
    in_loop: bool,
}

impl Gen<'_> {
    /// Destinations: x0-x2 and the temporaries x6, x7; sources add x3 (the buffer pointer).
    fn dst(&mut self) -> u32 {
        [0, 1, 2, 6, 7][self.rng.below(5)]
    }
    fn src(&mut self) -> u32 {
        [0, 1, 2, 3, 6, 7][self.rng.below(6)]
    }

    fn plain(&mut self) -> Vec<u32> {
        if self.rng.chance(40) {
            return self.plain_w();
        }
        let (rd, rn, rm) = (self.dst(), self.src(), self.src());
        let (shift, amt) = if self.rng.chance(35) { (self.rng.below(3) as u32, 1 + self.rng.below(63) as u32) } else { (0, 0) };
        match self.rng.below(100) {
            0..=7 => vec![movz(rd, self.rng.next() as u32, self.rng.below(4) as u32)],
            8..=10 => vec![movk(rd, self.rng.next() as u32, self.rng.below(4) as u32)],
            11..=20 => vec![add_sub_reg(false, false, rd, rn, rm, shift, amt)],
            21..=28 => vec![add_sub_reg(true, false, rd, rn, rm, shift, amt)],
            29..=36 => vec![add_sub_imm(self.rng.chance(50), false, rd, rn, self.rng.below(4096) as u32)],
            37..=48 => {
                let (opc, n) = [(0, false), (1, false), (2, false), (0, true), (1, true), (2, true)][self.rng.below(6)];
                vec![logic_reg(opc, n, rd, rn, rm, shift, amt)]
            }
            49..=57 => {
                let n = 1 + self.rng.below(63) as u32;
                vec![match self.rng.below(3) {
                    0 => ubfm(rd, rn, 64 - n, 63 - n), // lsl
                    1 => ubfm(rd, rn, n, 63),          // lsr
                    _ => sbfm(rd, rn, n, 63),          // asr
                }]
            }
            58..=62 => {
                // bit-field extract and the extends: ubfx, sbfx, sxtw, sxtb, sxth, uxtb, uxth
                let (lsb, width) =
                    [(0, 8), (0, 16), (0, 32), (self.rng.below(32) as u32, 1 + self.rng.below(24) as u32)][self.rng.below(4)];
                vec![if self.rng.chance(50) { ubfm(rd, rn, lsb, lsb + width - 1) } else { sbfm(rd, rn, lsb, lsb + width - 1) }]
            }
            63..=68 => vec![madd(self.rng.chance(30), rd, rn, rm, if self.rng.chance(50) { XZR } else { self.src() })],
            69..=72 => vec![div(self.rng.chance(50), rd, rn, rm)],
            73..=75 => vec![add_sub_reg(true, false, rd, XZR, rm, 0, 0)], // neg
            76..=77 => vec![logic_reg(1, true, rd, XZR, rm, 0, 0)],       // mvn
            78..=79 => vec![logic_reg(1, false, rd, XZR, rm, 0, 0)],      // mov rd, rm
            // loads and stores through the buffer pointer x3, aligned
            80..=84 => vec![ldst(3, 1, rd, 3, self.rng.below(8) as u32)],
            85..=88 => vec![ldst(3, 0, rn, 3, self.rng.below(8) as u32)],
            89..=91 => vec![ldst(self.rng.below(3) as u32, 1, rd, 3, self.rng.below(8) as u32)],
            92..=94 => vec![ldst(self.rng.below(3) as u32, 0, rn, 3, self.rng.below(8) as u32)],
            95..=97 => {
                // sign-extending loads: ldrsb, ldrsh, ldrsw into an x register
                let size = self.rng.below(3) as u32;
                vec![ldst(size, 2, rd, 3, self.rng.below(8) as u32)]
            }
            _ => {
                let off = 16 * self.rng.below(4) as i32;
                if self.rng.chance(50) {
                    vec![ldp_stp(true, rd, if rd == 0 { 1 } else { 0 }, 3, off)]
                } else {
                    vec![ldp_stp(false, rn, rm, 3, off)]
                }
            }
        }
    }

    /// A 32-bit (`w`) form, or a register shift (either width): the instructions whose width the pseudocode must say.
    fn plain_w(&mut self) -> Vec<u32> {
        let (rd, rn, rm) = (self.dst(), self.src(), self.src());
        let (shift, amt) = if self.rng.chance(35) { (self.rng.below(3) as u32, 1 + self.rng.below(31) as u32) } else { (0, 0) };
        match self.rng.below(100) {
            0..=5 => vec![w(movz(rd, self.rng.next() as u32, self.rng.below(2) as u32))],
            6..=8 => vec![w(movk(rd, self.rng.next() as u32, self.rng.below(2) as u32))],
            9..=18 => vec![w(add_sub_reg(self.rng.chance(50), false, rd, rn, rm, shift, amt))],
            19..=24 => vec![w(add_sub_imm(self.rng.chance(50), false, rd, rn, self.rng.below(4096) as u32))],
            25..=34 => {
                let (opc, n) = [(0, false), (1, false), (2, false), (0, true), (1, true), (2, true)][self.rng.below(6)];
                vec![w(logic_reg(opc, n, rd, rn, rm, shift, amt))]
            }
            35..=43 => {
                let n = 1 + self.rng.below(31) as u32;
                vec![match self.rng.below(3) {
                    0 => ubfm_w(rd, rn, 32 - n, 31 - n), // lsl
                    1 => ubfm_w(rd, rn, n, 31),          // lsr
                    _ => sbfm_w(rd, rn, n, 31),          // asr
                }]
            }
            44..=50 => {
                // ubfx, sbfx, uxtb, uxth, sxtb, sxth
                let (lsb, width) = [(0, 8), (0, 16), (self.rng.below(16) as u32, 1 + self.rng.below(16) as u32)][self.rng.below(3)];
                vec![if self.rng.chance(50) { ubfm_w(rd, rn, lsb, lsb + width - 1) } else { sbfm_w(rd, rn, lsb, lsb + width - 1) }]
            }
            51..=56 => vec![w(madd(self.rng.chance(30), rd, rn, rm, if self.rng.chance(50) { XZR } else { self.src() }))],
            57..=60 => vec![w(div(self.rng.chance(50), rd, rn, rm))],
            61..=63 => vec![w(add_sub_reg(true, false, rd, XZR, rm, 0, 0))],
            64..=65 => vec![w(logic_reg(1, true, rd, XZR, rm, 0, 0))],
            66..=67 => vec![w(logic_reg(1, false, rd, XZR, rm, 0, 0))],
            // shifts by a register, in both widths: the amount is taken modulo the width
            68..=84 => {
                let inst = shift_reg(self.rng.below(3) as u32, rd, rn, rm);
                vec![if self.rng.chance(50) { w(inst) } else { inst }]
            }
            // sign-extending loads into a w register
            85..=92 => vec![ldst(self.rng.below(2) as u32, 3, rd, 3, self.rng.below(8) as u32)],
            // loads into a w register (zero-extended), and stores of the low half of a register
            _ => vec![ldst(2, 1, rd, 3, self.rng.below(8) as u32)],
        }
    }

    /// A compare (or a flag-setting instruction) and the conditions that may follow it.
    fn test(&mut self) -> (Vec<u32>, Vec<u32>) {
        let rn = self.src();
        let narrow = self.rng.chance(40);
        let to_w = |inst: u32| if narrow { w(inst) } else { inst };
        let no_sign =
            |conds: &[u32]| -> Vec<u32> { conds.iter().copied().filter(|c| !narrow || (*c != COND_MI && *c != COND_PL)).collect() };
        match self.rng.below(5) {
            0 => (vec![to_w(add_sub_imm(true, true, XZR, rn, self.rng.below(4096) as u32))], no_sign(&ALL_CONDS)),
            1 | 2 => (vec![to_w(add_sub_reg(true, true, XZR, rn, self.src(), 0, 0))], no_sign(&ALL_CONDS)),
            3 => (vec![to_w(logic_reg(3, false, XZR, rn, self.src(), 0, 0))], vec![COND_EQ, COND_NE, COND_MI, COND_PL]),
            _ => {
                let rd = self.dst();
                let m = self.src();
                (vec![to_w(add_sub_reg(self.rng.chance(50), true, rd, rn, m, 0, 0))], vec![COND_EQ, COND_NE, COND_MI, COND_PL])
            }
        }
    }

    fn block(&mut self, len: usize, depth: usize) -> Vec<u32> {
        let mut code = Vec::new();
        for _ in 0..len {
            match if depth == 0 { 0 } else { self.rng.below(14) } {
                0..=6 => code.extend(self.plain()),
                7 | 8 => {
                    let (t, conds) = self.test();
                    let cond = conds[self.rng.below(conds.len())];
                    let n = 1 + self.rng.below(3);
                    let body = self.block(n, depth - 1);
                    code.extend(t);
                    code.push(bcond(cond, body.len()));
                    code.extend(body);
                }
                9 | 10 => {
                    let (t, conds) = self.test();
                    let cond = conds[self.rng.below(conds.len())];
                    let (na, ne) = (1 + self.rng.below(3), 1 + self.rng.below(3));
                    let (a, e) = (self.block(na, depth - 1), self.block(ne, depth - 1));
                    code.extend(t);
                    code.push(bcond(cond, a.len() + 1));
                    code.extend(a);
                    code.push(b_fwd(e.len()));
                    code.extend(e);
                }
                11 => {
                    // cbz / cbnz / tbz / tbnz over a body
                    let n = 1 + self.rng.below(3);
                    let body = self.block(n, depth - 1);
                    let rt = self.src();
                    code.push(match self.rng.below(4) {
                        0 => cbz(false, rt, body.len()),
                        1 => cbz(true, rt, body.len()),
                        2 => w(cbz(self.rng.chance(50), rt, body.len())),
                        _ => tbz(self.rng.chance(50), rt, self.rng.below(64) as u32, body.len()),
                    });
                    code.extend(body);
                }
                _ if self.in_loop => code.extend(self.plain()),
                _ => {
                    // a counting loop on x9, which the body leaves alone (it only writes x0-x2, x6, x7)
                    let n = 1 + self.rng.below(4) as u32;
                    let k = 1 + self.rng.below(3);
                    self.in_loop = true;
                    let body = self.block(k, depth - 1);
                    self.in_loop = false;
                    code.push(movz(9, n, 0));
                    if self.rng.chance(50) {
                        // do { body; x9--; } while (x9 != 0)
                        let len = body.len();
                        code.extend(body);
                        code.push(add_sub_imm(true, true, 9, 9, 1));
                        code.push(0x5400_0000 | ((-(len as i32 + 1)) as u32 & 0x7ffff) << 5 | COND_NE);
                    } else {
                        // while (x9 != 0) { body; x9--; }
                        let len = body.len();
                        code.push(cbz(false, 9, len + 2));
                        code.extend(body);
                        code.push(add_sub_imm(true, false, 9, 9, 1));
                        code.push(b_back(len + 2));
                    }
                }
            }
        }
        code
    }

    fn function(&mut self) -> Vec<u32> {
        let framed = self.rng.chance(35);
        let mut code = Vec::new();
        if framed {
            code.push(STP_FRAME);
        }
        // the temporaries are set before they are read
        code.push(movz(6, self.rng.next() as u32, 0));
        code.push(logic_reg(1, false, 7, XZR, self.rng.below(4) as u32, 0, 0));
        let len = 3 + self.rng.below(7);
        code.extend(self.block(len, 2));
        if self.rng.chance(60) {
            // make the buffer count: fold its first two words into x0
            code.extend([
                ldst(3, 1, 1, 3, 0),
                ldst(3, 1, 2, 3, 1),
                add_sub_reg(false, false, 0, 0, 1, 0, 0),
                logic_reg(2, false, 0, 0, 2, 0, 0),
            ]);
        }
        if self.rng.chance(85) {
            let (rn, rm) = (self.src(), self.src());
            code.push(match self.rng.below(3) {
                0 => add_sub_reg(self.rng.chance(50), false, 0, rn, rm, 0, 0),
                1 => movz(0, self.rng.below(65536) as u32, 0),
                _ => logic_reg([0, 1, 2][self.rng.below(3)], false, 0, 0, rn, 0, 0),
            });
        }
        if framed {
            code.push(LDP_FRAME);
        }
        code.push(RET);
        code
    }
}

// ------------------------------------------------------------------------------------------------
// The image: the driver first (the CPU starts at the load address), then the print routine, the inputs, the functions
// ------------------------------------------------------------------------------------------------

// The image is loaded with QEMU's generic loader device at this address (the device tree sits at 0x40000000;
// `-kernel` with a raw binary behaves differently between QEMU versions) and the CPU starts there.
const BASE: u64 = 0x4100_0000;
const PRINT: u32 = 0x1_0000;
const TABLE: u32 = 0x1_1000;
const FUNCS: u32 = 0x1_2000;
const STRIDE: u32 = 0x800;
const BUF: u64 = 0x4200_0000;
const STACK: u64 = 0x4210_0000;
const UART: u64 = 0x0900_0000;

struct Image {
    bytes: Vec<u8>,
    funcs: Vec<u64>,
    cases: Vec<[u64; 4]>,
}

fn put32(img: &mut [u8], at: u32, w: u32) {
    img[at as usize..at as usize + 4].copy_from_slice(&w.to_le_bytes());
}

fn build_image(funcs: &[Vec<u32>], cases: &[[u64; 4]]) -> Image {
    let mut img = vec![0u8; (FUNCS + STRIDE * funcs.len() as u32 + 0x100) as usize];
    // print x0 as sixteen letters A-P (a nibble each) and a newline on the UART
    let print = [
        movz(9, 0x900, 1),                                       // x9 = 0x09000000
        movz(10, 16, 0),                                         // x10 = 16
        ubfm(11, 0, 60, 63),                                     // L: lsr x11, x0, #60
        add_sub_imm(false, false, 11, 11, 0x41),                 // add x11, x11, #'A'
        ldst(0, 0, 11, 9, 0),                                    // strb w11, [x9]
        ubfm(0, 0, 60, 59),                                      // lsl x0, x0, #4
        add_sub_imm(true, true, 10, 10, 1),                      // subs x10, x10, #1
        0x5400_0000 | ((-5i32) as u32 & 0x7ffff) << 5 | COND_NE, // b.ne L
        movz(11, 10, 0),
        ldst(0, 0, 11, 9, 0),
        RET,
    ];
    assert_eq!(UART, 0x0900_0000);
    for (i, w) in print.iter().enumerate() {
        put32(&mut img, PRINT + 4 * i as u32, *w);
    }
    for (i, c) in cases.iter().enumerate() {
        for (k, v) in c.iter().enumerate() {
            let at = TABLE + 32 * i as u32 + 8 * k as u32;
            img[at as usize..at as usize + 8].copy_from_slice(&v.to_le_bytes());
        }
    }
    let mut addrs = Vec::new();
    for (i, f) in funcs.iter().enumerate() {
        let at = FUNCS + STRIDE * i as u32;
        assert!(f.len() * 4 < STRIDE as usize, "a generated function is too long");
        for (k, w) in f.iter().enumerate() {
            put32(&mut img, at + 4 * k as u32, *w);
        }
        addrs.push(BASE + u64::from(at));
    }
    // the driver: set sp, then per function clear the buffer and call it on every input set, printing x0
    let mut code: Vec<u32> = mov64(9, STACK);
    code.push(add_sub_imm(false, false, 31, 9, 0)); // mov sp, x9
    for (i, _) in funcs.iter().enumerate() {
        code.extend(mov64(5, BASE + u64::from(TABLE)));
        code.extend(mov64(4, BUF));
        for off in [0, 16, 32, 48] {
            code.push(ldp_stp(false, XZR, XZR, 4, off));
        }
        let f = FUNCS + STRIDE * i as u32;
        for _ in cases {
            code.push(ldp_stp(true, 0, 1, 5, 0));
            code.push(ldp_stp(true, 2, 3, 5, 16));
            code.push(add_sub_imm(false, false, 5, 5, 32));
            let here = 4 * code.len() as u32;
            code.push(bl(here, f));
            let here = 4 * code.len() as u32;
            code.push(bl(here, PRINT));
        }
    }
    code.push(0x1400_0000); // b .
    assert!(4 * code.len() < PRINT as usize, "the driver runs into the print routine");
    for (i, w) in code.iter().enumerate() {
        put32(&mut img, 4 * i as u32, *w);
    }
    Image { bytes: img, funcs: addrs, cases: cases.to_vec() }
}

// ------------------------------------------------------------------------------------------------
// The test
// ------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::firmware::RawOptions;

    /// What the shrinker puts in place of an instruction: `mov x10, x10` (a `nop` would look like padding to the
    /// function scan, which then cuts the function in pieces).
    const NOP: u32 = 0xAA0A_03EA;

    #[test]
    fn the_encoders_match_the_disassembler() {
        use yaxpeax_arch::{Decoder as _, U8Reader};
        let d = yaxpeax_arm::armv8::a64::InstDecoder::default();
        let text = |w: u32| d.decode(&mut U8Reader::new(&w.to_le_bytes())).unwrap().to_string();
        assert_eq!(text(add_sub_reg(false, false, 0, 1, 2, 0, 0)), "add x0, x1, x2");
        assert_eq!(text(add_sub_imm(true, true, XZR, 3, 7)), "cmp x3, #0x7");
        assert_eq!(text(ldst(3, 1, 0, 3, 2)), "ldr x0, [x3, #0x10]");
        assert_eq!(text(ldst(2, 2, 1, 3, 1)), "ldrsw x1, [x3, #0x4]");
        assert_eq!(text(ubfm(0, 1, 60, 63)), "lsr x0, x1, #0x3c");
        assert_eq!(text(sbfm(0, 1, 0, 31)), "sxtw x0, w1");
        assert_eq!(text(madd(false, 0, 1, 2, XZR)), "mul x0, x1, x2");
        assert_eq!(text(div(true, 0, 1, 2)), "sdiv x0, x1, x2");
        assert_eq!(text(RET), "ret");
        assert_eq!(text(bcond(COND_NE, 3)), "b.ne $+0x10");
        assert_eq!(text(cbz(true, 4, 2)), "cbnz x4, $+0xc");
        assert_eq!(text(ldp_stp(true, 0, 1, 3, 16)), "ldp x0, x1, [x3, #0x10]");
        assert_eq!(text(movz(5, 0x1234, 1)), "mov x5, #0x12340000");
        assert_eq!(text(NOP), "mov x10, x10");
        assert_eq!(text(w(add_sub_reg(false, false, 0, 1, 2, 0, 0))), "add w0, w1, w2");
        assert_eq!(text(ubfm_w(0, 1, 3, 31)), "lsr w0, w1, #0x3");
        assert_eq!(text(sbfm_w(0, 1, 0, 7)), "sxtb w0, w1");
        assert_eq!(text(shift_reg(0, 0, 1, 2)), "lsl x0, x1, x2");
        assert_eq!(text(w(shift_reg(2, 0, 1, 2))), "asr w0, w1, w2");
        assert_eq!(text(w(cbz(true, 4, 2))), "cbnz w4, $+0xc");
        assert_eq!(text(ldst(1, 3, 1, 3, 1)), "ldrsh w1, [x3, #0x2]");
    }

    /// What running one function in QEMU and as pseudocode gave.
    enum Outcome {
        Agree,
        Differ { detail: String, lines: Vec<String> },
        Skipped(String),
    }

    fn make_cases(rng: &mut Rng) -> Vec<[u64; 4]> {
        let edge = [
            0u64,
            1,
            2,
            3,
            7,
            0x7f,
            0x80,
            0xff,
            0x100,
            0xffff,
            0x7fff_ffff,
            0x8000_0000,
            0xffff_ffff,
            0x1_0000_0000,
            0x7fff_ffff_ffff_ffff,
            0x8000_0000_0000_0000,
            u64::MAX,
            u64::MAX - 1,
            0x1234_5678_9abc_def0,
        ];
        (0..10)
            .map(|k| {
                let pick = |rng: &mut Rng| if rng.chance(65) { edge[rng.below(edge.len())] } else { rng.next() };
                [if k == 0 { 0 } else { pick(rng) }, if k == 1 { 1 } else { pick(rng) }, pick(rng), BUF]
            })
            .collect()
    }

    fn make_funcs(seed: u64, n: usize) -> (Vec<Vec<u32>>, Vec<[u64; 4]>) {
        let mut rng = Rng(seed);
        let funcs: Vec<Vec<u32>> = (0..n).map(|_| Gen { rng: &mut rng, in_loop: false }.function()).collect();
        let cases = make_cases(&mut rng);
        (funcs, cases)
    }

    /// Runs every function in QEMU and as the text of its pseudocode; the second number counts case runs skipped
    /// because the pseudocode says the function returns nothing.
    fn compare(funcs: &[Vec<u32>], cases: &[[u64; 4]]) -> Vec<(Outcome, usize)> {
        let opts = RawOptions::for_arch("arm64", BASE).unwrap();
        let mut out = Vec::new();
        for chunk in funcs.chunks(100) {
            let image = build_image(chunk, cases);
            if let Ok(keep) = std::env::var("PARANOIA_QEMU_KEEP") {
                std::fs::write(keep, &image.bytes).unwrap();
            }
            let expect = run_qemu(
                &std::env::var("PARANOIA_QEMU_A64").unwrap(),
                &image.bytes,
                chunk.len() * cases.len(),
                &["-M", "virt", "-cpu", "cortex-a57", "-nic", "none"],
                "-device loader,file={},addr=0x41000000,cpu-num=0",
                16,
            )
            .expect("QEMU");
            let mut bin = crate::Binary::load_raw("a64.bin", image.bytes.clone(), &opts).unwrap();
            bin.analyze();
            for (fi, &addr) in image.funcs.iter().enumerate() {
                let Some(pc) = bin.pseudocode(addr) else {
                    out.push((Outcome::Skipped("no pseudocode".into()), 0));
                    continue;
                };
                let lines: Vec<String> = pc.lines.iter().map(|l| l.tokens.iter().map(|t| t.t.as_str()).collect()).collect();
                let prog = match compile(&lines) {
                    Ok(p) => p,
                    Err(e) => {
                        out.push((Outcome::Skipped(e), 0));
                        continue;
                    }
                };
                let mut mem = Memory::new(BASE, 0x800_0000);
                let mut void = 0;
                let mut outcome = Outcome::Agree;
                for (ci, case) in image.cases.iter().enumerate() {
                    let want = expect[fi * image.cases.len() + ci];
                    let got = match run(&prog, &case[..], &mut mem) {
                        // the value is converted to the declared return type (an `int` constant is sign-extended)
                        Ok(Some(v)) => Some(v.conv(prog.ret_w, true).v),
                        Ok(None) if !prog.returns_value => {
                            void += 1;
                            continue;
                        }
                        Ok(None) => None,
                        Err(e) => {
                            outcome = Outcome::Differ { detail: format!("case {ci} {case:x?}: {e}"), lines: lines.clone() };
                            break;
                        }
                    };
                    if got != Some(want) {
                        outcome =
                            Outcome::Differ { detail: format!("case {ci} {case:x?}: machine {want:#x}, C {got:x?}"), lines: lines.clone() };
                        break;
                    }
                }
                if matches!(outcome, Outcome::Differ { .. }) && std::env::var_os("PARANOIA_QEMU_SSA").is_some() {
                    if let Some(s) = bin.ssa(addr) {
                        eprintln!(
                            "SSA of the function at {addr:#x}:
{}",
                            s.lines.iter().map(|l| l.tokens.iter().map(|t| t.t.as_str()).collect::<String>()).collect::<Vec<_>>().join(
                                "
"
                            )
                        );
                    }
                }
                out.push((outcome, void));
            }
        }
        out
    }

    fn listing(code: &[u32]) -> String {
        code.iter().map(|w| format!("{w:08x}")).collect::<Vec<_>>().join(" ")
    }

    fn qemu_command() -> bool {
        if std::env::var_os("PARANOIA_QEMU_A64").is_none() {
            eprintln!("skipped: PARANOIA_QEMU_A64 is not set");
            return false;
        }
        true
    }

    #[test]
    fn aarch64_pseudocode_matches_qemu() {
        if !qemu_command() {
            return;
        }
        let n: usize = std::env::var("PARANOIA_QEMU_FUNCS").ok().and_then(|v| v.parse().ok()).unwrap_or(120);
        let seed: u64 = std::env::var("PARANOIA_QEMU_SEED").ok().and_then(|v| v.parse().ok()).unwrap_or(0x51a7_c0de_9e37_79b9);
        let (funcs, cases) = make_funcs(seed, n);
        let results = compare(&funcs, &cases);
        let (mut ok, mut wrong, mut skipped, mut void) = (0usize, 0usize, 0usize, 0usize);
        let mut reasons: HashMap<String, usize> = HashMap::new();
        for (i, (outcome, v)) in results.iter().enumerate() {
            void += v;
            match outcome {
                Outcome::Agree => ok += 1,
                Outcome::Skipped(why) => {
                    skipped += 1;
                    *reasons.entry(format!("not comparable: {}", why.split(':').next().unwrap_or(""))).or_default() += 1;
                }
                Outcome::Differ { detail, lines } => {
                    wrong += 1;
                    *reasons.entry("different result".into()).or_default() += 1;
                    if wrong <= 4 {
                        eprintln!(
                            "--- MISMATCH (function {i} of seed {seed}) {detail}\n    code: {}\n{}",
                            listing(&funcs[i]),
                            lines.join("\n")
                        );
                    }
                }
            }
        }
        eprintln!("AArch64 vs QEMU: {n} functions, {} cases each: {ok} agree, {wrong} differ, {skipped} not comparable ({void} void case runs skipped); {reasons:?}", cases.len());
        assert_eq!(wrong, 0, "pseudocode and machine code disagree");
    }

    /// `PARANOIA_QEMU_MIN=<seed>:<functions>:<index>` shrinks a mismatching function: instructions are replaced by `nop`
    /// one at a time while the machine and the pseudocode still disagree, and the smallest case is printed.
    #[test]
    fn aarch64_shrink_a_mismatch() {
        let Ok(spec) = std::env::var("PARANOIA_QEMU_MIN") else { return };
        if !qemu_command() {
            return;
        }
        let parts: Vec<u64> = spec.split(':').map(|p| p.parse().unwrap()).collect();
        let (funcs, cases) = make_funcs(parts[0], parts[1] as usize);
        let mut code = funcs[parts[2] as usize].clone();
        let keep = |w: u32| {
            // branches, calls, returns and the frame stay: they hold the function together
            let top = w >> 24;
            // (and whatever writes the loop counter x9: without it a loop would never end)
            w & 31 == 9
                || w == NOP
                || w == RET
                || w == STP_FRAME
                || w == LDP_FRAME
                || matches!(top, 0x54 | 0x14 | 0x17 | 0xB4 | 0xB5 | 0x36 | 0x37 | 0x3E | 0x3F | 0x94)
        };
        for round in 0..200 {
            let variants: Vec<Vec<u32>> = (0..code.len())
                .filter(|i| !keep(code[*i]))
                .map(|i| {
                    let mut v = code.clone();
                    v[i] = NOP;
                    v
                })
                .collect();
            if variants.is_empty() {
                break;
            }
            let results = compare(&variants, &cases);
            match results.iter().position(|(o, _)| matches!(o, Outcome::Differ { detail, .. } if detail.contains("machine"))) {
                Some(k) => code = variants[k].clone(),
                None => {
                    eprintln!("(no instruction can go after {round} rounds)");
                    break;
                }
            }
        }
        let live: Vec<u32> = code.iter().copied().filter(|w| *w != NOP).collect();
        eprintln!("shrunk to {} instructions: {}", live.len(), listing(&code));
        if let Some((Outcome::Differ { detail, lines }, _)) = compare(&[code.clone()], &cases).into_iter().next() {
            eprintln!("{detail}\n{}", lines.join("\n"));
            for (i, w) in code.iter().enumerate().filter(|(_, w)| **w != NOP) {
                eprintln!("{i:3}  {w:08x}");
            }
        }
    }
}
