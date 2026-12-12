//! Differential execution of x86-64 pseudocode against the processor itself.
//!
//! Random functions are assembled into a small static ELF, run natively (directly on x86-64 Linux, or in WSL on
//! Windows), and the same file is opened, analyzed and decompiled; the generated C text is executed by the
//! interpreter of `qemu_diff` and every result must agree. No emulator is involved: the reference is the CPU.
//!
//! The test runs only when `PARANOIA_X86_RUN` is set: the value is the command that runs a Linux program given its
//! path (`env` on Linux; `wsl -d kali --` on Windows, where the path is turned into `/mnt/d/...`).
//! `PARANOIA_X86_FUNCS` sets how many functions (default 120), `PARANOIA_X86_SEED` the seed,
//! `PARANOIA_X86_VIEW=ssa` checks the C·SSA view instead of the default C view.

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

struct Gen<'a> {
    rng: &'a mut Rng,
    in_loop: bool,
}

impl Gen<'_> {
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
    let funcs =
        (0..n).map(|i| Gen { rng: &mut rng, in_loop: false }.function(BASE + FUNCS + STRIDE * i as u64).expect("assemble")).collect();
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
    for (x, want) in [(1u64, 5 + 0x100), (0x4000_0000, 5 + 0x100), (0x7fff_ffff, 5 + 0x100), (0x8000_0000, 5), (0x9000_0000, 5), (0xffff_ffff, 5)] {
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
    for (x, want) in [(1u64, 5), (0x7fff_ffff, 5), (0x1_0000_0000, 5), (u64::MAX, 5), (0xffff_ffff_8000_0000, 5), (0xffff_ffff_7fff_ffff, 5 + 0x100)] {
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
}
