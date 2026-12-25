//! Differential execution of pseudocode on real compiler output, for x86-64 and every other CPU with a decompiler.
//!
//! `native_diff_x86` compares the pseudocode of hand-assembled random functions with the processor. Those functions are
//! hostile on purpose and say little about what a compiler writes. Here the functions are random C: gcc compiles them at
//! `-O1`, `-O2` and `-Os`, the program runs natively, and the same ELF is opened, decompiled and the generated C text is
//! executed by the interpreter of `qemu_diff`. Every result must agree.
//!
//! `PARANOIA_GCC_TARGET` names another CPU of [`TARGETS`] (`riscv64`, `mips`, `ppc64le`, …): the program is built with the
//! cross compiler and runs under QEMU's user-mode emulation.
//!
//! The test runs only when `PARANOIA_GCC_RUN` is set to the prefix that runs a Linux command (`env` on Linux,
//! `wsl -d kali --` on Windows, where paths become `/mnt/d/...`); gcc must be on that side. `PARANOIA_GCC_FUNCS` sets how
//! many functions go in one program (default 40), `PARANOIA_GCC_SEED` the seed, `PARANOIA_GCC_VIEW=c` checks the
//! line-based C view instead of C·SSA, `PARANOIA_GCC_STRICT` fails on a function that cannot be compared.
//!
//! The C is kept free of undefined behaviour: signed overflow is defined with `-fwrapv`, shift counts are constants below
//! 32, divisors are made non-zero and positive, and scalar parameters are 32 or 64 bits (the registers then hold what the
//! interpreter is given).

use super::qemu_diff::{compile, run, Memory, Rng};
use std::collections::BTreeMap;
use std::fmt::Write as _;

/// The buffer the functions read (`const uint8_t *p`), at the same address in the interpreter.
const BUF: u64 = 0x60_0000;

/// A CPU the comparison runs for.
pub(super) struct Target {
    pub(super) name: &'static str,
    pub(super) gcc: &'static str,
    /// Options that pick the CPU and keep the code within what is compared (no floating point needed).
    pub(super) flags: &'static [&'static str],
    /// The command that runs its programs, with the option for its C library.
    pub(super) qemu: &'static [&'static str],
    /// Register width. On a 32-bit CPU the functions use no 64-bit types: such a value takes two registers.
    bits: u32,
    big: bool,
    /// How a 32-bit argument sits in a 64-bit register.
    extend: Extend,
}

#[derive(Clone, Copy, PartialEq)]
enum Extend {
    Zero,
    /// Sign-extended whatever its type (RISC-V, MIPS).
    Sign,
    /// By its type (PowerPC).
    Typed,
}

const fn target(
    name: &'static str,
    gcc: &'static str,
    flags: &'static [&'static str],
    qemu: &'static [&'static str],
    bits: u32,
    big: bool,
    extend: Extend,
) -> Target {
    Target { name, gcc, flags, qemu, bits, big, extend }
}

const TARGETS: [Target; 9] = [
    target("x86-64", "gcc", &["-fno-pie", "-no-pie"], &[], 64, false, Extend::Zero),
    target(
        "aarch64",
        "aarch64-linux-gnu-gcc",
        &["-fno-pie", "-no-pie"],
        &["qemu-aarch64", "-L", "/usr/aarch64-linux-gnu"],
        64,
        false,
        Extend::Zero,
    ),
    target(
        "arm",
        "arm-linux-gnueabihf-gcc",
        &["-fno-pie", "-no-pie", "-marm", "-march=armv7ve+fp"],
        &["qemu-arm", "-L", "/usr/arm-linux-gnueabihf"],
        32,
        false,
        Extend::Zero,
    ),
    target(
        "thumb",
        "arm-linux-gnueabihf-gcc",
        &["-fno-pie", "-no-pie", "-mthumb", "-march=armv7ve+fp"],
        &["qemu-arm", "-L", "/usr/arm-linux-gnueabihf"],
        32,
        false,
        Extend::Zero,
    ),
    target(
        "riscv64",
        "riscv64-linux-gnu-gcc",
        &["-fno-pie", "-no-pie"],
        &["qemu-riscv64", "-L", "/usr/riscv64-linux-gnu"],
        64,
        false,
        Extend::Sign,
    ),
    target(
        "mips",
        "mips-linux-gnu-gcc",
        &["-fno-pie", "-no-pie", "-mno-abicalls"],
        &["qemu-mips", "-L", "/usr/mips-linux-gnu"],
        32,
        true,
        Extend::Zero,
    ),
    target(
        "mipsel",
        "mipsel-linux-gnu-gcc",
        &["-fno-pie", "-no-pie", "-mno-abicalls"],
        &["qemu-mipsel", "-L", "/usr/mipsel-linux-gnu"],
        32,
        false,
        Extend::Zero,
    ),
    target("ppc", "powerpc-linux-gnu-gcc", &["-fno-pie", "-no-pie"], &["qemu-ppc", "-L", "/usr/powerpc-linux-gnu"], 32, true, Extend::Zero),
    target(
        "ppc64le",
        "powerpc64le-linux-gnu-gcc",
        &["-fno-pie", "-no-pie", "-mcpu=power8"],
        &["qemu-ppc64le", "-L", "/usr/powerpc64le-linux-gnu"],
        64,
        false,
        Extend::Typed,
    ),
];

pub(super) fn chosen_target() -> &'static Target {
    let name = std::env::var("PARANOIA_GCC_TARGET").unwrap_or_else(|_| "x86-64".into());
    TARGETS.iter().find(|t| t.name == name).unwrap_or_else(|| panic!("PARANOIA_GCC_TARGET: no target {name}"))
}

#[derive(Clone, Copy, PartialEq)]
struct Ty {
    name: &'static str,
    bits: u32,
}

const fn ty(name: &'static str, bits: u32) -> Ty {
    Ty { name, bits }
}

const ALL: [Ty; 8] = [
    ty("uint8_t", 8),
    ty("uint16_t", 16),
    ty("uint32_t", 32),
    ty("uint64_t", 64),
    ty("int8_t", 8),
    ty("int16_t", 16),
    ty("int32_t", 32),
    ty("int64_t", 64),
];
/// Parameter types: wide enough that the register holds the whole value.
const PARAMS: [Ty; 4] = [ALL[2], ALL[3], ALL[6], ALL[7]];

struct Gen<'a> {
    rng: &'a mut Rng,
    /// The types values may have: all of them, or those of up to 32 bits.
    types: Vec<Ty>,
    /// Variables in scope and their types.
    vars: Vec<(String, Ty)>,
    next: usize,
}

impl Gen<'_> {
    fn any_ty(&mut self) -> Ty {
        self.types[self.rng.below(self.types.len())]
    }

    fn konst(&mut self) -> String {
        let edge =
            ["0", "1", "2", "3", "7", "0x7f", "0x80", "0xff", "0x100", "0xffff", "0x7fffffff", "0x80000000u", "0xffffffffu", "255", "-1"];
        if self.rng.chance(70) {
            edge[self.rng.below(edge.len())].to_string()
        } else {
            format!("{}", self.rng.next() as u32 % 100_000)
        }
    }

    fn atom(&mut self) -> String {
        match self.rng.below(10) {
            0 | 1 => self.konst(),
            2 => {
                let i = self.rng.below(16);
                format!("p[{i}]")
            }
            _ => self.vars[self.rng.below(self.vars.len())].0.clone(),
        }
    }

    fn expr(&mut self, depth: usize) -> String {
        if depth == 0 || self.rng.chance(15) {
            return self.atom();
        }
        let (l, r) = (self.expr(depth - 1), self.expr(depth - 1));
        match self.rng.below(16) {
            0 => format!("({l} + {r})"),
            1 => format!("({l} - {r})"),
            2 => format!("({l} * {r})"),
            3 => format!("({l} & {r})"),
            4 => format!("({l} | {r})"),
            5 => format!("({l} ^ {r})"),
            6 => format!("({l} << {})", self.rng.below(32)),
            7 => format!("({l} >> {})", self.rng.below(32)),
            8 => format!("({l} / (({r} & 0x7ff) | 1))"),
            9 => format!("({l} % (({r} & 0x7ff) | 1))"),
            10 => {
                let c = self.cond(depth - 1);
                format!("({c} ? {l} : {r})")
            }
            11 => {
                let t = self.any_ty();
                format!("(({})({l}))", t.name)
            }
            12 => format!("(-({l}))"),
            13 => format!("(~({l}))"),
            14 => {
                let op = ["<", "<=", ">", ">=", "==", "!="][self.rng.below(6)];
                format!("({l} {op} {r})")
            }
            _ => {
                let t = self.any_ty();
                format!("(({})({l}) + ({})({r}))", t.name, t.name)
            }
        }
    }

    fn cond(&mut self, depth: usize) -> String {
        let op = ["<", "<=", ">", ">=", "==", "!="][self.rng.below(6)];
        let c = format!("({} {op} {})", self.expr(depth), self.expr(depth));
        match self.rng.below(6) {
            0 => format!("({c} && ({} != 0))", self.expr(depth)),
            1 => format!("({c} || ({} == 0))", self.expr(depth)),
            _ => c,
        }
    }

    fn assign(&mut self) -> String {
        // never a loop counter: the loop would not end
        let targets: Vec<(String, Ty)> = self.vars.iter().filter(|(n, _)| !n.starts_with('k')).cloned().collect();
        let (name, t) = targets[self.rng.below(targets.len())].clone();
        format!("{name} = ({})({});", t.name, self.expr(2))
    }

    /// A switch with enough dense cases that gcc jumps through a table, and values none of them takes. What it sets
    /// ends up in the result, and its value depends on every parameter, so gcc can drop neither.
    fn switch(&mut self, out: &mut String) {
        let on = self.expr(1);
        out.push_str("  uint32_t w = (uint32_t)b;\n");
        let _ = writeln!(out, "  switch ((uint32_t)(({on}) + a + b * 3 + c * 5) % 11u) {{");
        for case in 0..8 {
            let e = self.expr(2);
            let _ = writeln!(out, "  case {case}: w += (uint32_t)({e}) * {}u;", 2 * case + 3);
            // now and then into the next case
            if case == 7 || !self.rng.chance(15) {
                out.push_str("    break;\n");
            }
        }
        let other = self.assign();
        let _ = writeln!(out, "  default: {other}\n  }}");
    }

    fn block(&mut self, depth: usize, out: &mut String, indent: usize) {
        let pad = "  ".repeat(indent);
        for _ in 0..1 + self.rng.below(3) {
            match if depth == 0 { 0 } else { self.rng.below(8) } {
                5 | 6 => {
                    let c = self.cond(1);
                    let _ = writeln!(out, "{pad}if {c} {{");
                    self.block(depth - 1, out, indent + 1);
                    if self.rng.chance(50) {
                        let _ = writeln!(out, "{pad}}} else {{");
                        self.block(depth - 1, out, indent + 1);
                    }
                    let _ = writeln!(out, "{pad}}}");
                }
                7 => {
                    let k = format!("k{}", self.next);
                    self.next += 1;
                    let n = 2 + self.rng.below(5);
                    let _ = writeln!(out, "{pad}for (unsigned {k} = 0; {k} < {n}u; {k}++) {{");
                    self.vars.push((k, ALL[2]));
                    self.block(depth - 1, out, indent + 1);
                    self.vars.pop();
                    let _ = writeln!(out, "{pad}}}");
                }
                _ => {
                    let a = self.assign();
                    let _ = writeln!(out, "{pad}{a}");
                }
            }
        }
    }
}

/// One function: `RET f<i>(T a, T b, T c, const uint8_t *p)`. Returns its source, its result type and its parameters.
fn function(rng: &mut Rng, i: usize, bits: u32, switches: bool) -> (String, Ty, [Ty; 3]) {
    let fits = |from: &[Ty]| from.iter().copied().filter(|t| t.bits <= bits).collect::<Vec<Ty>>();
    let wide = fits(&PARAMS);
    let params = [wide[rng.below(wide.len())], wide[rng.below(wide.len())], wide[rng.below(wide.len())]];
    let mut g =
        Gen { rng, types: fits(&ALL), vars: vec![("a".into(), params[0]), ("b".into(), params[1]), ("c".into(), params[2])], next: 0 };
    let ret = g.any_ty();
    let mut src = format!(
        "__attribute__((noinline, noclone)) {} f{i}({} a, {} b, {} c, const uint8_t *p) {{\n",
        ret.name, params[0].name, params[1].name, params[2].name
    );
    for n in 1..=2 + g.rng.below(3) {
        let t = g.any_ty();
        let init = g.expr(2);
        let _ = writeln!(src, "  {} v{n} = ({})({init});", t.name, t.name);
        g.vars.push((format!("v{n}"), t));
    }
    g.block(2, &mut src, 1);
    if switches {
        g.switch(&mut src);
    }
    let result = g.expr(2);
    let used = if switches { format!("(uint32_t)({result}) + w") } else { result };
    let _ = writeln!(src, "  return ({})({used});\n}}\n", ret.name);
    (src, ret, params)
}

fn cases(rng: &mut Rng, n: usize) -> Vec<[u64; 3]> {
    let edge =
        [0u64, 1, 2, 7, 0x7f, 0x80, 0xff, 0xffff, 0x7fff_ffff, 0x8000_0000, 0xffff_ffff, 0x1_0000_0000, u64::MAX, 0x8000_0000_0000_0000];
    (0..n)
        .map(|_| {
            let mut pick = || if rng.chance(60) { edge[rng.below(edge.len())] } else { rng.next() };
            [pick(), pick(), pick()]
        })
        .collect()
}

/// The value of a scalar argument.
fn arg(v: u64, t: Ty) -> u64 {
    if t.bits == 32 {
        v & 0xffff_ffff
    } else {
        v
    }
}

/// The register content of a scalar argument: a 32-bit value is extended as the caller leaves it (on x86-64 with zeros,
/// by `mov edi, imm32`).
fn in_register(v: u64, t: Ty, target: &Target) -> u64 {
    let sign = match target.extend {
        Extend::Zero => false,
        Extend::Sign => true,
        Extend::Typed => t.name.starts_with("int"),
    };
    if t.bits == 32 && target.bits == 64 && sign {
        v as u32 as i32 as i64 as u64
    } else {
        arg(v, t)
    }
}

fn literal(v: u64, t: Ty) -> String {
    let v = arg(v, t);
    if t.bits == 32 {
        format!("({})0x{v:x}u", t.name)
    } else {
        format!("({})0x{v:x}ull", t.name)
    }
}

fn pattern(i: usize) -> u8 {
    (i * 37 + 11) as u8
}

struct Program {
    source: String,
    rets: Vec<Ty>,
    params: Vec<[Ty; 3]>,
    cases: Vec<[u64; 3]>,
}

fn program(seed: u64, n: usize, bits: u32, switches: bool) -> Program {
    // a small seed (1, 2, 3, …) makes xorshift start with nearly the same numbers: mix it first
    let mut rng = Rng((seed ^ 0x9e37_79b9_7f4a_7c15).wrapping_mul(0xbf58_476d_1ce4_e5b9) | 1);
    for _ in 0..8 {
        rng.next();
    }
    let mut source = String::from("#include <stdint.h>\n#include <stdio.h>\n\n");
    let (mut rets, mut params) = (Vec::new(), Vec::new());
    for i in 0..n {
        let (src, ret, p) = function(&mut rng, i, bits, switches);
        source.push_str(&src);
        rets.push(ret);
        params.push(p);
    }
    let cases = cases(&mut rng, 8);
    source.push_str("static const uint8_t P[64] = {");
    for i in 0..64 {
        let _ = write!(source, "{},", pattern(i));
    }
    source.push_str("};\n\nint main(void) {\n");
    for i in 0..n {
        for c in &cases {
            let unsigned = format!("uint{}_t", rets[i].bits);
            let _ = writeln!(
                source,
                "  printf(\"%016llx\\n\", (unsigned long long)({unsigned})f{i}({}, {}, {}, P));",
                literal(c[0], params[i][0]),
                literal(c[1], params[i][1]),
                literal(c[2], params[i][2])
            );
        }
    }
    source.push_str("  return 0;\n}\n");
    Program { source, rets, params, cases }
}

/// A path as the Linux side sees it (`D:/x` is `/mnt/d/x` under WSL).
pub(super) fn linux_path(p: &std::path::Path) -> String {
    let s = p.to_string_lossy().replace('\\', "/");
    if cfg!(windows) {
        let (drive, rest) = s.split_at(1);
        format!("/mnt/{}{}", drive.to_lowercase(), &rest[1..])
    } else {
        s
    }
}

pub(super) fn tool(prefix: &str, args: &[&str]) -> Result<std::process::Output, String> {
    let mut parts = prefix.split_whitespace();
    let program = parts.next().ok_or("empty PARANOIA_GCC_RUN")?;
    std::process::Command::new(program)
        .args(parts)
        .args(args)
        .stdin(std::process::Stdio::null())
        .output()
        .map_err(|e| format!("cannot start {program}: {e}"))
}

/// Compiles the program, runs it, and returns the ELF and what it printed.
fn build_and_run(prefix: &str, target: &Target, p: &Program, opt: &str) -> Result<(Vec<u8>, Vec<u64>), String> {
    static COUNTER: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let id = format!("paranoia-gcc-{}-{}", std::process::id(), COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed));
    let dir = std::env::temp_dir();
    let (c, elf) = (dir.join(format!("{id}.c")), dir.join(format!("{id}.elf")));
    std::fs::write(&c, &p.source).map_err(|e| e.to_string())?;
    let result = (|| {
        let (out_path, in_path) = (linux_path(&elf), linux_path(&c));
        let mut args = vec![target.gcc, "-std=gnu11", opt, "-fwrapv", "-fno-tree-vectorize", "-fno-unroll-loops"];
        args.extend(target.flags);
        // gcc builds a table only from some number of cases on (11 on AArch64), more than the program's switches have.
        args.push("--param=case-values-threshold=5");
        args.extend(["-w", "-o", &out_path, &in_path]);
        let cc = tool(prefix, &args)?;
        if !cc.status.success() {
            return Err(format!("gcc failed: {}", String::from_utf8_lossy(&cc.stderr).chars().take(600).collect::<String>()));
        }
        let mut run = target.qemu.to_vec();
        run.push(&out_path);
        let out = tool(prefix, &run)?;
        if !out.status.success() {
            return Err(format!("the program failed: {}", out.status));
        }
        let words: Vec<u64> = String::from_utf8_lossy(&out.stdout)
            .lines()
            .filter(|l| l.len() == 16)
            .filter_map(|l| u64::from_str_radix(l, 16).ok())
            .collect();
        let want = p.rets.len() * p.cases.len();
        if words.len() != want {
            return Err(format!("{} of {want} results", words.len()));
        }
        Ok((std::fs::read(&elf).map_err(|e| e.to_string())?, words))
    })();
    let _ = std::fs::remove_file(&c);
    let _ = std::fs::remove_file(&elf);
    result
}

/// The least share of the compiled functions that must be compared and agree, in percent. A lifter that stops
/// producing pseudocode, or C the interpreter cannot read, makes functions "not comparable" rather than different:
/// without a floor such a run would pass having checked nothing. The measured shares are in docs/VERIFICATION.md
/// ("Compiler output"): the lowest, x86-64, is above 90 %.
const MIN_AGREE_PERCENT: usize = 75;
/// The floor for the functions with a `switch`: they are longer, so more of them hold an x86 instruction the
/// pseudocode keeps as text (`setcc`, `cmov`, `div`).
const MIN_AGREE_WITH_SWITCH_PERCENT: usize = 50;

fn enough_compared(agree: usize, compiled: usize, floor: usize) -> bool {
    compiled > 0 && agree * 100 >= compiled * floor
}

#[test]
fn a_run_that_compared_too_little_fails() {
    assert!(!enough_compared(0, 0, MIN_AGREE_PERCENT), "no functions at all");
    assert!(!enough_compared(0, 180, MIN_AGREE_PERCENT), "every function not comparable");
    assert!(!enough_compared(134, 180, MIN_AGREE_PERCENT));
    assert!(enough_compared(135, 180, MIN_AGREE_PERCENT));
}

enum Outcome {
    Agree,
    Differ { detail: String, lines: Vec<String> },
    Skipped { why: String, lines: Vec<String> },
}

fn compare(target: &Target, p: &Program, image: Vec<u8>, expect: &[u64], ssa_view: bool) -> Vec<Outcome> {
    let mut bin = crate::Binary::load("prog.elf", image).expect("load");
    bin.analyze();
    let by_name: BTreeMap<String, u64> = bin.functions().into_iter().map(|f| (f.name, f.address)).collect();
    let mut out = Vec::new();
    for i in 0..p.rets.len() {
        let Some(&addr) = by_name.get(&format!("f{i}")) else {
            out.push(Outcome::Skipped { why: "the function is not in the binary".into(), lines: Vec::new() });
            continue;
        };
        let pc = if ssa_view { bin.pseudocode_from_ssa(addr) } else { bin.pseudocode(addr) };
        let Some(pc) = pc.filter(|c| c.address == addr) else {
            out.push(Outcome::Skipped { why: "no pseudocode".into(), lines: Vec::new() });
            continue;
        };
        let lines: Vec<String> = pc.lines.iter().map(|l| l.tokens.iter().map(|t| t.t.as_str()).collect()).collect();
        let prog = match compile(&lines) {
            Ok(prog) => prog,
            Err(why) => {
                out.push(Outcome::Skipped { why, lines });
                continue;
            }
        };
        let mask = if p.rets[i].bits == 64 { u64::MAX } else { (1u64 << p.rets[i].bits) - 1 };
        let mut mem = Memory::new(BUF, 0x1000);
        mem.big = target.big;
        for k in 0..64 {
            mem.write(BUF + k as u64, 1, u64::from(pattern(k))).expect("preload");
        }
        // `return a;` compiles to a lone return instruction, as an empty function does: there is nothing to tell them apart.
        let first = |k: usize| in_register(p.cases[k][0], p.params[i][0], target) & mask;
        if prog.returns_nothing() && (0..p.cases.len()).all(|k| expect[i * p.cases.len() + k] == first(k)) {
            out.push(Outcome::Skipped { why: "returns its first argument, which looks like returning nothing".into(), lines });
            continue;
        }
        let mut outcome = Outcome::Agree;
        for (ci, c) in p.cases.iter().enumerate() {
            let want = expect[i * p.cases.len() + ci];
            let value = |k: usize| in_register(c[k], p.params[i][k], target);
            let args = [value(0), value(1), value(2), BUF];
            match run(&prog, &args, &mut mem) {
                // narrow results: the register's upper bits are not part of the C result
                Ok(Some(v)) => {
                    // converted to the declared return type (an `int` is sign-extended to an `__int64`)
                    let got = v.conv(prog.ret_w, true).v & mask;
                    if got != want & mask {
                        outcome = Outcome::Differ {
                            detail: format!("case {ci} {args:x?}: gcc {:#x}, C {got:#x}", want & mask),
                            lines: lines.clone(),
                        };
                        break;
                    }
                }
                Ok(None) => {
                    outcome =
                        Outcome::Differ { detail: format!("case {ci} {args:x?}: gcc {want:#x}, C returns nothing"), lines: lines.clone() };
                    break;
                }
                Err(e) => {
                    outcome = Outcome::Skipped { why: e, lines: lines.clone() };
                    break;
                }
            }
        }
        out.push(outcome);
    }
    out
}

#[test]
fn generated_c_is_deterministic_and_has_what_it_should() {
    let (a, b) = (program(7, 12, 64, false), program(7, 12, 64, false));
    assert_eq!(a.source, b.source);
    assert_ne!(a.source, program(8, 12, 64, false).source);
    assert!(program(7, 2, 64, true).source.contains("switch ("));
    for needle in ["f11(", "printf", "for (unsigned k", "if (", " / ((", "p["] {
        assert!(a.source.contains(needle), "no {needle} in the generated C");
    }
    assert_eq!(a.rets.len(), 12);
    assert_eq!(a.cases.len(), 8);
    assert_eq!(in_register(u64::MAX, PARAMS[0], &TARGETS[0]), 0xffff_ffff, "a 32-bit argument is zero-extended");
    assert!(!program(7, 40, 32, false).source.contains("int64_t"), "no 64-bit values on a 32-bit CPU");
}

/// How many of the program's functions have a recovered jump table.
fn with_tables(image: Vec<u8>, n: usize) -> usize {
    let mut bin = crate::Binary::load("prog.elf", image).expect("load");
    bin.analyze();
    let Some(a) = &bin.analysis else { return 0 };
    let ours = |f: &&crate::analysis::Function| (0..n).any(|i| bin.function_name(f) == format!("f{i}"));
    a.functions.iter().filter(ours).filter(|f| f.blocks.iter().any(|b| a.switches.keys().any(|va| (b.start..b.end).contains(va)))).count()
}

#[test]
fn compiled_c_pseudocode_matches_the_processor() {
    compare_random(false);
}

/// The same with a `switch` in every function.
#[test]
fn compiled_switch_pseudocode_matches_the_processor() {
    compare_random(true);
}

fn compare_random(switches: bool) {
    let Ok(prefix) = std::env::var("PARANOIA_GCC_RUN") else {
        eprintln!("skipped: PARANOIA_GCC_RUN is not set");
        return;
    };
    let n: usize = std::env::var("PARANOIA_GCC_FUNCS").ok().and_then(|v| v.parse().ok()).unwrap_or(40);
    let seed: u64 = std::env::var("PARANOIA_GCC_SEED").ok().and_then(|v| v.parse().ok()).unwrap_or(0x5eed_0c0d_e000_0001);
    let ssa_view = std::env::var("PARANOIA_GCC_VIEW").map_or(true, |v| v != "c");
    let strict = std::env::var_os("PARANOIA_GCC_STRICT").is_some();
    let target = chosen_target();
    let p = program(seed, n, target.bits, switches);
    let (mut agree, mut wrong, mut skipped) = (0usize, 0usize, 0usize);
    for opt in ["-O1", "-O2", "-Os"] {
        let (image, expect) = build_and_run(&prefix, target, &p, opt).unwrap_or_else(|e| panic!("{opt}: {e}"));
        if switches {
            let found = with_tables(image.clone(), n);
            eprintln!("{} gcc {opt}: {found} of {n} functions have a recovered jump table", target.name);
            assert!(found * 2 >= n, "{opt}: jump tables were recovered in only {found} of {n} functions");
        }
        let results = compare(target, &p, image, &expect, ssa_view);
        let (mut a, mut w, mut s) = (0usize, 0usize, 0usize);
        let mut reasons: BTreeMap<String, usize> = BTreeMap::new();
        let mut shown = 0;
        for (i, o) in results.iter().enumerate() {
            match o {
                Outcome::Agree => a += 1,
                Outcome::Skipped { why, lines } => {
                    if std::env::var("PARANOIA_GCC_SHOW").is_ok_and(|w| why.contains(&w)) && shown < 2 {
                        shown += 1;
                        eprintln!(
                            "--- NOT COMPARABLE {opt}, function f{i}: {why}\n{}\n{}",
                            p.source.split("\n\n").nth(i + 1).unwrap_or(""),
                            lines.join("\n")
                        );
                    }
                    s += 1;
                    *reasons.entry(why.chars().take(70).collect()).or_default() += 1;
                }
                Outcome::Differ { detail, lines } => {
                    w += 1;
                    if w <= 2 {
                        eprintln!(
                            "--- MISMATCH {opt}, function f{i} of seed {seed}: {detail}\n{}\n{}",
                            p.source.split("\n\n").nth(i + 1).unwrap_or(""),
                            lines.join("\n")
                        );
                    }
                }
            }
        }
        eprintln!(
            "{} gcc {opt} vs {}: {n} functions, {} cases each: {a} agree, {w} differ, {s} not comparable",
            target.name,
            if ssa_view { "C·SSA" } else { "C" },
            p.cases.len()
        );
        for (why, count) in &reasons {
            eprintln!("  {count:4}  {why}");
        }
        agree += a;
        wrong += w;
        skipped += s;
    }
    eprintln!("total: {agree} agree, {wrong} differ, {skipped} not comparable");
    assert_eq!(wrong, 0, "pseudocode and compiled code disagree");
    let compiled = agree + wrong + skipped;
    let floor = if switches { MIN_AGREE_WITH_SWITCH_PERCENT } else { MIN_AGREE_PERCENT };
    assert!(enough_compared(agree, compiled, floor), "only {agree} of {compiled} functions were compared and agree");
    assert!(!strict || skipped == 0, "{skipped} functions could not be compared");
}
