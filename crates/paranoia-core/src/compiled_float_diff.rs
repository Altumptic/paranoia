//! Floating-point pseudocode against gcc's code.
//!
//! Random functions of `float` and `double` (sums, differences, products, quotients, negation, comparisons and
//! conditional values, conversions between the two and to `int`) are compiled by the cross gcc of one target with
//! hard floating point and contraction off, and the program runs under QEMU's user mode. The same ELF is opened and
//! decompiled; the C text of each function is then compiled natively, in a program with the same calls, and run. A
//! result is the bit pattern of what the function returns, so the two programs must print the same lines. Two NaNs
//! count as equal: the processors differ in which one they produce.
//!
//! Runs only when `PARANOIA_GCC_RUN` is set (the prefix that runs a Linux command, `env` on Linux), for the target
//! named by `PARANOIA_GCC_TARGET`; `PARANOIA_GCC_FUNCS` and `PARANOIA_GCC_SEED` are as for the integer comparison.
//! The functions use no constants: a constant is read from memory next to the code, which a standalone C file cannot.

use super::compiled_diff::{chosen_target, linux_path, tool};
use super::qemu_diff::Rng;
use std::fmt::Write as _;

#[derive(Clone, Copy, PartialEq, Debug)]
enum T {
    F,
    D,
    I,
}

impl T {
    fn c(self) -> &'static str {
        match self {
            T::F => "float",
            T::D => "double",
            T::I => "int",
        }
    }
}

struct Function {
    ret: T,
    params: Vec<T>,
    body: String,
}

/// Values the functions are called with: small, so that nothing overflows an `int`, and none is zero.
const VALUES: [&str; 9] = ["0.75", "1.5", "2.25", "3.0", "4.5", "7.125", "-1.5", "-2.25", "0.5"];

struct Maker<'a> {
    rng: &'a mut Rng,
    params: Vec<T>,
    /// Division is in this function, so no conversion to `int` (a quotient can be huge).
    divides: bool,
    /// Both precisions in one function (not on ARM, where `s` and `d` registers overlap).
    mixed: bool,
    /// Values rounded to half precision on the way (AArch64, which converts them in one instruction).
    halves: bool,
}

impl Maker<'_> {
    fn leaf(&mut self, want: T) -> String {
        let k = self.rng.below(self.params.len());
        let name = ["a", "b", "c"][k];
        if self.params[k] == want {
            name.to_string()
        } else {
            format!("(({}){name})", want.c())
        }
    }

    fn expr(&mut self, want: T, depth: usize) -> String {
        if self.halves && want != T::I && depth > 0 && self.rng.chance(8) {
            return format!("(({})(_Float16)({}))", want.c(), self.expr(want, depth - 1));
        }
        if depth == 0 || self.rng.chance(15) {
            return self.leaf(want);
        }
        let d = depth - 1;
        match self.rng.below(if self.divides { 8 } else { 9 }) {
            0 | 1 => format!("({} + {})", self.expr(want, d), self.expr(want, d)),
            2 => format!("({} - {})", self.expr(want, d), self.expr(want, d)),
            3 | 4 => format!("({} * {})", self.expr(want, d), self.expr(want, d)),
            5 => format!("(-{})", self.expr(want, d)),
            6 => {
                let (x, y) = (self.expr(want, d), self.expr(want, d));
                let ops = ["<", "<=", ">", ">=", "==", "!="];
                let mut test = format!("{x} {} {y}", ops[self.rng.below(6)]);
                // two compares in one condition: a conditional compare on AArch64
                if self.rng.chance(35) {
                    let (u, v) = (self.expr(want, d), self.expr(want, d));
                    let join = ["&&", "||"][self.rng.below(2)];
                    test = format!("({test}) {join} ({u} {} {v})", ops[self.rng.below(6)]);
                }
                format!("({test} ? {} : {})", self.expr(want, d), self.expr(want, d))
            }
            7 if self.divides => {
                let (x, y) = (self.expr(want, d), self.expr(want, d));
                format!("({x} / ({y} * {y}))")
            }
            // through the other precision, or through `int`
            _ => {
                let other = if want == T::F { T::D } else { T::F };
                if self.mixed && self.rng.chance(50) {
                    format!("(({}){})", want.c(), self.expr(other, d))
                } else {
                    format!("(({})(int){})", want.c(), self.expr(want, d))
                }
            }
        }
    }
}

fn functions(rng: &mut Rng, n: usize, mixed: bool, most: usize, halves: bool) -> Vec<Function> {
    (0..n)
        .map(|_| {
            let count = (2 + rng.below(2)).min(most);
            let base = if rng.chance(50) { T::F } else { T::D };
            let params: Vec<T> = (0..count)
                .map(|_| {
                    if !mixed {
                        base
                    } else if rng.chance(50) {
                        T::F
                    } else {
                        T::D
                    }
                })
                .collect();
            let ret = if mixed { [T::F, T::D, T::D, T::I][rng.below(4)] } else { [base, base, T::I][rng.below(3)] };
            let divides = ret != T::I && rng.chance(30);
            let mut m = Maker { rng, params: params.clone(), divides, mixed, halves };
            // every parameter is read: the decompiler drops one nothing reads
            let mut body = m.expr(if ret == T::I { T::D } else { ret }, 3);
            for (k, p) in params.iter().enumerate() {
                let name = ["a", "b", "c"][k];
                if !body.contains(name) {
                    body = format!("({body} + (({}){name} - {name}))", if ret == T::I { "double" } else { ret.c() });
                    if *p != ret && ret != T::I {
                        body = body
                            .replace(&format!("(({}){name} - {name})", ret.c()), &format!("(({}){name} - ({}){name})", ret.c(), ret.c()));
                    }
                }
            }
            if ret == T::I {
                body = format!("(int)({body})");
            }
            Function { ret, params, body }
        })
        .collect()
}

fn prototype(i: usize, f: &Function) -> String {
    let params: Vec<String> = f.params.iter().enumerate().map(|(k, p)| format!("{} {}", p.c(), ["a", "b", "c"][k])).collect();
    format!("{} f{i}({})", f.ret.c(), params.join(", "))
}

/// The calls of `main`: a line per function and case with the bits of the result (of a `float`, converted to `double`).
/// `types` are the parameter types the called function has.
fn calls(fs: &[Function], which: &[(usize, Vec<String>)], cases: &[Vec<&str>]) -> String {
    let mut out = String::new();
    for (i, types) in which {
        for c in cases {
            let args: Vec<String> = types.iter().enumerate().map(|(k, p)| format!("({p}){}", c[k])).collect();
            let call = format!("f{i}({})", args.join(", "));
            let _ = match fs[*i].ret {
                T::F | T::D => {
                    writeln!(out, "  {{ double r = (double){call}; unsigned long long u; memcpy(&u, &r, 8); printf(\"%016llx\\n\", u); }}")
                }
                T::I => writeln!(out, "  printf(\"%016llx\\n\", (unsigned long long)(unsigned int){call});"),
            };
        }
    }
    out
}

const PRELUDE: &str = "typedef long long __int64;\n#include <stdio.h>\n#include <string.h>\n#include <stdint.h>\n#include <math.h>\n\
static inline float __from_s(uint32_t x) { float f; memcpy(&f, &x, 4); return f; }\n\
static inline uint32_t __to_s(float f) { uint32_t x; memcpy(&x, &f, 4); return x; }\n\
static inline double __from_d(uint64_t x) { double f; memcpy(&f, &x, 8); return f; }\n\
static inline uint64_t __to_d(double f) { uint64_t x; memcpy(&x, &f, 8); return x; }\n\
static inline uint32_t __lo_d(double f) { return (uint32_t)__to_d(f); }\n\
static inline uint32_t __hi_d(double f) { return (uint32_t)(__to_d(f) >> 32); }\n\
static inline double __lo2_d(uint32_t x) { return __from_d(x); }\n\
#ifdef __FLT16_MANT_DIG__\n\
static inline float __from_h(uint16_t x) { _Float16 f; memcpy(&f, &x, 2); return f; }\n\
static inline uint16_t __to_h(float f) { _Float16 h = (_Float16)f; uint16_t x; memcpy(&x, &h, 2); return x; }\n\
#endif\n\
static inline double __sethi_d(double f, uint32_t h) { return __from_d((__to_d(f) & 0xffffffffull) | ((uint64_t)h << 32)); }\n";

/// The types of a prototype: the return type and those of the parameters.
fn signature(s: &str) -> (String, Vec<String>) {
    let (pre, rest) = s.split_once('(').unwrap_or((s, ""));
    let word = |p: &str| p.split_whitespace().next().unwrap_or("").to_string();
    (word(pre), rest.trim_end().trim_end_matches(')').split(',').map(word).collect())
}

/// The machine code of a function, for a report: its first 70 instructions.
fn listing(bin: &crate::Binary, at: u64) -> String {
    let Ok(code) = bin.disassemble(at, 70) else { return String::new() };
    code.iter()
        .map(|i| format!("  {:x}  {} {}", i.address, i.mnemonic, i.operands.iter().map(|t| t.t.as_str()).collect::<String>()))
        .collect::<Vec<_>>()
        .join("\n")
}

fn is_nan(bits: u64, t: T) -> bool {
    match t {
        T::F => f32::from_bits(bits as u32).is_nan(),
        T::D => f64::from_bits(bits).is_nan(),
        T::I => false,
    }
}

#[test]
fn compiled_float_pseudocode_matches_gcc() {
    let Ok(prefix) = std::env::var("PARANOIA_GCC_RUN") else {
        eprintln!("skipped: PARANOIA_GCC_RUN is not set");
        return;
    };
    let n: usize = std::env::var("PARANOIA_GCC_FUNCS").ok().and_then(|v| v.parse().ok()).unwrap_or(40);
    let seed: u64 = std::env::var("PARANOIA_GCC_SEED").ok().and_then(|v| v.parse().ok()).unwrap_or(0x5eed_f10a_7000_0001);
    let target = chosen_target();
    let mut rng = Rng(seed);
    // ARM keeps `s` and `d` registers apart in the IR, MIPS o32 passes only two floating-point arguments in registers
    let mixed = !matches!(target.name, "arm" | "thumb");
    let fs = functions(&mut rng, n, mixed, if target.name.starts_with("mips") { 2 } else { 3 }, target.name == "aarch64");
    let cases: Vec<Vec<&str>> = (0..6).map(|_| (0..3).map(|_| VALUES[rng.below(VALUES.len())]).collect()).collect();
    let mut source = String::from(PRELUDE);
    for (i, f) in fs.iter().enumerate() {
        let _ = writeln!(source, "__attribute__((noinline)) {} {{ return {}; }}", prototype(i, f), f.body);
    }
    let all: Vec<(usize, Vec<String>)> =
        fs.iter().enumerate().map(|(i, f)| (i, f.params.iter().map(|p| p.c().to_string()).collect())).collect();
    let _ = write!(source, "int main(void) {{\n{}  return 0;\n}}\n", calls(&fs, &all, &cases));

    let dir = std::env::temp_dir();
    let id = format!("paranoia-float-{}-{}", std::process::id(), seed & 0xffff);
    let (c, elf) = (dir.join(format!("{id}.c")), dir.join(format!("{id}.elf")));
    std::fs::write(&c, &source).expect("write");
    let (agree, differ, skipped, prototypes, uncompilable) = {
        let (out_path, in_path) = (linux_path(&elf), linux_path(&c));
        let (mut agree, mut differ, mut skipped, mut prototypes, mut uncompilable) = (0usize, 0usize, 0usize, 0usize, 0usize);
        // the last build lets gcc fuse a product into a sum, where the processor can
        for (opt, contract) in [("-O1", "-ffp-contract=off"), ("-O2", "-ffp-contract=off"), ("-O2", "-ffp-contract=fast")] {
            let mut args = vec![target.gcc, "-std=gnu11", opt, contract, "-fno-tree-vectorize", "-fno-pie", "-no-pie"];
            args.extend(target.flags.iter().filter(|f| **f != "-mcpu=power8"));
            if target.name.starts_with("ppc") {
                args.extend(["-mno-vsx", "-mno-altivec"]);
            }
            args.extend(["-w", "-o", &out_path, &in_path, "-lm"]);
            let cc = tool(&prefix, &args).expect("gcc");
            assert!(cc.status.success(), "gcc failed: {}", String::from_utf8_lossy(&cc.stderr).chars().take(800).collect::<String>());
            let mut run = target.qemu.to_vec();
            run.push(&out_path);
            let out = tool(&prefix, &run).expect("qemu");
            assert!(out.status.success(), "the program failed: {}", out.status);
            let want: Vec<u64> = String::from_utf8_lossy(&out.stdout).lines().filter_map(|l| u64::from_str_radix(l, 16).ok()).collect();
            assert_eq!(want.len(), fs.len() * cases.len(), "results of the compiled program");

            let mut bin = crate::Binary::load("prog.elf", std::fs::read(&elf).expect("read")).expect("load");
            bin.analyze();
            let by_name: std::collections::BTreeMap<String, u64> = bin.functions().into_iter().map(|f| (f.name, f.address)).collect();
            // registers a function reads that nothing set (the compiler's scratch registers are named as they are)
            let mut harness = String::from(PRELUDE);
            for k in 0..32 {
                let _ = write!(harness, "float s{k}; double d{k}; ");
            }
            harness.push('\n');
            let mut which = Vec::new();
            let mut shown = 0;
            for (i, f) in fs.iter().enumerate() {
                let text = by_name
                    .get(&format!("f{i}"))
                    .and_then(|a| bin.pseudocode_from_ssa(*a).filter(|c| c.address == *a))
                    .map(|c| c.lines.iter().map(|l| l.tokens.iter().map(|t| t.t.as_str()).collect::<String>()).collect::<Vec<_>>());
                let Some(lines) = text else {
                    skipped += 1;
                    continue;
                };
                let head = lines.first().cloned().unwrap_or_default();
                if lines.iter().any(|l| {
                    l.contains("__asm") || l.contains("sub_") || (l.contains("*(") && l.contains("0x"))
                    // the halves of a stack double read as words: the C depends on the byte order of the machine it runs on
                    || l.contains(")&arg_") || l.contains("(char *)&")
                }) {
                    skipped += 1;
                    if skipped <= 3 {
                        eprintln!(
                            "--- NOT COMPARABLE {opt} f{i}: {}\n{}\n{}",
                            prototype(i, f) + " { return " + &f.body + "; }",
                            lines.join("\n"),
                            listing(&bin, by_name[&format!("f{i}")])
                        );
                    }
                    continue;
                }
                // Parameters: one nothing reads is gone from the machine code; the types may be told apart less
                // well (PowerPC passes a `float` as a double, so the C says `double`) and the values are exact in both.
                let (ret, types) = signature(&head);
                let types: Vec<String> = types.into_iter().filter(|t| !t.is_empty() && t != "void").collect();
                if types.len() < f.params.len() {
                    skipped += 1;
                    continue;
                }
                if ret == "void" || types.len() > f.params.len() || types.iter().any(|t| !matches!(t.as_str(), "float" | "double" | "int"))
                {
                    prototypes += 1;
                    if shown < 3 {
                        shown += 1;
                        eprintln!(
                            "--- PROTOTYPE {opt} f{i}: source `{} {{ return {}; }}`, decompiled `{head}`\n{}\n{}",
                            prototype(i, f),
                            f.body,
                            lines.join("\n"),
                            listing(&bin, by_name[&format!("f{i}")])
                        );
                    }
                    continue;
                }
                // A function whose C does not compile is a failure of the decompiler, counted apart from the values.
                let one = format!(
                    "{PRELUDE}{}",
                    (0..32).map(|k| format!("float s{k}; double d{k}; ")).collect::<String>() + "\n" + &lines.join("\n")
                );
                let (oc, op) = (dir.join(format!("{id}-one.c")), dir.join(format!("{id}-one.o")));
                std::fs::write(&oc, &one).expect("write");
                let (ocp, opp) = (linux_path(&oc), linux_path(&op));
                let cc = tool(&prefix, &["gcc", "-std=gnu11", "-c", "-w", "-o", &opp, &ocp]).expect("gcc");
                let _ = (std::fs::remove_file(&oc), std::fs::remove_file(&op));
                if !cc.status.success() {
                    uncompilable += 1;
                    if uncompilable <= 3 {
                        eprintln!(
                            "--- DOES NOT COMPILE {opt} f{i}: {}\n{}\n{}",
                            String::from_utf8_lossy(&cc.stderr).chars().take(300).collect::<String>(),
                            lines.join("\n"),
                            listing(&bin, by_name[&format!("f{i}")])
                        );
                    }
                    continue;
                }
                let _ = writeln!(harness, "{}", lines.join("\n"));
                which.push((i, types));
            }
            let _ = write!(harness, "int main(void) {{\n{}  return 0;\n}}\n", calls(&fs, &which, &cases));
            let (hc, hx) = (dir.join(format!("{id}-d.c")), dir.join(format!("{id}-d.out")));
            std::fs::write(&hc, &harness).expect("write");
            let (hxp, hcp) = (linux_path(&hx), linux_path(&hc));
            let cc = tool(&prefix, &["gcc", "-std=gnu11", "-O0", "-ffp-contract=off", "-w", "-o", &hxp, &hcp, "-lm"]).expect("gcc");
            assert!(
                cc.status.success(),
                "the decompiled C does not compile ({opt}): {}\n{harness}",
                String::from_utf8_lossy(&cc.stderr).chars().take(1500).collect::<String>()
            );
            let got = tool(&prefix, &[&hxp]).expect("run");
            let got: Vec<u64> = String::from_utf8_lossy(&got.stdout).lines().filter_map(|l| u64::from_str_radix(l, 16).ok()).collect();
            let _ = (std::fs::remove_file(&hc), std::fs::remove_file(&hx));
            assert_eq!(got.len(), which.len() * cases.len(), "results of the decompiled program");
            for (slot, (i, _)) in which.iter().enumerate() {
                let i = *i;
                let mut ok = true;
                for k in 0..cases.len() {
                    let (a, b) = (want[i * cases.len() + k], got[slot * cases.len() + k]);
                    if a != b && !(is_nan(a, fs[i].ret) && is_nan(b, fs[i].ret)) {
                        ok = false;
                        if differ < 3 {
                            eprintln!(
                                "--- MISMATCH {opt} f{i} case {k} {:?}: gcc {a:#x}, C {b:#x}\n  {}\n{}",
                                cases[k],
                                prototype(i, &fs[i]) + " { return " + &fs[i].body + "; }",
                                harness
                                    .split(&format!("{} f{i}(", fs[i].ret.c()))
                                    .nth(1)
                                    .map(|s| format!(
                                        "{} f{i}({}\n{}",
                                        fs[i].ret.c(),
                                        s.split("\nint main").next().unwrap_or(""),
                                        listing(&bin, by_name[&format!("f{i}")])
                                    ))
                                    .unwrap_or_default()
                            );
                        }
                        break;
                    }
                }
                if ok {
                    agree += 1;
                } else {
                    differ += 1;
                }
            }
            eprintln!(
                "{} gcc {opt} floats: {agree} agree, {differ} differ, {skipped} not comparable, {prototypes} with another prototype, {uncompilable} not compilable so far",
                target.name
            );
        }
        (agree, differ, skipped, prototypes, uncompilable)
    };
    let _ = (std::fs::remove_file(&c), std::fs::remove_file(&elf));
    eprintln!(
        "total: {agree} agree, {differ} differ, {skipped} not comparable, {prototypes} with another prototype, {uncompilable} not compilable"
    );
    assert_eq!(differ, 0, "floating-point pseudocode and compiled code disagree");
    assert!(agree > 0, "nothing was compared");
}
