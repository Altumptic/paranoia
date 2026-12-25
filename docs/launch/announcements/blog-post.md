Draft, not posted.

Re-check before posting: every number against [docs/VERIFICATION.md](../../VERIFICATION.md) and [docs/BENCHMARK.md](../../BENCHMARK.md) at the tagged commit; that the release you write about contains C·SSA as the default x86 view (it is the default on main since #64; the section on x86 must match the VERIFICATION.md at the tagged commit); the repository links. Use no remote fonts, images from other hosts or embedded scripts when publishing.

# How Terrako checks its decompiler against a processor

A decompiler turns machine code into C. The C reads well, and that is the problem: readable output can still compute something other than the code it came from. Reviewing it by eye does not tell you how often that happens. So we run it.

Terrako is a local-first reverse-engineering tool for PE, ELF and Mach-O. This post describes how we compare its pseudocode with real processor behaviour, what the comparison found, and where it stops being informative. The numbers come from `docs/VERIFICATION.md` in the repository, and the commands to reproduce them are there too.

## The idea

For a function, two things can be known exactly: what the machine does with given inputs, and what the generated C says. If the C is right, running both on the same inputs gives the same result. The check needs no compiler and no source code, only a way to run the original code and a way to run the C text.

The method, for Thumb-2 first:

1. A generator writes random functions: arithmetic and shifts, loads and stores of every size, `if` and `if`/`else` on every condition after a compare, counting loops, a stack frame, and the 32-bit instruction forms.
2. They are assembled into one image with a small driver and run on QEMU's Cortex-M model, ten input sets per function, with edge values among them. The driver prints each result.
3. The same image is opened as a raw Thumb image and analysed. The text of each function's pseudocode is then parsed and executed by a small interpreter for the subset of C that Terrako writes. The interpreter follows C's rules for integers, so an `int` shifts arithmetically and a literal such as `0xffffffcc` is unsigned.
4. The results must be identical: the machine's `r0` against the C function's return value, with memory the function wrote feeding later loads.

The same steps run for AArch64 on QEMU's `virt` machine, in both the 64-bit and the 32-bit register forms.

Because the interpreter reads the printed text, the test checks what a user would see, not an internal representation.

## What it found

The first Thumb run agreed on 39 of 60 functions. The failures were concrete, and several would never have been noticed by reading the output:

- a flag-setting result that only a branch reads was dropped, leaving a raw register in a condition;
- an expression was moved past an assignment to the same variable, so it read the new value;
- a logical shift right was printed as `>>` on an `int`, which is arithmetic in C;
- a comparison with a literal like `0xffffffcc` was unsigned when the code's comparison was signed;
- on AArch64, variables were declared `int` although the register is 64 bits wide, so 64-bit values were cut to 32 bits;
- sign-extending loads did not sign-extend.

x86 and AArch64 pseudocode share code, so the fixes helped both. After the fixes, 40 000 random Thumb-2 functions agree (40 seeds of 1 000), and 60 000 random AArch64 functions agree (60 seeds of 1 000). A CI job runs 3 000 AArch64 functions on each push.

## x86-64: the result that was not good

For x86-64 no emulator is needed: random functions are assembled into a small static ELF that runs on the CPU itself, and the same file is decompiled and the C executed by the interpreter. The first results, on 3 000 functions with ten inputs each:

| View | agree | differ | not comparable |
| --- | --- | --- | --- |
| Line-based C view | 19 % | 27 % | 54 % |
| C-SSA view | 99.6 % | 0.3 % (9 functions) | 0.07 % |

With the wider mix of instructions the comparison uses now, the line-based view agrees on only 2 % of 3 000 functions, and 96 % could not be compared. It ignores operand width in places (a 32-bit move between registers keeps all 64 bits), does not model partial registers or flags that survive a branch, and writes shifts by a register without the CPU's mask. The C-SSA view follows the same width rules as the AArch64 output.

The nine differences were real mistakes, for example an unsigned comparison with `0x80000000` that came out signed. After fixing them, and after teaching both the generator and the C-SSA view rotates, carries, 8- and 16-bit arithmetic and bit instructions, 20 000 random functions of 20 seeds agree.

Random functions are not what compilers write, so a second test compiles random C with gcc at `-O1`, `-O2` and `-Os` and compares the same way. Of 810 000 functions for nine processor targets, none differ and 12 376 could not be compared, because the pseudocode still leaves an instruction in them as `__asm`.

C·SSA is the default x86 view on main since #64, and the line-based C view is one click away. Whether a particular release has that default is stated in its `CHANGELOG.md` section: check it for the version you run. The default was chosen because C·SSA agrees with the processor far more often on these functions; it also shows more casts.

## What these numbers do not say

This matters more than the numbers.

- The random functions are leaves of 5 to 40 instructions. No calls, no jump tables, no floating point, no function pointers. The compiled ones are small too. Real compiled code mixes all of these.
- On x86 the functions are deliberately hostile: many narrow and partial register operations and flags read across instructions. The shares are not what compiled programs would show.
- Only the listed instructions are compared. Others are kept as text and not checked.
- Shifts by a register are left out of the Thumb test: shifting by 32 or more is defined on the machine and undefined in C.
- A function whose return register is not written last is decompiled as `void`, so only its memory effects are compared.
- QEMU models the core, it is not silicon.
- The check says the C computes what the code computes. It does not say the C is readable, or that variable names and types are the ones a programmer wrote.
- CI runs both x86 comparisons of the C-SSA view on every push and fails on any difference. The line-based view does not pass and is not run.

So the practical advice in the README stays: read x86 pseudocode next to the listing. A green comparison is evidence about a defined set of instructions, not a guarantee.

## Against another decompiler

A separate document, `docs/BENCHMARK.md`, compares Terrako with Ghidra 12.2 on 13 binaries on one machine: Go, Rust and system DLLs. Raw results are committed, binaries are identified by SHA-256, and failures are listed next to successes. In that run Terrako produced non-empty C for every sampled function (0 failures) and Ghidra failed on 21 of about 3 400. The call-name recall and precision were 95.0 % and 93.5 % for Terrako, against 96.6 % and 92.0 % for Ghidra. Ghidra's call recall is higher.

Be careful with the coverage figure: it means "produced non-empty C", not "the C is right". The benchmark says so itself, and it says the corpus is small, that the sample is a low-address prefix of each binary, and that name matching is liberal. Its own summary is that the data supports a narrower claim than "as good as IDA or Ghidra". The processor comparison above is the other half: it is the only place where correctness is tested, and only on small random functions.

## Why publish the bad numbers

A tool for people who cannot upload their samples, and who therefore cannot ask a service how reliable it is, needs to say how reliable it is. Publishing the failing x86 result costs us a worse-looking page and gives users a reason to keep reading the listing. It also gives us a test that fails when the decompiler regresses, and a list of constructs the generator should produce next.

## Try it, and tell us where it is wrong

Terrako is Apache-2.0 and runs on your machine; it makes no network connection unless you start the update check, the optional assistant or a GDB connection. There has been no independent audit, the Windows builds are not Authenticode-signed and the macOS builds are not notarised. Checksums are signed and files carry build attestations; `docs/VERIFY.md` has the commands. If you find a function where the C and the processor disagree, a sample hash, the address and what you expected are all we need.

## Sources

- [../../VERIFICATION.md](../../VERIFICATION.md)
- [../../BENCHMARK.md](../../BENCHMARK.md)
- [../../VERIFY.md](../../VERIFY.md)
- [../../PSB.md](../../PSB.md)
- [../../../README.md](../../../README.md)
