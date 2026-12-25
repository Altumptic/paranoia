# Is the pseudocode right? Running it against the machine

Pseudocode that looks plausible can still compute something else. For Thumb-2 (Cortex-M), AArch64 and x86-64 Terrako checks the generated C against real hardware semantics, with no compiler involved; for these and the other architectures it also checks [what a compiler writes](#compiler-output-gcc). The method is described for Thumb first; [AArch64](#aarch64) follows the same steps.

1. A generator writes random Thumb-2 functions: ALU and shift instructions, loads and stores of every size (also sign-extending and with pre/post-index write-back), `if` and `if`/`else` on every condition after `cmp`, `tst` and flag-setting instructions, `cbz`/`cbnz`, counting loops (`do … while` and `while`), a `push {r4, r5, lr}` frame with `r4` as a variable, 32-bit forms (`movw`/`movt`, shifted-register operations, `addw`/`subw`, `mul`/`mla`, `udiv`/`sdiv`, `uxtb`/`sxtb`/`uxth`/`sxth`).
2. They are assembled into one image together with a driver, and run in **QEMU's Cortex-M model** (`lm3s6965evb`) on ten input sets each (edge values and random ones). The driver prints every result over the UART.
3. The same image is opened as a raw Thumb image, analysed, and the **text** of each function's pseudocode is parsed and executed by a small interpreter for the C subset Terrako writes (`int` arithmetic, `(unsigned)` and `(int)` casts, `*(uintN_t *)` memory, `if`/`else`, `while`, `do`, `for`, `goto`, `switch`). Its integer rules are C's: an `int` shifts arithmetically, a literal like `0xffffffcc` is unsigned and makes the expression unsigned.
4. The results must be identical: QEMU's `r0` and the C function's return value, with the memory the function wrote (a scratch buffer) feeding later loads.

The test is `thumb_pseudocode_matches_qemu` in `crates/paranoia-core/src/qemu_diff.rs`. It runs when `PARANOIA_QEMU` names a QEMU, and in CI (job *Thumb pseudocode vs QEMU*, six fixed seeds of 600 functions):

```powershell
$env:PARANOIA_QEMU = "qemu-system-arm"          # on Windows with WSL: "wsl -d kali -- qemu-system-arm", plus PARANOIA_QEMU_WSL=1 and PARANOIA_QEMU_DIR=D:/tmp
$env:PARANOIA_QEMU_FUNCS = "600"; $env:PARANOIA_QEMU_SEED = "7"
cargo test -p paranoia-core --lib thumb_pseudocode_matches_qemu -- --nocapture
```

## AArch64

`aarch64_pseudocode_matches_qemu` (`crates/paranoia-core/src/qemu_diff_a64.rs`) does the same on QEMU's `virt` machine (`qemu-system-aarch64`, Cortex-A57; the image is a flat binary loaded with QEMU's generic loader device at `0x41000000`, where the CPU starts). Set `PARANOIA_QEMU_A64` to the QEMU command (`PARANOIA_QEMU_FUNCS`, `PARANOIA_QEMU_SEED` and the WSL variables work as above). The generator writes the 64-bit (`x`) and the 32-bit (`w`) forms: `add`/`sub`/`and`/`orr`/`eor`/`bic`/`orn`/`eon` with shifted registers and immediates, `movz`/`movk`, shifts and bit-field extracts (`lsl`, `lsr`, `asr`, `ubfx`, `sbfx`, `sxtb`/`sxth`/`sxtw`, `uxtb`/`uxth`), `mul`/`madd`/`msub`, `sdiv`/`udiv`, `neg`, `mvn`, shifts by a register (`lslv`/`lsrv`/`asrv`, both widths), `cmp`/`tst`/`cbz` of `w` registers, loads and stores of 1, 2, 4 and 8 bytes (also sign-extending, and `ldp`/`stp`), `if`, `if`/`else` on every condition after `cmp`/`tst`/flag-setting instructions, `cbz`/`cbnz`/`tbz`/`tbnz`, counting loops, and an `stp x29, x30` frame. The inputs include edge values such as `0x8000000000000000` and `0xffffffff`; results are 64-bit.

**`aarch64_shrink_a_mismatch`** helps with a failure: `PARANOIA_QEMU_MIN=<seed>:<functions>:<index>` replaces instructions with `nop` one at a time while the machine and the pseudocode still disagree and prints the smallest function that shows it.

After the fixes below, 60 000 random functions of the final generator (60 seeds of 1 000, ten input sets each) agree, and 49 000 earlier ones of the 64-bit forms; a CI job runs 3 000 per push.

**Not covered on AArch64:** calls, jump tables, floating point (checked on gcc's output, below), `csel`/`ccmp` and the other conditional instructions are not generated (they are kept as text). The 32-bit forms are written with their width in the pseudocode (`(unsigned)x`, `(int)x`, `& 31` on a shift amount); a 32-bit `cmp` followed by `mi`/`pl` is not generated, because the pseudocode compares the sign-extended values.

## What it found

The first run agreed on 39 of 60 functions. The comparison found, and the fixes cover (x86 and AArch64 pseudocode share the code, so they were fixed there too):

- a flag-setting result that only a branch reads was dropped, leaving a raw register (`if (rax == 0)`) in the C;
- an expression was moved past an assignment to the same variable (`lsrs r2, r0, #3` then `movs r0, #0xed` then `orrs r2, r0` read the new `r0`), and a copy was propagated across the same kind of assignment;
- a load was moved past a store through a chain of inlined values;
- a logical shift right was printed as `>>` on an `int`, which is arithmetic in C; an arithmetic shift of an expression C types as unsigned was logical; a signed comparison with a literal such as `0xffffffcc`, or with an operand C types as unsigned, was unsigned; a signed division of such an operand was unsigned;
- loops: an argument read only through a loop's phi was not a parameter;
- AArch64: a variable was declared `int` although the register is 64 bits wide, so pointer arithmetic and 64-bit values were cut to 32 bits (variables are `__int64` now); `(unsigned)` casts cut 64-bit values (`(uint64_t)` now); a constant such as `0xae390000` or `1 << 40` was an `int` in C (`LL` suffix, and products and bit operations of constants are written as one literal); `*(uint16_t *)p << 48` shifted an `int` (a narrow load is cast to `uint64_t` when it is an operand); `subs` printed its comparison after the destination had changed; `udiv` divided signed; `ldrsb`/`ldrsh`/`ldrsw` did not sign-extend; `sxtw`, `sxtb`, `ubfx` and `sbfx` were kept as text.
- Thumb lifter: a short `b` and a pre-indexed `ldr`/`str` used the wrong address; `ldrsb`/`ldrsh` did not sign-extend; constants were folded in 64 bits (so `sxtb` of a constant was wrong); 32-bit `push`/`pop` were kept as text.

After the fixes 40 000 random functions (40 seeds of 1 000, ten input sets each) agree.

`it` blocks (`PARANOIA_QEMU_IT=1`, December 2026): `it`, `itt` and `ite` blocks of one or two data instructions after a `cmp`, with any of the fourteen conditions, in about four functions of five. The first runs found two errors in the generator (a `cbz` offset encoded wrongly and branches out of reach) and one in the pseudocode: `c ? (unsigned)x >> 3 : y` is unsigned in C, so an arithmetic shift of it was logical (seed 17); a conditional value with an unsigned arm is now cast like any other unsigned expression. After the fixes 52 000 functions (26 seeds of 2 000, 41 048 of them with `it` blocks) agree; CI runs seven seeds of 2 000.

## What it does not cover

Honest limits of this check, so a green run is not read as more than it is:

- Only the instructions listed above. Inside `it` blocks only single assignments are generated (with `PARANOIA_QEMU_IT=1`; stores in a block are not). `adc`/`sbc`, `tbb`/`tbh`, `ldm`/`stm` other than `push`/`pop`, `ldrd`/`strd`, `clz`, `rev`, VFP and everything else are kept as text by the lifter and are not compared.
- No calls, no stack variables beyond the frame, no function pointers, no jump tables: the functions are leaves of 5–40 instructions. Real compiled code mixes all of these.
- Shifts by a register are left out: `lsls r0, r1` with an amount of 32 or more gives 0 on the machine and is undefined in C, which the pseudocode prints as `x << y`.
- Branch conditions after flag-setting instructions other than `cmp`/`tst`/`cmn` are only compared for `eq`, `ne`, `mi` and `pl` (the result alone decides them); overflow conditions (`vs`, `vc`) are written as `__flags_o` and not compared.
- A function whose `r0` is not written last is decompiled as `void` (the return value is a guess), so its result is not compared, only its memory effects.
- QEMU is a model of the core, not silicon; the instructions used behave the same on any Cortex-M3/M4.
- It checks that the C computes what the code computes, not that it is *readable* or that variables and types are the ones a programmer wrote.

The same idea is applied to x86-64 against the processor itself, see the next section.

## x86-64

`x86_pseudocode_matches_the_processor` (`crates/paranoia-core/src/native_diff_x86.rs`) needs no emulator: random functions are assembled into a small static ELF that runs on the CPU itself (directly on x86-64 Linux, or in WSL), and the same file is decompiled and the C text executed by the interpreter. Set `PARANOIA_X86_RUN` to the command that runs a Linux program (`env` on Linux, `wsl -d kali --` on Windows). `PARANOIA_X86_FUNCS`, `PARANOIA_X86_SEED`, `PARANOIA_X86_VIEW=ssa` (the C·SSA view, which is the default view of the app) and `PARANOIA_X86_SHOW=<text of a reason>` work as expected; `PARANOIA_X86_FAMILY=<name>[,<name>]` picks the instruction families (below) and `PARANOIA_X86_STRICT=1` also fails on a function the interpreter could not run. The first mismatch is reduced to the instructions that matter.

**CI runs the C·SSA view** (job `x86-native`, ubuntu-latest, where the ELF runs natively): six fixed seeds (11, 12, 13, 51, 52, 53), 1 000 functions each, ten inputs per function, strict. It fails on any disagreement and on any function that cannot be compared. **The line-based C view does not pass this comparison, so it is not run in CI** (numbers below).

### Instruction families

The generator draws from the original mix (moves, `add` / `sub` / `and` / `or` / `xor`, 32- and 64-bit shifts by an immediate or `cl`, `imul`, `neg` / `not` / `inc` / `dec`, `lea`, widening moves, partial register writes, loads and stores, `div` / `idiv`, `setcc` / `cmovcc`, branches, diamonds and short loops) and, since this change, from six families that can each be measured alone with `PARANOIA_X86_FAMILY`:

| Family | Instructions | C·SSA before | C·SSA now |
| --- | --- | --- | --- |
| `rotate` | `rol` / `ror` of 32 and 64 bits, by an immediate or `cl` | `__asm`: 96 % of the functions not comparable | 3 000 of 3 000 agree |
| `narrow-shift` | `shl` / `shr` / `sar` / `rol` / `ror` of 8 and 16 bits, by an immediate or `cl` | `__asm` (95 to 96 % not comparable); once modelled, 0.8 % (24 of 3 000) could not be run (a shifted constant was typed `int`) | 3 000 of 3 000 agree |
| `carry` | `adc` / `sbb` (8 to 64 bits, register or immediate) after `cmp`, `add`, `stc`, `clc` or `bt` | `__asm` (96 % not comparable) | 3 000 of 3 000 agree |
| `narrow-arith` | `add` / `sub` / `and` / `or` / `xor` / `neg` / `not` / `inc` / `dec` / `imul` of 8 and 16 bits | `__asm` for all but `add` / `sub` / `and` / `or` / `xor` (83 to 84 % not comparable) | 3 000 of 3 000 agree |
| `bit` | `bswap`, `bts` / `btr` / `btc` with an immediate, `bt` read by `sbb` / `adc` | `__asm` (95 to 97 % not comparable) | 3 000 of 3 000 agree |
| `string` | `rep stosb` / `stosq` / `movsb` / `movsq` on the buffer | `__asm` | **known gap**: 113 of 3 000 comparable (all agree), 2 887 not comparable. Not in the default mix |

Each row is seeds 11, 12 and 13 with 1 000 functions each. The default mix (the original mix and every family except `string`) agreed on all 20 000 functions of 20 seeds (11, 12, 13, 51 to 59, 61 to 68), none not comparable. The generator test `x86_generator_emits_every_family` checks that every instruction above is really produced, and a deliberate fault in the lifter (rotate direction, `adc` as `sbb`) makes 166 and 144 of 300 functions differ, so the comparison does see these instructions.

### Numbers

Seeds 11 to 13, 1 000 functions each, ten inputs per function. Before the fixes below, with the original mix:

| View | agree | differ | not comparable |
| --- | --- | --- | --- |
| C·SSA | 2 989 (99.63 %) | 9 (0.3 %) | 2 (0.07 %) |

After them: 3 000 of 3 000 agree in C·SSA, with the original mix and with each family but `string`.

The line-based C view (the one kept one click away from C·SSA), same seeds:

| Mix | agree | differ | not comparable |
| --- | --- | --- | --- |
| original | 534 (17.8 %) | 791 (26.4 %) | 1 675 (55.8 %) |
| default (with the new families) | 65 (2.2 %) | 68 (2.3 %) | 2 867 (95.6 %) |

The functions are deliberately hostile (many narrow and partial register operations, flags read across instructions), so the shares are not what compiled programs would show; they do say that the line-based x86 pseudocode must be checked against the listing and that C·SSA is the view to trust. The main causes in the line-based view: it ignores operand width (a 32-bit move between registers keeps all 64 bits), partial registers and flags that survive a branch are not modelled, shifts by a register are written without the CPU's mask, and it writes what it does not model as `__asm`.

On x86-64, C·SSA follows the same width rules as the AArch64 pseudocode: variables are `__int64`, a 32-bit write is `(uint32_t)(…)` or `& 0xffffffffLL`, signed operations of narrower operands say so. Before that it agreed on 82 and differed on 205 of the 3 000.

### Fixed because of this comparison

C·SSA (checked on further seeds as well; each has a regression test that runs the generated text, see `x86_ssa_view_*`):

- `cmp r32, 0x80000000` followed by an unsigned condition printed the immediate as `-0x80000000LL`, which made the whole comparison a signed 64-bit one that is never true (all 9 differences of seeds 11 to 13 were of this kind or the next one).
- The same immediate followed by `js` / `jns` printed a 64-bit difference whose sign is not bit 31 of the 32-bit result; a 64-bit compare of two small constants printed `(0x1ab02e6a - -0x781a5f0a) < 0`, an `int` subtraction that overflows.
- `movsxd` followed by a shift or `add` / `sub` / `imul` was typed `int`: `(int)x << 56` shifts an `int`, `(int)x - 0x34023d7a` wrapped at 32 bits where the processor works on 64.
- An expression written in place (a divisor built from `ecx & 0x7fffffff | 1`) was read after the register it uses had been assigned again.
- A signed `%` by a divisor that contains a logical shift was typed `uint64_t` and so unsigned (`idiv` leaves a negative remainder).
- `neg` of a `neg` printed `--x`, the decrement operator.
- A flag merged into a register (`setb r8b` into a register holding `0x100`) and then shifted, or a constant that is shifted (`(0xffff9a56 & 0xff) << 56`), was an `int` shift.
- `sbb r, r` read a register that holds nothing (it is minus the carry, whatever the register held).

Line-based C view: sign extension from memory or a narrow register read the value as unsigned; `shr` was printed as an arithmetic shift of a signed variable; `div` / `idiv` after `xor edx, edx` / `cdq` / `cqo` were `__asm` blocks; a negative 32-bit constant stayed negative in a 64-bit use; `sub r, r` read a variable that no longer had a value; `cmp` followed by `js` / `jns` printed an undeclared `__flags_s`.

### What the x86-64 check does not cover

- No calls, no stack variables, no jump tables, no memory operands for the new families, no SSE or x87: the functions are leaves of a few dozen instructions on registers and a 64-byte buffer.
- The carry flag is known after `cmp`, `test`, `add` (32 and 64 bits, register or immediate), `stc`, `clc` and `bt`. After `sub`, `adc`, `sbb`, a shift, a rotate or `cmc` an `adc` / `sbb` stays an `__asm` block, and the generator does not produce those pairs.
- `setcc`, `cmovcc` and `jcc` after `bt` (and ZF, SF after a rotate or a shift by a count that can be 0) are not modelled and not generated: the branch generator always sets its own flags first.
- `xchg`, `cmc`, the string instructions (`rep stos` / `movs`, the `string` family above) and the high byte registers (`ah` …) are not modelled in C·SSA; of these the generator produces only the string instructions, and they are not in the default mix.
- The reference is this CPU (the GitHub runner or the local one), not every x86-64 CPU; the instructions used are architecturally defined, except that the flags the architecture leaves undefined are never read.
- It checks that the C computes what the code computes, not that it is readable or that variables and types are the ones a programmer wrote.

> `PARANOIA_X86_RUN` takes any command that runs a Linux program given its path. [`x86-run`](https://github.com/anthropics/rattle/tree/main/x86-model) from Anthropic's Rattle, which runs programs on a formal model of the processor, has that shape. We have not run the comparison with it; every number on this page comes from a real CPU or QEMU.

### Compiler output (gcc)

The functions above are hand-made and hostile on purpose. `compiled_c_pseudocode_matches_the_processor` (`crates/paranoia-core/src/compiled_diff.rs`) checks what a compiler really writes: random C functions (32- and 64-bit parameters, locals of 8 to 64 bits, arithmetic, shifts, `/` and `%` with a non-zero positive divisor, comparisons, `?:`, `if` / `else`, bounded `for` loops, reads from a byte buffer) are compiled by gcc at `-O1`, `-O2` and `-Os` (`-fwrapv`, no vectorisation), the program runs natively and prints each result, and the same ELF is decompiled and the C·SSA text executed by the interpreter. Set `PARANOIA_GCC_RUN` to the prefix that runs Linux commands (`env`, or `wsl -d kali --` on Windows; gcc must be there); `PARANOIA_GCC_FUNCS`, `PARANOIA_GCC_SEED`, `PARANOIA_GCC_VIEW=c` (the line-based view), `PARANOIA_GCC_SHOW=<text of a reason>` (prints the first function that could not be compared for it) and `PARANOIA_GCC_STRICT` (fail on a function that cannot be compared) work as for the other comparisons. CI runs it (job `gcc-native`, seeds 1 to 5, 60 functions each); it fails on a mismatch, not on a function it cannot compare.

`PARANOIA_GCC_TARGET` picks another processor: gcc's cross compiler builds the program and QEMU's user emulation runs it. Two hundred seeds (1–200), 150 functions each, three optimisation levels, eight inputs per function, C·SSA:

| Target | Compiled functions | Agree | Differ | Not comparable |
| --- | ---: | ---: | ---: | ---: |
| x86-64 (this processor) | 90 000 | 83 024 | 0 | 6 976 |
| `aarch64` | 90 000 | 88 371 | 0 | 1 629 |
| `arm` (ARMv7) | 90 000 | 89 189 | 0 | 811 |
| `thumb` (ARMv7) | 90 000 | 89 292 | 0 | 708 |
| `riscv64` | 90 000 | 89 667 | 0 | 333 |
| `mips` (big-endian) | 90 000 | 89 836 | 0 | 164 |
| `mipsel` | 90 000 | 89 836 | 0 | 164 |
| `ppc` (32 bits, big-endian) | 90 000 | 89 451 | 0 | 549 |
| `ppc64le` | 90 000 | 88 958 | 0 | 1 042 |

No function that could be compared computes something else than gcc's code. A function that cannot be compared contains an instruction the pseudocode still writes as `__asm`, on x86-64 mostly 8- and 16-bit register forms and SSE moves. The numbers were measured on 23 December 2026 with the gcc of Ubuntu; CI repeats a smaller run on every push (jobs *Pseudocode vs gcc output*). The size of the run matters: 60 750 functions had shown no difference when larger runs found eleven rare errors. Five were in how C reads the text: a negated condition whose inner comparison was flipped instead of the outer one; the sign of a 32-bit difference kept in a 64-bit variable; `-0x80000000`, which C reads as unsigned, in a signed division; the negative of a sign-extended lowest `int`, and the sum of a condition and `0x7fffffff`, both computed in 32 bits. Two were about stack slots: a 16-bit read written as the whole variable, and a byte variable that kept more than a byte. Four were x86-64 instructions: a branch that read a register overwritten after the compare; `dec dl; setg al`, which compares the old `dl` with 1; `bt` followed by a jump, which took its condition from an older compare; and `test ah, 1`, read as a test of `al`. All are fixed, and the table is one run of the fixed version. A rarer one may still be there. These functions do not call each other, use no floating point, no structures and no jump tables, and no 64-bit types on the 32-bit targets, so the table does not describe real programs.

`compiled_switch_pseudocode_matches_the_processor` is the same comparison with a `switch` of eight cases and a default in every function. On each cross target (seeds 1–3, 40 functions, `-O1`, `-O2`, `-Os`: 360 compiled functions per target), measured on 25 December 2026 in CI (`--param=case-values-threshold=5`: by default gcc builds a table on AArch64 only from 11 cases on):

| Target | Functions with a recovered table | Agree | Differ | Not comparable |
| --- | ---: | ---: | ---: | ---: |
| `aarch64` | 349 | 331 | 0 | 29 |
| `arm` (ARMv7) | 355 | 346 | 0 | 14 |
| `thumb` (ARMv7) | 355 | 352 | 0 | 8 |
| `riscv64` | 333 | 334 | 0 | 26 |
| `mips` (big-endian) | 352 | 356 | 0 | 4 |
| `mipsel` | 352 | 356 | 0 | 4 |
| `ppc` (32 bits, big-endian) | 352 | 334 | 0 | 26 |
| `ppc64le` | 349 | 336 | 0 | 24 |

gcc does not always use a table: it may turn a `switch` into comparisons, and then there is nothing to recover. So the test asks for a table in at least half of the functions, not in all of them. On x86-64 (local run, same seeds, 60 functions each) no function differs, but more are not comparable, because `setcc`, `cmovcc` and `div` in these shapes stay `__asm`. Not recovered: a table address or bound loaded in front of the range check's straight line (hoisted out of a loop), and MIPS `$gp`-relative tables (position-independent code).

### Floating point

`compiled_float_pseudocode_matches_gcc` generates random `float` and `double` functions (arithmetic, conditionals, compares, conversions to and from `int`, mixed precisions), compiles them with gcc for AArch64, ARM, Thumb-2, RISC-V 64, MIPS (both byte orders), PowerPC 32 and PowerPC 64 little-endian at `-O1` and `-O2` with `-ffp-contract=off`, runs the result under QEMU and compares the bits of the result with those of the decompiled C, compiled for the host and run on the same arguments (a NaN equals any NaN). Three seeds of 40 functions per optimisation level: no value differs on any target. Between a third and four fifths of the functions can be compared; the rest are left out and counted: the pseudocode still contains `__asm` or an address constant (PowerPC integer/float conversions, `vcvt` forms), or the prototype is another one than the source's (an argument nothing reads disappears; PowerPC passes a `float` as a double), or the C reads the halves of a stack double as words (the C then depends on the byte order of the machine it runs on). On AArch64 (measured on 25 December 2026) 190 of 240 compiled functions could be compared and none differ; `ccmp` / `fccmp` and vector forms stay text there. Since then the generator also writes values rounded to half precision (AArch64) and two compares in one condition, and builds a third time with `-ffp-contract=fast`, so fused multiply-add and `fccmp` are compared; vector instructions are checked by unit tests only. Not covered: NaN and infinity payloads (the C compares are the ordinary ones), `long double`, vectors, functions with more than two floating-point arguments on MIPS, and the aliasing of `s0`–`s31` with `d0`–`d15` on ARM32 (a function is compared in one precision there).

Found by it, and fixed: a function that returns a value computed in a loop was written as `void` (the return type was guessed from the last instructions of the block with the `ret`; it now follows the accumulator in the SSA form); `div` / `idiv` were `__asm` unless `xor edx, edx` / `cdq` came right before them (gcc puts other instructions between, and uses `xor edx, edx` before a signed division it knows is non-negative); `mul` / `imul` with one operand (how gcc divides by a constant), `cdqe` and `cwde` were `__asm`; `cmovcc` / `setcc` were not recognised when the compiler changed a compared register after the `cmp` (`cmp edx, edi; mov edx, 0; cmovle …`). A second round: `movsx` / `movzx` into a 16-bit register (`movsx dx, dl`, the rest of the register stays) and `cbw` were `__asm` (120 to 99 functions not comparable).
