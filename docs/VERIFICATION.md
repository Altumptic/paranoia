# Is the pseudocode right? Running it against the machine

Pseudocode that looks plausible can still compute something else. For Thumb-2 (Cortex-M) and AArch64 Paranoia checks the generated C against real hardware semantics, with no compiler involved. The method is described for Thumb first; [AArch64](#aarch64) follows the same steps.

1. A generator writes random Thumb-2 functions: ALU and shift instructions, loads and stores of every size (also sign-extending and with pre/post-index write-back), `if` and `if`/`else` on every condition after `cmp`, `tst` and flag-setting instructions, `cbz`/`cbnz`, counting loops (`do … while` and `while`), a `push {r4, r5, lr}` frame with `r4` as a variable, 32-bit forms (`movw`/`movt`, shifted-register operations, `addw`/`subw`, `mul`/`mla`, `udiv`/`sdiv`, `uxtb`/`sxtb`/`uxth`/`sxth`).
2. They are assembled into one image together with a driver, and run in **QEMU's Cortex-M model** (`lm3s6965evb`) on ten input sets each (edge values and random ones). The driver prints every result over the UART.
3. The same image is opened as a raw Thumb image, analysed, and the **text** of each function's pseudocode is parsed and executed by a small interpreter for the C subset Paranoia writes (`int` arithmetic, `(unsigned)` and `(int)` casts, `*(uintN_t *)` memory, `if`/`else`, `while`, `do`, `for`, `goto`, `switch`). Its integer rules are C's: an `int` shifts arithmetically, a literal like `0xffffffcc` is unsigned and makes the expression unsigned.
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

**Not covered on AArch64:** calls, jump tables, floating point, `csel`/`ccmp` and the other conditional instructions are not generated (they are kept as text). The 32-bit forms are written with their width in the pseudocode (`(unsigned)x`, `(int)x`, `& 31` on a shift amount); a 32-bit `cmp` followed by `mi`/`pl` is not generated, because the pseudocode compares the sign-extended values.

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

## What it does not cover

Honest limits of this check, so a green run is not read as more than it is:

- Only the instructions listed above. `it` blocks, `adc`/`sbc`, `tbb`/`tbh`, `ldm`/`stm` other than `push`/`pop`, `ldrd`/`strd`, `clz`, `rev`, VFP and everything else are kept as text by the lifter and are not compared.
- No calls, no stack variables beyond the frame, no function pointers, no jump tables: the functions are leaves of 5–40 instructions. Real compiled code mixes all of these.
- Shifts by a register are left out: `lsls r0, r1` with an amount of 32 or more gives 0 on the machine and is undefined in C, which the pseudocode prints as `x << y`.
- Branch conditions after flag-setting instructions other than `cmp`/`tst`/`cmn` are only compared for `eq`, `ne`, `mi` and `pl` (the result alone decides them); overflow conditions (`vs`, `vc`) are written as `__flags_o` and not compared.
- A function whose `r0` is not written last is decompiled as `void` (the return value is a guess), so its result is not compared, only its memory effects.
- QEMU is a model of the core, not silicon; the instructions used behave the same on any Cortex-M3/M4.
- It checks that the C computes what the code computes, not that it is *readable* or that variables and types are the ones a programmer wrote.

The same idea is not yet applied to x86-64 (it is checked on real programs for structure and call targets, see [BENCHMARK.md](BENCHMARK.md) and [ROADMAP.md](ROADMAP.md)).

## x86-64

`x86_pseudocode_matches_the_processor` (`crates/paranoia-core/src/native_diff_x86.rs`) needs no emulator: random functions are assembled into a small static ELF that runs on the CPU itself (directly on x86-64 Linux, or in WSL), and the same file is decompiled and the C text executed by the interpreter. Set `PARANOIA_X86_RUN` to the command that runs a Linux program (`env` on Linux, `wsl -d kali --` on Windows); `PARANOIA_X86_FUNCS`, `PARANOIA_X86_SEED`, `PARANOIA_X86_VIEW=ssa` (the C·SSA view) and `PARANOIA_X86_SHOW=<text of a reason>` work as expected. The first mismatch is reduced to the instructions that matter.

**x86 does not pass yet, so CI does not run this comparison.** On 3 000 functions (seeds 11 to 13, 1 000 each, ten inputs per function):

| View | agree | differ | not comparable |
| --- | --- | --- | --- |
| C (default) | 19 % | 27 % | 54 % |
| C·SSA | 99.6 % | 0.3 % (9 functions) | 0.07 % |

The functions are deliberately hostile (many narrow and partial register operations, flags read across instructions), so the shares are not what compiled programs would show; they do say that the x86 pseudocode must be checked against the listing. The main causes: the C view ignores operand width (a 32-bit move between registers keeps all 64 bits), partial registers and flags that survive a branch are not modelled, shifts by a register are written without the CPU's mask, and C·SSA still writes what it does not model (`rol`, `adc`, string instructions, 8-bit shifts) as `__asm` (the generator does not produce those yet, so the table says nothing about them).

On x86-64, C·SSA follows the same width rules as the AArch64 pseudocode: variables are `__int64`, a 32-bit write is `(uint32_t)(…)` or `& 0xffffffffLL`, signed operations of narrower operands say so. Before that it agreed on 82 and differed on 205 of the 3 000.

Fixed because of this comparison (C view): sign extension from memory or a narrow register read the value as unsigned; `shr` was printed as an arithmetic shift of a signed variable; `div` / `idiv` after `xor edx, edx` / `cdq` / `cqo` were `__asm` blocks; a negative 32-bit constant stayed negative in a 64-bit use; `sub r, r` read a variable that no longer had a value; `cmp` followed by `js` / `jns` printed an undeclared `__flags_s`.
