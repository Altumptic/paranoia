# Open work: what is left, who can do it, how to tell it is done

The [roadmap](ROADMAP.md) says what exists. This page covers the seven items that need more than a patch: for each, what it is, who can do it (an agent with CI, or a person), how to check it, and what counts as done. Update it in the same change that moves an item.

Rules for all of them:

- Nothing is ticked in the roadmap until a test or a CI job shows it. State a limit where the code has one.
- Pseudocode work is checked by running the generated C against the processor (QEMU), never by reading it. See [VERIFICATION.md](VERIFICATION.md).
- Anything public (a Flathub submission, a post) is done by the owner or with the owner's explicit yes.

## 1. Floating point in the decompiler: what is still text

Scalar `float` and `double` are lifted on AArch64, ARM32, Thumb-2, RISC-V, MIPS and PowerPC and compared with QEMU ([VERIFICATION.md](VERIFICATION.md#floating-point)).

**Open.** Vector instructions outside AArch64, and on AArch64 those on parts of a register (`v0.8b`, one lane), shuffles, widening and reductions; a register used both whole and as a scalar; vector operations are not compared with a compiler; NaN ordering (compares are written as C writes them); PowerPC 32 and big-endian conversions through the halves of a stack `double`.

**Done when.** The form is a value in the pseudocode and the comparison generates it with no mismatch.

## 2. Jump tables for `switch`: the hoisted and `$gp` forms

x86, ARM32, Thumb-2, AArch64, RISC-V, MIPS and PowerPC recover the tables gcc writes (`switch.rs`, `switch_risc.rs`).

**Open.** Tables whose address or bound is loaded in front of the range check's straight line (hoisted out of a loop), MIPS `$gp`-relative tables, and the shapes of other compilers than gcc.

**Done when.** A compiled `switch` of that form recovers its case count and targets.

## 3. Checks on clang, Rust, MSVC and Mach-O binaries

**Now.** CI builds a corpus with gcc, clang, rustc and MSVC (ELF, Mach-O, PE) and measures function discovery and names (`bench/toolchains.mjs`). The pseudocode comparison still uses gcc only.

**Open.** The pseudocode comparison on clang output; the numbers in [BENCHMARK.md](BENCHMARK.md) on each release tag.

**Who.** An agent.

## 4. Checks on real firmware

**Now.** Base-address guessing and the Cortex-M logic are measured on synthetic and a few real dumps.

**Needs from a person.** Images. Pick vendor SDK samples or open firmware (their licences must allow redistribution of hashes; the images themselves are not committed). Put the download URLs and SHA-256 in `bench/corpus/firmware.json`, then an agent can write the measurement job.

**Done when.** At least ten images of three vendors are measured: base-address guess, vector table, function discovery, with the failures listed in [FIRMWARE.md](FIRMWARE.md).

## 5. Screen reader audit

**Now.** A static lint of accessible names and a contrast test run in CI. That is not a screen-reader test.

**Needs a person** with NVDA (Windows), VoiceOver (macOS) or Orca (Linux). Checklist, per screen (welcome, file, code, graph, C view, bytes, preferences, command palette):

- Tab order follows the reading order; every control has a name and a role; the focus is visible.
- Dialogs trap focus, announce their title, close with `Esc` and return focus.
- The function list, the listing and the graph can be used without a mouse; changes (rename, analysis finished, an error) are announced.
- Nothing relies on colour alone.

Write findings as issues with the screen reader, its version and the steps; an agent fixes them and the person re-tests.

**Done when.** The checklist passes on two screen readers and the result is recorded in [PRIVACY.md](PRIVACY.md#accessibility) with the date and versions.

## 6. Flatpak: the window inside the sandbox (done)

CI opens the window of the built Flatpak under a virtual display (`.github/workflows/flatpak.yml`, #126).

## 7. Flathub submission

**Needs the owner.** It is a public pull request to `flathub/flathub` from the owner's account, and Flathub's review team asks questions in it.

Steps:

1. Item 6 is done, and `flatpak-builder-lint` reports no errors for the manifest and the AppStream file (`packaging/flatpak`).
2. The app id is decided (see [RENAME.md](RENAME.md)): Flathub does not let it change later.
3. Fork `flathub/flathub`, add the manifest on a branch named after the app id, open the pull request, answer the review.
4. After acceptance the owner gets a repository `flathub/<app id>`; releases are then updated there (the generator in `packaging/flatpak` fills the checksums).

**Done when.** The app is in the Flathub store and the roadmap line says so.
