# Open work: what is left, who can do it, how to tell it is done

The [roadmap](ROADMAP.md) says what exists. This page covers the seven items that need more than a patch: for each, what it is, who can do it (an agent with CI, or a person), how to check it, and what counts as done. Update it in the same change that moves an item.

Rules for all of them:

- Nothing is ticked in the roadmap until a test or a CI job shows it. State a limit where the code has one.
- Pseudocode work is checked by running the generated C against the processor (QEMU), never by reading it. See [VERIFICATION.md](VERIFICATION.md).
- Anything public (a Flathub submission, a post) is done by the owner or with the owner's explicit yes.

## 1. Floating point in the decompiler (ARM32, RISC-V, MIPS, PowerPC)

**Now.** Pseudocode for the four exists (PR #112) without floating point: those instructions stay as text, and a function that returns or takes a `double` shows the wrong signature.

**Plan.** One architecture per change, in this order: ARM32 (VFP), RISC-V (F and D), PowerPC, MIPS.

1. The IR needs values that have a precision: float variables (`float` / `double`), operators `f.add.d` and the like, loads and stores, conversions, comparisons.
2. The C generator types the variables, prints operators, passes floats as arguments and returns them by the ABI (hard-float registers; soft-float code passes them in integer registers).
3. Each lifter maps its instructions: loads, stores, add/sub/mul/div, `sqrt`, `abs`, `neg`, conversions, compares and the move of the result into the flags.
4. The comparison with QEMU gets functions that take and return floats.

**Who.** An agent; verification only through CI (the QEMU job), because it needs the cross compilers.

**Done when.** The QEMU comparison runs float functions of that architecture with no mismatch, and the roadmap row loses "no floating point" for it. Known limits to write down: NaN ordering, `s` and `d` registers on ARM that overlap, calls to functions whose prototype is unknown.

## 2. Jump tables for `switch` on AArch64

ARM32, Thumb-2, RISC-V, MIPS and PowerPC recover them now (`switch_risc.rs`), x86 did before. AArch64 does not: a table jump stays a jump to an unknown address.

**Also open.** Tables whose address or bound is loaded in front of the range check's straight line, and MIPS `$gp`-relative tables.

**Done when.** A compiled `switch` (gcc, `-O2`) recovers its case count and targets, and `compiled_switch_pseudocode_matches_the_processor` no longer skips `aarch64`.

## 3. Checks on clang, Rust, MSVC and Mach-O binaries

**Now.** The comparison and the benchmark use gcc output and a few real files. Signature and name accuracy on other toolchains is a target (90 %), not a measurement.

**Plan.** A corpus built on CI (nothing downloaded by hand): the same C and Rust sources compiled with clang, rustc, MSVC (Windows runner) and, on macOS runners, to Mach-O. A job measures function discovery, names and the pseudocode comparison on each, and writes the numbers to `bench/results`.

**Who.** An agent.

**Done when.** The job runs on every release tag, the numbers are in [BENCHMARK.md](BENCHMARK.md) with the raw files, and failures are listed, not hidden.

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

## 6. Flatpak: the window inside the sandbox

**Now.** CI builds the Flatpak and runs the engine in the sandbox, not the window.

**Plan.** A CI job starts the built Flatpak under a virtual display (Xvfb), opens the sample file with the same smoke test the packaged app uses, and takes a screenshot. It fails if the window does not open or the engine does not answer.

**Who.** An agent.

**Done when.** The job is green on a release tag and keeps the screenshot as an artifact.

## 7. Flathub submission

**Needs the owner.** It is a public pull request to `flathub/flathub` from the owner's account, and Flathub's review team asks questions in it.

Steps:

1. Item 6 is done, and `flatpak-builder-lint` reports no errors for the manifest and the AppStream file (`packaging/flatpak`).
2. The app id is decided (see [RENAME.md](RENAME.md)): Flathub does not let it change later.
3. Fork `flathub/flathub`, add the manifest on a branch named after the app id, open the pull request, answer the review.
4. After acceptance the owner gets a repository `flathub/<app id>`; releases are then updated there (the generator in `packaging/flatpak` fills the checksums).

**Done when.** The app is in the Flathub store and the roadmap line says so.
