# Roadmap

The goal is to cover the everyday IDA Pro workflow in an open tool that runs entirely on your machine. This page lists what works today and what comes next.

## Direction

Terrako is aimed at people who analyse files they're not allowed to upload anywhere: incident responders, malware analysts, security engineers. That means it has to work offline, be quick, and be safe to point at hostile files. Work done on one sample should not be lost on the next: function memory carries names, comments and now the struct types their variables need to new versions and related samples, from a database that stays on the analyst's machine. It also means that when an AI agent helps with the analysis, the analyst decides what the agent sees and can show afterwards what it saw. That's what `--redact-strings`, `--redact-ips` and `--ledger` in [MCP.md](MCP.md) are for, and the in-app assistant follows the same rule: it can hide the file's strings and IP-like numbers from the model and records what it sent in a local disclosure ledger ([ASSISTANT.md](ASSISTANT.md)).

We don't try to match IDA or Ghidra on the number of architectures. The decompiler covers the seven families Terrako disassembles, from one SSA form and one C writer, and each is compared with running code before it is called done.

Claims on this page are measured, not asserted: a reproducible benchmark compares the decompiler, symbol recovery and call-name agreement with Ghidra on real binaries, and commits the raw results and the failures ([BENCHMARK.md](BENCHMARK.md)).

When two things compete, they're done in this order:

1. crashes or hangs on bad input (coverage-guided fuzzing in CI: [FUZZING.md](FUZZING.md))
2. readable pseudocode on x86/x64, AArch64 and Thumb-2
3. the agent interface and scripting
4. Linux and macOS packages
5. firmware, remote debugging, more architectures

## What works today

✅ done · 🟡 partly · ⏳ not yet

| Feature | | Notes |
| --- | --- | --- |
| PE, ELF, Mach-O | ✅ | Universal binaries, chained fixups, forwarders, TLS callbacks |
| Raw images and firmware | 🟡 | Flat `.bin`, Intel HEX and S-record with the CPU and base you give (or a guess); Cortex-M vector table. See [FIRMWARE.md](FIRMWARE.md). The base-address guess and the Cortex-M logic are tested on synthetic images, not yet on real firmware; function discovery in raw x86-64 and AArch64 dumps was measured on seven dumps cut from real programs (94.8–99.8 % on six, 63.7 % on MinGW Rust) |
| COFF/OMF, DEX, NE/LE | ⏳ | |
| x86, x86-64 | ✅ | |
| AArch64 | ✅ | `adrp`-based references; calls through `adrp` + `add` + `blr` are followed |
| ARM32, Thumb-2 | ✅ | Mixed ARM/Thumb images, tracked per address |
| RISC-V | ✅ | RV32/RV64 IMAFDC, compressed instructions |
| MIPS | ✅ | 32/64-bit, both byte orders, delay slots |
| PowerPC | ✅ | 32/64-bit, both byte orders, common AltiVec/VSX |
| Function discovery | ✅ | Entry, exports, symbols, `.pdata`, ELF `.eh_frame_hdr`, Mach-O `LC_FUNCTION_STARTS`, Go's function table. A stripped GNU `ls` goes from 18 functions to 446 with the unwind table (recorded in the CHANGELOG entry for function discovery from `.eh_frame_hdr`); a stripped Go program keeps all its functions and names |
| Analysis options | ✅ | Unreferenced-function search, built-in signatures, shortest string, SSA passes, and user-marked non-returning functions (plus built-in Rust/Go/Rattle panic/abort recognition) |
| Function memory | ✅ | Binary diff and a local knowledge base of named functions, with measured accuracy. Remembers the struct types its typed variables need. See [FUNCTION-MEMORY.md](FUNCTION-MEMORY.md) |
| Switch tables | 🟡 | x86: absolute, MSVC RVA and PIC relative tables. ARM32, Thumb-2, AArch64, RISC-V, MIPS, PowerPC: the shapes gcc writes. Not yet: MIPS `$gp`-relative tables |
| C++ classes | 🟡 | MSVC RTTI in PE (x86, x64): class names, bases, virtual tables, virtual functions named by class, also when stripped. Itanium (GCC, Clang) from symbols or, when stripped, from `type_info` objects through relative relocations (x86-64, AArch64). In pseudocode `this` has its class, members are named by offset and virtual calls on known objects name the slot. See [CPP.md](CPP.md) |
| Listing, graph, cross references | ✅ | |
| Rename, comments, bookmarks | ✅ | Also pseudocode variables (`N` on a selected variable) |
| Define code, data, strings; create functions | ✅ | |
| Auto names, demangling | ✅ | IDA-style names; MSVC, Itanium, Rust and Rattle `.thunk`/`.shortcut` demangling; toolchain detection for Rust, Go (`.go.buildinfo`), Rattle and C/C++ |
| Search | ✅ | Bytes, text, immediates |
| Hex view, patching, assembler | ✅ | NOP/invert/force-jump on x86 and AArch64; an x86 assembler for anything else |
| Pseudocode, x86/x64 | 🟡 | Typed variables, API constants, loops and `switch`, struct member access, types across calls. The default C view is built from SSA (C·SSA: `if`/`else`, loops, `switch` with case bodies, types you set, struct members, API constants); the line-based C view stays one click away |
| Pseudocode, ARM32 and Thumb-2 | 🟡 | Experimental, same engine as AArch64 (AAPCS). Conditional instructions and `it` blocks are values. Compared with QEMU on random and on gcc-compiled functions ([VERIFICATION.md](VERIFICATION.md)); scalar VFP (single and double: arithmetic, loads and stores, conversions, compares, `vpush`/`vpop`) is lifted and compared with QEMU on random gcc-compiled `float`/`double` functions ([VERIFICATION.md](VERIFICATION.md#floating-point)); NEON stays text; not compared with real firmware |
| Pseudocode, RISC-V, MIPS, PowerPC | 🟡 | Experimental, same engine. Compared with QEMU on gcc-compiled functions: RISC-V 64, MIPS in both byte orders, PowerPC 32 and PowerPC 64 little-endian. Scalar floating point is lifted (single and double: arithmetic, loads and stores, compares and the branches on them, conversions between precisions, calls with float arguments and results) , unit-tested and compared with QEMU on random gcc-compiled `float`/`double` functions ([VERIFICATION.md](VERIFICATION.md#floating-point)); PowerPC integer/float conversions and RISC-V `fmadd` stay text. Jump tables as gcc writes them (not MIPS `$gp`-relative ones), imported functions often unnamed on MIPS and RISC-V |
| Pseudocode, AArch64 | 🟡 | Experimental, built from the SSA form. Types come from the prototypes of called libc and WinAPI functions and from the types you set (`Y`: signature, declaration, `->field`), and they follow calls (a caller's typed argument types the callee's parameter, a callee's result type types the variable that stores it). Compared with QEMU on 60 000 random functions of the supported instructions ([VERIFICATION.md](VERIFICATION.md#aarch64)). Scalar floating point is lifted and compared with QEMU on random gcc-compiled `float`/`double` functions ([VERIFICATION.md](VERIFICATION.md#floating-point)); vectors, half precision and fused multiply-add stay text |
| Operand display (`H` `R` `B` `M`) | ✅ | Windows and POSIX enums applied to API arguments |
| Local types, structs, enums | ✅ | C declarations; apply a struct to data |
| Stack frames | ✅ | Same names as the pseudocode |
| API prototypes | ✅ | 366 entries in `crates/paranoia-core/src/protos.rs`: WinAPI, libc, POSIX and bionic, Apple and Android APIs (counted in the source) |
| FLIRT signatures | ✅ | IDA `.sig` (v5–10) and `.pat`; writes `.pat`. Referenced-function checks not used yet |
| Ready-made signatures | ✅ | MSVC x64 static CRT (4 664), Rust std (580) and musl libc (1 023) packs built in, ≥99 % precision when measured on independent builds; Go names come from the pclntab. See [SIGNATURES.md](SIGNATURES.md) |
| Benchmark | ✅ | Reproducible comparison with Ghidra on real binaries: coverage, naming, call-name agreement, time. Raw JSON and the failures are included. See [BENCHMARK.md](BENCHMARK.md) |
| Case studies | ✅ | Three worked walk-throughs with commands and hashes: a stripped Go binary, an MSVC `/MT` binary and a real version diff. See [CASE-STUDIES.md](CASE-STUDIES.md) |
| PDB, DWARF | ✅ | Names, globals, source lines, struct/union/enum types |
| Call graph | ✅ | |
| Scripting | ✅ | Python (`idc`/`idautils` names), JavaScript, headless batch mode |
| Plugins | ✅ | Commands only. See [PLUGINS.md](PLUGINS.md) |
| AI assistant | ✅ | Local or hosted models, model list, connection test, binary triage, apply-as-comment, opt-in string/IP redaction, hash-chained disclosure ledger viewer, and REA/MCP Connect hub. See [ASSISTANT.md](ASSISTANT.md) |
| MCP server | ✅ | Read-only by default (`triage_summary`, `list_types`, `read_bytes`), write tools (`set_prototype`, `set_var_type`) gated by `--allow-writes`, redaction, disclosure log, names shared with the app. See [MCP.md](MCP.md) |
| Debugger | 🟡 | Local Windows (x64, 32-bit), Linux x86-64 and Linux ARM64 programs. The ARM64 one is new and tested on CI's ARM runner only. A GDB remote client reaches `gdbserver` and QEMU targets ([REMOTE-DEBUGGING.md](REMOTE-DEBUGGING.md)); no local macOS debugger |
| IDC export, undo/redo | ✅ | |
| Triage first screen | ✅ | Shown immediately in Overview on open (and via `paranoia triage`): toolchain/language, packer verdict, code breakdown, suspicious API clusters, top user functions and top referenced strings |
| Collaboration | 🟡 | Local-first git export/import for the knowledge base (`paranoia memory sync-export` / `sync-import`, per-function merge) and per-binary workspace annotations (`paranoia workspace export` / `import`) |

## Next

Version numbers are targets. A step counts as done when its check passes on CI.

### 0.8: agent interface and function memory (released)

- [x] `paranoia mcp` with redaction, disclosure log, `triage` and `--workspace`
- [x] `paranoia ledger` checks a disclosure log
- [x] The CLI is part of the release, for Windows, Linux and macOS
- [x] Try the AI assistant against a real local model server and write down what works ([ASSISTANT.md](ASSISTANT.md))
- [x] Function memory: binary diff and a local knowledge base ([FUNCTION-MEMORY.md](FUNCTION-MEMORY.md))
- [x] Go's function table; `paranoia query` for other tools ([QUERY.md](QUERY.md)), used by the REA provider

Moved to the next releases: redaction of symbol and function names on request. Strings and numbers that look like IP addresses are redacted now, in both the MCP server and the in-app assistant, with a disclosure log for each.

### 0.9: every platform, benchmark, 32-bit PE (released)

- [x] Desktop app for Windows, Linux (x64, ARM64) and macOS (ARM64, x64), built and smoke-tested by CI ([SIGNING.md](SIGNING.md) for what is not signed)
- [x] Reproducible benchmark against Ghidra, and the gaps it found closed: PE COFF symbols, 32-bit PE function discovery ([BENCHMARK.md](BENCHMARK.md))
- [x] Built-in signature packs, privacy for agents and the assistant, function memory with struct types

### 0.10: AArch64 decompiler

- [x] Lift AArch64 into the SSA form (arithmetic, moves, shifts, loads/stores, branches, calls)
- [x] C, C·SSA and SSA views for AArch64. On two Go binaries, 5 700 of 5 720 functions call the same functions as the listing
- [ ] Check signatures against symbols on Go, Rust and clang binaries (target: 90 % right)
- [x] Types from the prototypes of called functions: argument counts, `void` results, parameter and variable types (C·SSA on x64 and AArch64)
- [x] Plugin hotkeys and event hooks (`open`, `rename`), trusted versions only ([PLUGINS.md](PLUGINS.md))
- [x] Assistant: follow-up chat about a function, and Name many functions… with review before anything is renamed ([ASSISTANT.md](ASSISTANT.md))
- [x] Variable types you set (`Y`) apply to AArch64 pseudocode, travel with function memory, and flow from caller to callee across calls
- [x] More prototypes: 146 for POSIX/bionic, Objective-C runtime, libdispatch, Core Foundation, Mach, Security, IOKit, dyld and Android (log, properties, assets, native window, JNI entry points)
- [ ] A corpus of clang and Rust arm64 binaries on CI
- [x] C·SSA recovers `else` (nested too), `while`, `do … while` and `for`, and writes a jump table as `switch (index)`, moving the blocks its cases name inside the `case`s when they form a run after the switch (27 of the 31 real switches measured; a case whose block is elsewhere keeps its `goto`, and fall-through still works); well-formedness (balanced braces, every `goto` has its label, no unused label) is checked on 3 393 real functions from three files (762 have an `else`), and all 31 functions whose jump table the line-based pseudocode finds get a `switch` in C·SSA too
- [x] A comparison of x86-64 pseudocode with the processor itself ([VERIFICATION.md](VERIFICATION.md#x86-64)); C·SSA agrees on 20 000 random functions
- [x] The line-based C view (now the second view) is labelled as less exact: it agrees with the processor on only 2 % of the random functions and 96 % cannot be compared (it ignores operand widths and partial registers), and its tooltip says so and points to C·SSA
- [ ] Widen what the comparison generates (`rol`, `adc`, string instructions, 8-bit shifts, calls, stack variables, jump tables) and fix what it finds
- [x] C·SSA declares 32-bit variables `uint32_t` (step 1 of the plan below); further cast reduction needs signedness recovery (`int` vs `unsigned`)
- [x] The QEMU comparison for AArch64 (64-bit and 32-bit forms; 60 000 random functions agree, see [VERIFICATION.md](VERIFICATION.md#aarch64))
- [x] Accessibility: a high-contrast theme with an automated contrast test, and a static lint of accessible names, labels and dialog semantics that CI runs ([PRIVACY.md](PRIVACY.md#accessibility))
- [x] Interface language: the language of the system at first (Ukrainian, otherwise English), changed with Мова / Language in the preferences; both dictionaries have the same keys, checked by a test. Documentation and the engine output stay English
- [ ] Accessibility, still open: a screen-reader audit (the lint is static; it is not a screen-reader test)
- [x] Make C·SSA the default on x86/x64: (1) 32-bit variables are `uint32_t` (signedness still open); (2) it applies the prototype and variable types you set and struct member access; (3) API constants; (4) `case` bodies inside the `switch` instead of `goto`s; (5) the app opens it first, and the line-based C view stays one click away

What is left, who can do it and how to tell it is done: [OPEN-WORK.md](OPEN-WORK.md).

### 0.11: Linux and macOS packaging

- [x] AppImage and `.deb` built by CI for x64 and ARM64 (since 0.9.0); Sigstore-signed checksums and attestations cover them
- [x] Flatpak manifest (no network or home access by default) and a generator that fills it from a release's SHA256SUMS ([packaging/flatpak](../packaging/flatpak/README.md)); not yet built with `flatpak-builder` or submitted to Flathub
- [x] Build the Flatpak with `flatpak-builder`: CI does it from the newest final release (x86-64) and runs the engine in the sandbox
- [x] The window opens inside the sandbox: CI starts the built Flatpak under a virtual display, waits for the window and keeps a screenshot (artifact `flatpak-window`)
- [ ] Submit to Flathub (a pull request from the owner's account; steps in [OPEN-WORK.md](OPEN-WORK.md))
- [x] macOS `.dmg` and `.zip` for arm64 and x64, ad-hoc signed (since 0.9.0)
- [ ] macOS notarisation. This needs a paid Apple Developer ID, so it waits until there is one. Signing and notarisation are already wired behind the secrets in [SIGNING.md](SIGNING.md)
- [x] CLI builds for Linux and macOS (since 0.8.0)

### 0.12: firmware and raw images

- [x] Raw loader: pick the architecture, byte order and base address (`--arch`, `--base`, `--entry`, `--big-endian`; a dialog in the app)
- [x] Intel HEX and Motorola S-record, checksums verified
- [x] Cortex-M vector table: handlers become named functions automatically
- [x] Guess the base address of a raw image: from the Cortex-M vector table, or from pointers to strings (a heuristic, [FIRMWARE.md](FIRMWARE.md))
- [x] Guess the CPU of other raw images from machine-code patterns (36 of 37 real files right, none wrong; MIPS, PowerPC, RISC-V, ARM and Thumb only on synthetic data)
- [x] Function discovery in raw x86-64, AArch64, ARM and Thumb images: 94.8–99.8 % of the functions on six of the seven dumps measured (x86-64 and AArch64), 63.7 % on MinGW Rust ([FIRMWARE.md](FIRMWARE.md))
- [ ] Measure the base-address guess and the Cortex-M logic on real firmware images
- [x] Thumb-2 pseudocode, experimental, built from the SSA form like AArch64's (unmodelled instructions stay as text; single assignments in `it` blocks became conditional values in December 2026). Checked by executing it against QEMU's Cortex-M model: 40 000 random functions of the supported instructions agree ([VERIFICATION.md](VERIFICATION.md)); not yet compared with real firmware source ([FIRMWARE.md](FIRMWARE.md))
- [x] SVD files: peripheral and register names in ARM / Thumb listings ([FIRMWARE.md](FIRMWARE.md)); tested on a hand-written file, not yet on vendors' files
- [x] Named memory regions (yours, plus the Cortex-M map), the Cortex-M system registers, and SVD bit-field names in the Inspector

### 0.13: remote debugging

- [x] GDB remote protocol client: `gdbserver` and QEMU's gdbstub, register layout from `target.xml`, breakpoints, step, step over ([REMOTE-DEBUGGING.md](REMOTE-DEBUGGING.md)); tested against a fake server in CI and by hand against a real `gdbserver` (x86-64) and QEMU (Cortex-M); other servers untested
- [x] The first socket the engine opens: only when the user asks, confirmed in a native dialog (host and port, a stronger warning for another machine), validated by the main process, documented in SECURITY-DESIGN before shipping

### Function memory, next steps

- [x] Recognise C runtime and standard library functions from a database built from debug builds — built in: MSVC x64 static CRT, Rust std and musl libc packs, 828 KiB in total, recorded with measured recognition in `sigs/manifest.json` and rebuilt by CI ([SIGNATURES.md](SIGNATURES.md))
- [ ] Measure on more pairs: real version updates of open-source programs, clang and MSVC builds
- [x] Carry struct types along with names: a remembered function brings the Local Types declarations its typed variables need, merged on recall without overwriting a type the file already defines
- [x] Function prototypes: a user-set signature (`Y` on a function, or Edit → Function prototype…) rewrites the pseudocode signature, names and types the parameters, and is carried by function memory

### Benchmark follow-ups

The first published run names its own weaknesses ([BENCHMARK.md](BENCHMARK.md)); these are the concrete follow-ups, in order:

- [x] Import the COFF symbol table that GNU ld leaves in PE images: GNU-linked Rust PE naming went from 5.6 % to 84.2 % (Ghidra 83.7 % on the same files)
- [x] 32-bit PE function discovery: a scan for prologues and relocation targets takes `comctl32` from 380 to 1 913 functions (Ghidra 1 883) and agrees with Ghidra on five system DLLs at about 98 % both ways
- [x] A correctness metric for decompiled C: x86-64 C·SSA is executed against the processor on hand-made functions and on gcc's output for nine targets (810 000 compiled functions, 0 mismatches, 1.5 % not comparable; [VERIFICATION.md](VERIFICATION.md#compiler-output-gcc)). Still open: other compilers (clang, MSVC), floating point and calls
- [x] A second, ELF-only corpus on Linux: 11 files (Go, Rust, Ubuntu system programs), with the fixes it led to ([BENCHMARK.md](BENCHMARK.md#second-run-an-elf-corpus-on-linux-23-december-2026))
- [ ] Mach-O and stripped C++ in the corpus, and a malware corpus published as hashes

### Later

- Signature checks for referenced functions, more built-in libraries
- Plugin-defined sidebar panels, and a plugin gallery
- Debugger for Linux 32-bit and ARM32, and macOS
- An independent security audit

## Editions

The engine, the CLI and the desktop app are open source under Apache-2.0 and will stay that way. A paid edition with team features may come later. It would be built on top of the open version without removing anything from it.
