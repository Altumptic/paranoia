# Changelog

Notable changes in each release. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and versions follow [SemVer](https://semver.org/) (0.x: minor versions may change behaviour). Release notes on GitHub have the download links and how to verify them.

## 0.12.0 — 2026-12-23

### Security
- The build tools use minimatch 11 (two advisories of moderate severity; it runs on the build machine only).
- The build tools use node-tar 8.1.12 instead of 7.5.24, which removes the 22 node-tar advisories (symlink escapes, PAX header injection, memory exhaustion on crafted archives) that the dependency audit had accepted until 31 January 2027 (PSB-EX-7). tar runs only on the build machine; the app itself has no runtime dependencies.
- Six defects in the handling of malformed or hostile input, found by coverage-guided fuzzing and fixed, each with a regression test ([docs/FUZZING.md](docs/FUZZING.md)): an engine abort (stack overflow) in the C·SSA view of a long instruction chain; a panic on a `.pat` file with non-ASCII bytes; a panic on C declarations with a no-break space; minutes of work on a Thumb image with a long run of zeros (SSA view: 158 s, now 0.16 s), on corrupt ELF files with very large functions (pseudocode: 200 s, now 3 s) and on a universal Mach-O header with a corrupt architecture count (refused at once).

- The commands the "Connect an agent" dialog offers to copy are quoted for the shell they are pasted into. They contain the path of the opened file, and a sample with a name such as `a$(calc).exe` could run a command when the text was pasted.
- A crafted ELF file with a data section at the end of the address space made the search for C++ classes use all memory; a crafted PE file with very many classes took minutes to open.
- Sending a report about the whole file to a hosted model asks on its own and says what the report holds. Before, the question spoke of one function, and an earlier yes for a function covered it.
- The compiler version read from a file is quoted in `triage_summary`, `paranoia triage` and the assistant's report, so string redaction covers it and an agent sees that it is text from the file.
- An agent set up from the app writes its own ledger, `agent-ledger.jsonl`. It shared the assistant's, which broke the hash chain and put answer text into a file that is said to hold none. Two programs that write to one ledger now keep one chain.

### Added
- Pseudocode for ARM32, RISC-V (32 and 64 bits), MIPS and PowerPC (32 and 64 bits, both byte orders); before, these had disassembly and graphs only. ARM, Thumb-2 and AArch64 conditional instructions are values now, not text. Random C functions compiled by gcc for x86-64 and eight other targets are run and compared with their pseudocode: of 810 000 compiled functions none differ and 12 376 (1.5 %) could not be compared ([docs/VERIFICATION.md](docs/VERIFICATION.md#compiler-output-gcc)). Scalar floating point is lifted on AArch64, ARM32 and Thumb-2 (VFP), RISC-V (F and D), MIPS (COP1) and PowerPC: arithmetic, `sqrt`, loads and stores, conversions, compares and the branches on them, `double`/`float` parameters, return values and call arguments and results. It is covered by unit tests and compared with QEMU on random gcc-compiled `float`/`double` functions for ARM, Thumb-2, RISC-V 64, MIPS and PowerPC (no value differs; some functions cannot be compared, see VERIFICATION.md); an ordered compare is read as C reads it (NaN is not told apart).
- Fused multiply-add is `fma()` / `fmaf()` (AArch64, ARM32, RISC-V, PowerPC); AArch64 `fccmp` and half precision (`h` registers, shown as `float`) are values; PowerPC conversions between integers and floating point are decoded (`lfiwax`, `lfiwzx`, `stfiwx`, `fcfids`, `mtvsrwa` and the others) and lifted.
- AArch64 vector registers used whole are values: `q` loads and stores, `movi` / `dup`, and lane-wise `add`, `sub`, `mul`, `and`, `orr`, `eor`, `fadd`, `fsub`, `fmul`, `fdiv`, written as `__add_4s(a, b)`. Checked by unit tests, not against a compiler. A register that the same function also uses as a scalar keeps its vector instructions as text, and other vector instructions stay text.
- The toolchain corpus in CI builds with MSVC too.
- Jump tables on ARM32, Thumb-2, AArch64, RISC-V, MIPS and PowerPC (32 and 64 bits): the listing and the graph show the cases, and C·SSA writes `switch (index)`. Before, only x86 had them and the jump stayed a `goto` to an unknown address. Checked in CI on random gcc-compiled functions with a `switch` ([docs/VERIFICATION.md](docs/VERIFICATION.md#compiler-output-gcc)).
- C++ classes in the pseudocode: `this` has its class in virtual methods, an object whose virtual table is set has its class, members read or written get names by offset (`a1->field_18`), a virtual call on an object of a known class names its slot (`v4->vfunc_2(i)`, or the method when its name is known), and table addresses read `&Book::vftable` ([docs/CPP.md](docs/CPP.md)). The app lists the classes with their bases, virtual tables and functions (menu View → List: C++ classes).
- A call in C·SSA passes the arguments the called function reads, a few calls deep, instead of every register that might hold one; addresses in it show the string, function or variable they point to.
- Thumb-2 `it` blocks in pseudocode: an instruction in a block that is a single assignment becomes a conditional value read from the compare before the block (`cmp r0, #0; it eq; moveq r0, #1` is `a1 == 0 ? 1 : a1`). Stores in a block stay as text with their condition. Checked against QEMU's Cortex-M model on 52 000 random functions, 41 048 of them with `it` blocks; CI runs seven seeds.
- C++ classes from MSVC run-time type information in PE files (x86 and x64), stripped ones included: class names, base classes and virtual tables; every virtual function becomes a function and, without a better name, is named after its class (`Widget::vfunc_2`). Itanium classes (GCC, Clang) come from `vtable for` symbols or, in stripped programs, from `type_info` objects read through the relative relocations of position-independent x86-64 and AArch64 files; Ubuntu's stripped `gdb` gives 374 classes. `paranoia classes` lists them. Checked in CI against the PDB and the symbols of a test program built three ways ([docs/CPP.md](docs/CPP.md)).
- Coverage-guided fuzzing with cargo-fuzz: targets for executables (`load`), firmware images (`raw`) and the files loaded next to a binary (`sidecar`: PDB, FLIRT, `.pat`, SVD, C types), a seed generator, and a CI job that runs each target for three minutes per push ([docs/FUZZING.md](docs/FUZZING.md)).
- The «Про файл» (About the file) tab now says how the file was built (language, compiler, version, Go module), whether it looks packed, what its imports allow, and which functions and strings to look at first. The same report is on the command line as `paranoia triage <file>`. It lists abilities seen in the imports, not a verdict: ordinary programs use the same calls.
- Toolchain detection for Go (`.go.buildinfo`), Rust, Rattle and C/C++ (GCC, Clang, MSVC, MinGW).
- Functions that never return: runtime panics and aborts of Rust, Go and Rattle are recognised, and you can mark your own from the context menu of the listing. Marked functions are listed in the preferences.
- `paranoia query` gained `info`, `triage`, `cfg`, `bytes`, `types`, `annotations` and `--workspace`; the format stays `paranoia-query/1`.
- `paranoia mcp` gained `triage_summary`, `list_types` and `read_bytes`, and, with `--allow-writes`, `set_prototype` and `set_var_type`. `read_bytes` is refused while `--redact-strings` or `--redact-ips` is on, because raw bytes would show what redaction hides.
- Function memory and annotations can be kept in git: `paranoia memory sync-export` / `sync-import` (one file per function) and `paranoia workspace export` / `import`.
- Assistant: a triage of the whole file, "Save as comment" on an answer, a dialog that writes the configuration for agents (Claude Code, Claude Desktop, Cursor, Gemini CLI, OpenCode, Codex, REA), and a viewer that checks the hash chain of the disclosure ledger.
- Preferences: the tab a file opens on, the default pseudocode view and whether instruction bytes are shown.
- Generators for WinGet, Homebrew and AUR manifests from a release's `SHA256SUMS`. Nothing has been submitted to those package managers yet.

### Changed
- Function extents: a switch-table case outside a function's known size (from symbols, the PDB or Go's table) is dropped, and a function found inside another one whose size is known ends where that one ends. Wrong table entries had merged whole regions of a program into one function: in a Rust ELF test program the largest function went from 17 575 blocks to 584, and decompiling the benchmark's sampled functions of the two Rust programs from 9.2 minutes to 5.3 s, with the same ground-truth functions found and call-name precision from 33 % to 62 %. Go programs list about 15 % more functions (entry points that other code jumps into, now their own functions) with the same ground truth found.
- Decompilation of large functions is faster: GNU `ls` goes from 11.4 s to 4.5 s for all three views of every function; the text is byte-identical on 19 000 functions from nine binaries.
- The first start follows the language of the system: Ukrainian on a Ukrainian system, English elsewhere. A language you have chosen stays. Before, it was always Ukrainian.
- The Linux menu entry says Terrako, as the Windows shortcut does. The command and the package are still `paranoia`.
- README and site screenshots are taken in the packaged app (`scripts/screenshots.mjs`), and [docs/WALKTHROUGH.md](docs/WALKTHROUGH.md) follows a real security update of `gzip` through it.
- Compare with another file: a new variable no longer marks every line after it as changed.
- CI installs the `.deb`, unpacks the AppImage, mounts the `.dmg` and runs the command-line tool on every system before a release ([docs/VALIDATION-MATRIX.md](docs/VALIDATION-MATRIX.md)). Signing of the Windows and macOS command-line tools is wired and waits for certificates ([docs/SIGNING.md](docs/SIGNING.md)).

### Fixed
- `paranoia memory sync-export` no longer deletes `.json` files it did not write, and refuses a directory that is not an earlier export. `paranoia workspace import` no longer drops types, defined functions, data items, patches, operand formats and memory regions.
- Pseudocode of atomic loops on ARM, Thumb-2 and AArch64: `strex`, `stxr` and their relatives write a status register, and the loop condition used the value from before.
- A C++ method that returns an object by value on Linux and macOS (x86-64, x86, ARM): the hidden buffer for the result was shown as `this`, and its fields were added to the class.
- C++ classes in stripped shared libraries: the tables are filled in from symbolic relocations as well, and on x86, ARM, RISC-V, PowerPC and MIPS too.
- Undo and redo of a non-returning mark analyse the file again, and the mark applies to the called function or the function around the line, not to the address of the line.
- Assistant: follow-up questions work after a whole-file triage, and "Save as comment" keeps the comment that is there and the whole answer. The path you typed in the agent dialog stays, and the packer reasons and the ledger dialogs are translated.
- Pseudocode that computed something else in rare cases, found by the larger comparison: a negated compound condition, an x86 branch after its compared register was overwritten, a jump on a bit test (`bt`), a test of `ah`, `bh`, `ch` or `dh`, a signed comparison made by an 8-bit decrement, the lowest `int` in a signed division, and byte-sized or partly read stack variables.
- Benchmark: Ghidra's addresses for position-independent ELF files are shifted back from its 0x100000 load address, so they compare with the ground truth. A second benchmark run on 11 ELF files is in [docs/BENCHMARK.md](docs/BENCHMARK.md).
- The analysis-options test no longer fails when the test binary holds more strings than the list keeps.
- Pseudocode: a conditional value with an unsigned arm (`c ? (unsigned)x >> 3 : y`) was shifted or compared as unsigned where the code is signed.
- The C view of a function with thousands of variables took seconds (each variable was looked up in the whole text of the body); a 64 KiB Thumb function from the fuzzer goes from 1.1 s to 0.15 s, with the same text.
- The desktop app no longer asks Google's servers for a spelling dictionary when it starts. Chromium, which Electron is built on, does this on its own; we had switched off spell checking for the window, and that does not stop the download. So our statement that the app makes no network connection by itself was wrong: we measured the request in the published Linux packages of 0.10.0 and 0.11.0. By Electron's documentation Windows does the same and macOS does not. The request names the language of the system and carries nothing about the files you open. The launch test in CI now reads Chromium's network log and fails on any request.
- The commands that check a download name the repository as it is called now. The signatures of 0.11.0 carry the new name, so the commands printed in its release notes fail; use the ones in [docs/VERIFY.md](docs/VERIFY.md).
- Imported functions keep their names in programs built with CET landing marks (the default on Ubuntu) and in AArch64 ELF files. Their stubs begin with `endbr64` or `adrp`, were not recognised, and calls showed as `sub_3500` instead of `free`; code after a call to `abort` or `exit` was also read as if the call returned. In the `gzip` of Ubuntu 24.04, 67 stubs are now named, before none were.
- A `switch` ends where its range check says. The check sits in the block in front of the jump and was not found, so the entries of the next tables were followed too, often into the middle of instructions; one function of the same `gzip` had 154 such blocks. Tables whose address is loaded in front of a loop are now recovered as well. On five programs (`gzip` 1.12 twice, 1.13, `ls`, `xz`) every block now starts on an instruction that `objdump` also lists.
- References in code that several functions share were counted once for each function, so "called from 8 places" could stand next to a list of four. They count once now.
- A function that is only called through a pointer no longer reads "nothing calls it". The panel says that no direct call was found and lists the places that take its address.
- Thumb-2: `ldr.w pc, [r1, r3, lsl #2]`, how a `switch` with far cases jumps, ends its block; the table behind it was read as code. An address computed by `adr.w` is rounded down to a word as the processor does.
- Enter in the search box (Ctrl+K), the rename dialog or the references dialog no longer also presses the button that had the focus before.
- The file dialog on Linux and macOS lists every file at first. It listed only names with an extension such as `.so` or `.bin`, which hid most programs there.
- `paranoia … | head` ends quietly instead of printing a Rust panic.
- Help → Check for updates works again. The repository was renamed on 21 December 2026, GitHub now answers with the new address, and the check refused it. Versions 0.10.0 and 0.11.0 still have the old check: on those, open the [Releases page](https://github.com/Altumptic/Terrako/releases) yourself.

## 0.11.0 — 2026-12-22

### Changed
- Redesigned desktop interface: a 56 px header (logo, breadcrumbs, search with `Ctrl K`, one settings button), a 256 px list column, one central panel with the tabs Про файл, Код, Схема, Як на C and Байти, and a 300 px right column of plain-language sections. New Terrako palette and type (Source Serif 4, Inter, JetBrains Mono). Calls show readable names next to the raw address.
- The interface is Ukrainian by default; English stays available (Мова / Language in the preferences, or in the settings menu).
- The settings menu in the header replaces the menu bar (every former command is in its groups, with the preferences, language and theme); the status bar was removed.
- Screenshots in the README and on the site, and `scripts/screenshots.cjs`, follow the new interface.
- On 21 December 2026 the product was renamed Terrako (formerly Paranoia; [note ALT-164](https://altumptic.com/research/phobia-wallet-lemonsees-paranoia-renamed-noro-glinko-terrako)). The product has a new mark: a sun rising over layers of earth, in terracotta orange. The name, the documentation and the text in the app change; the interface colours do not.
- Unchanged for now: the `paranoia` command and crate names, the release file names (`Paranoia-<version>-*`, `paranoia-cli-*`), the application id, the configuration and data folders, the environment variables and the plugin interfaces. [docs/RENAME.md](docs/RENAME.md) lists them.

### Added
- A Про файл (About the file) screen: what the file is in one sentence, the four main figures, protections in plain words with their technical names, entropy with an explanation, main sections, and where to start.
- A right column that explains the function under the cursor in plain language: what it does, what it calls, who calls it, with a suggested name you can accept. The text comes from fixed rules over the code (not an AI model); it is a guess to check against the code.
- A language preference (Мова / Language): Ukrainian or English, kept on this computer.

## 0.10.0 — 2026-12-20

### Added
- Analysis options: searching for unreferenced functions, the built-in library signature packs, the shortest string listed, and the two SSA passes of the C view can be changed in View → Preferences → Analysis. The command line has `--no-gap-scan`, `--no-signatures` and `--min-string`. The defaults behave as before.
- High-contrast option (View → Preferences; also on by default when the system asks for more contrast): text and neutrals reach at least 7:1 and focus gets a 3 px outline. A test (`apps/desktop/scripts/contrast.test.mjs`, in CI) measures the WCAG 2.2 contrast ratios of the colour tokens in the light, dark and high-contrast themes. These are ratios of token pairs, not a claim of WCAG conformance (#81).
- A static accessibility lint (`apps/desktop/scripts/a11y-lint.test.mjs`, in the Frontend CI job) and the fixes it found: accessible names for form fields and buttons, `aria-modal` on dialogs, listbox and option roles for clickable lists, a live region for analysis statistics. It is a static check, not a screen-reader audit (#83).
- Community files: `CODE_OF_CONDUCT.md`, `SUPPORT.md`, `GOVERNANCE.md`, `CITATION.cff`, issue forms for bugs and for decompiler output that differs from the CPU (the feature form was there already), a pull request template line, and drafted first issues in `.github/good-first-issues.md` (drafts, not opened) (#78).
- A static landing page in `site/` with a checker (`scripts/check-site.mjs`) that fails on remote resources, and a Pages workflow that only runs when started by hand and needs Pages enabled by the owner first (#80).
- Launch drafts in `docs/launch` (messaging, positioning, FAQ, announcements, outreach, checklist, metrics, demo storyboard). They are drafts, not posted, and each lists what to re-check before use (#79).
- Help → Keyboard shortcuts: every shortcut, grouped, with a filter. View → Preferences also sets the pseudocode text size (11 – 20 px).
- File → Export function list (CSV) and File → Export pseudocode of all functions (one C text file). Checked on `ls` (446 functions, 340 with pseudocode, 93 000 lines). Names that start with `=`, `+`, `-` or `@` are quoted so a spreadsheet does not run them.
- The security policy follows the Altumptic standard (PSB 1.1 draft): reports go to security@altumptic.com and contact@altumptic.com, response targets by severity, a table of where to send what, an impersonation notice, the audit status and a supported-versions table with dates. [docs/PRIVACY.md](docs/PRIVACY.md) says what is stored and what is not and what accessibility exists. `scripts/release.mjs check` also fails on the words the baseline forbids in marketing. About shows where to send reports.
- Help → About has three tabs: what the program is and how to reach its documentation and security policy; the standards it is measured against (a self-assessment, with what is not claimed); credits and licences of what it is built from. Help also links to the documentation, the security policy, bug reports and the release notes.
- View → Preferences: theme, interface size (85 – 140 %) and reduced motion, kept on this computer only.
- [docs/STANDARDS.md](docs/STANDARDS.md): a self-assessment against ISO/IEC 25010 and the vulnerability-handling and secure-development standards, with what is missing and what is not claimed.
- Release notes state the channel (Early, 0.y.z), the PSB version and the stored-format policy; `SECURITY.md` has a supported-versions table.
- `paranoia --version` and `paranoia-engine --version` print the commit the binary was built from (`0.10.0 (3a8081dc76dd)`); `PARANOIA_COMMIT` sets it for a build without git.
- The workspace and knowledge-base files carry a format number; a file written by a newer Paranoia is refused (and left unchanged) instead of read wrongly, and an older file is stamped on first open.
- The same QEMU comparison for AArch64 (`qemu-system-aarch64`, the `virt` machine): random functions of the 64-bit and 32-bit (`w`) instructions, with shifts by a register, run on the machine and as the text of their pseudocode, and 60 000 of them agree after the fixes below; a CI job runs 3 000 per push. A shrinker (`PARANOIA_QEMU_MIN`) reduces a mismatch to a small function. ([docs/VERIFICATION.md](docs/VERIFICATION.md#aarch64))
- Pseudocode correctness check against a machine: random Thumb-2 functions run in QEMU's Cortex-M model and, as the text of their pseudocode, in an interpreter of the C subset Paranoia writes, and every result must agree ([docs/VERIFICATION.md](docs/VERIFICATION.md)). 40 000 random functions (10 input sets each) agree after the fixes below; a CI job runs 3 600 of them on every push. The first run agreed on 39 of 60.
- C·SSA is the default pseudocode view on x86/x64, with the line-based C view one click away. It now applies the function prototype and variable types you set (`Y`), turns loads into struct member accesses (`->field`), uses the variable names you gave (`N`), and shows API constants (`GENERIC_READ`) in call arguments, as the line-based view does.
- C·SSA pseudocode writes a jump table as `switch (index)` (cases with one target share a line) and moves the blocks its cases name inside the `case`s when they sit right after the switch, so fall-through still works; 27 of the 31 real switches measured get at least one inlined body, and a case whose block is elsewhere keeps its `goto`. Checked on 3 393 real functions from `notepad.exe`, `msvcrt.dll` and `ucrtbase.dll`: all well formed, and every one of the 31 functions in which the line-based pseudocode finds a jump table has a `switch` in C·SSA too.
- Pseudocode for Thumb-2 (Cortex-M and other Thumb-only code): C view, C·SSA and the SSA view, lifted to the same SSA form as AArch64 with AAPCS argument registers. Calls, `push`/`pop` (also the 32-bit forms, `push.w {r4-r11, lr}`), `ldm`/`stm`, `cbz`, `movw`/`movt`, `uxtb`/`uxth`, `udiv`/`sdiv`, literal loads and stores with write-back are modelled; `it` blocks and instructions without a model stay as text. Experimental: tested on hand-encoded functions and a synthetic Cortex-M image, not compared with real firmware.
- C·SSA pseudocode recovers `if` / `else` (nested too): a branch that jumps over an `else` part, or whose two sides both jump to the same place, becomes `if (…) { … } else { … }`. On 392 real functions from `notepad.exe` the output stays well formed (balanced braces, every `goto` has its label, no unused label), and 90 of them gained an `else`. `switch` is still done by the line-based pseudocode only.
- A Flatpak manifest and metadata (`packaging/flatpak`), with a generator that fills it from a release's checksums. The sandbox has no network and no home-folder access by default. Not yet built with `flatpak-builder` or submitted to Flathub.
- Plugins: a command can have a hotkey (`"key": "Ctrl+Alt+R"`, Ctrl or Alt required, the app's own keys refused), and a plugin can hook the `open` and `rename` events. Hooks run without a click, so only for a plugin version you chose to always run; they never nest and a hook that fails three times is switched off. See [docs/PLUGINS.md](docs/PLUGINS.md) and `examples/plugins/open-report`.
- `PARANOIA_DATA_DIR` moves the app's data folder (workspace, settings, plugins, ledger), for tests and portable setups.
- AI assistant: follow-up questions about the function in the answer dialog, and Assistant → Name many functions…, which asks for a name for each of the most-referenced automatically named functions and lets you review, edit and untick the suggestions before one undoable rename. For a hosted model the whole batch is confirmed natively, with its size, before the first request. See [docs/ASSISTANT.md](docs/ASSISTANT.md).
- Remote debugging: Debug → Connect to GDB server… debugs a program or firmware that `gdbserver` or QEMU's gdbstub runs (x86, x86-64, ARM, AArch64 and whatever the server's `target.xml` describes), with breakpoints, stepping, step over and registers. The engine's first socket opens only on request, after a native confirmation of the host and port; the security documents describe it. Tested against a fake server in CI and by hand against a real `gdbserver` (x86-64) and QEMU (Cortex-M). See [docs/REMOTE-DEBUGGING.md](docs/REMOTE-DEBUGGING.md).
- Named memory regions (Edit → Name memory region…), the Cortex-M system map (SysTick, NVIC, SCB, DWT and debug registers with their common bit fields, and the architecture's memory regions) for every Cortex-M image, and SVD bit-field names, which the Inspector lists for a register's address.
- Types flow across calls on AArch64 as on x86: a caller that passes its typed argument gives the callee that type in its signature, and a callee's known result type types the variable that stores it.
- 146 more API prototypes: POSIX and bionic (processes, files, signals, epoll, `ptrace`, `prctl`, `syscall`), the Objective-C runtime, libdispatch, Core Foundation, Mach, Security, CommonCrypto, IOKit, dyld, and Android's log, properties, assets, native window and JNI entry points. Pseudocode calls get the right argument count and names for them.
- SVD files: File → Load SVD file…, or `--svd FILE`, names a microcontroller's peripherals and registers; ARM and Thumb listings then say `GPIOA` at the literal-pool load of a peripheral address and `GPIOA_ODR` at every `ldr` / `str` through it. See [docs/FIRMWARE.md](docs/FIRMWARE.md).
- Function prototypes: set one (`Y` on the function in the pseudocode, or Edit → Function prototype…) as C text, `int __stdcall f(HANDLE h, const char *buf, DWORD n)`, and the signature, the parameter names and types follow it; a struct-pointer parameter turns loads into `->field`. Function memory carries the prototype to new versions of the program. Works on x86, x64 and AArch64 pseudocode.
- Firmware and raw images: a flat `.bin`, Intel HEX and Motorola S-record open with the architecture (`--arch x86 … riscv64`, or a dialog in the app) and, for a `.bin`, the load address. Checksums are verified, every segment keeps its own address, and Cortex-M images get `Reset_Handler`, the exception and interrupt handlers and a `__vectors` table from their vector table. `paranoia guess` (and the dialog) suggest the CPU and base from the vector table or from pointers to strings. See [docs/FIRMWARE.md](docs/FIRMWARE.md).
- Raw images of any CPU: `--arch auto` (and `paranoia guess`, the dialog and the MCP tool) guess the CPU from machine-code patterns, 36 of 37 real files right and none wrong, and a raw x86-64, AArch64, ARM or Thumb image gets its functions from a scan for function starts (94.8–99.8 % of the functions on six of seven real dumps measured, 63.7 % on MinGW Rust). `paranoia mcp`'s `open_binary` opens firmware with `arch`, `base` and `entry`.
- Help → Check for updates (desktop app): after you press the button, one request to GitHub's public release list tells you whether a newer release exists and opens its page. Nothing is sent but the request, nothing is downloaded or installed, and there is no background check; see [SECURITY-DESIGN.md](docs/SECURITY-DESIGN.md#update-check).
- `bench/pdb-truth.mjs` scores the 32-bit PE function list against the functions Microsoft's public PDBs name: 99.3 % of 8,191 on four system DLLs, 81.7 % on `ole32` (a table of a thousand 10-byte stubs). Results in [docs/BENCHMARK.md](docs/BENCHMARK.md).
- A release process: `scripts/release.mjs` checks that every version number agrees with the tag and the CHANGELOG, generates the release notes, and tags with a suffix (`v0.10.0-rc.1`) publish a pre-release. [docs/RELEASING.md](docs/RELEASING.md) has the versioning rules, the channels and the support policy.
- CI runs the engine tests on Linux ARM64 as well, and starts every packaged desktop app (Windows, Linux, macOS Apple silicon) for real: it opens a file and checks the window over the DevTools protocol.
- The Linux debugger runs ARM64 programs as well as x86-64 ones (`ptrace` with `brk #0` breakpoints), so the ARM64 desktop package can debug what it analyses. Its tests run on CI's ARM runner; there is no macOS or remote debugger yet.
- AArch64 pseudocode now applies the variable types you set with `Y`: the signature and declaration carry the type and loads through the pointer become `->field`, as on x86. Function memory therefore restores typed variables on AArch64 too.

### Changed
- A release candidate now says so everywhere (files, `--version`, About, file names, tag), as Strata 1.1 §1.4 requires, and the update check orders `0.10.0-rc.2` before `0.10.0`. The Strata self-assessment (docs/PSB.md) is against the final 1.1.
- C·SSA is now the default pseudocode view on x86/x64; the older line-based C view is one click away in the same tab bar (#64). On 3 000 random x86-64 functions compared with the processor, C·SSA agrees on 99.6 % and the line-based view on 19 % (these functions are small integer leaves; calls, stack variables, jump tables and `rol` / `adc` / string instructions are not generated; [docs/VERIFICATION.md](docs/VERIFICATION.md#x86-64)).
- README: stale claims fixed, a "who it is for" section and a clearer install step; the limits section states what each measurement does and does not cover (#77). README, ROADMAP, FIRMWARE, VERIFY, PRIVACY and PSB were then made consistent with each other, and the broken anchors into `docs/SECURITY-DESIGN.md` were repaired.
- The dependency audit no longer carries an exception for the picomatch advisory GHSA-fc5q-39xc-vjpf, which npm has withdrawn; the remaining node-tar, minimatch and glob exceptions were re-checked on 2026-12-12 and are still needed, because their fixes are major versions (#82, `docs/PSB.md`).
- C·SSA on x86-64 declares a variable `uint32_t` when every value it holds was written as 32 bits (1 338 variables on `ls`), and drops the `(uint32_t)(…)` around those assignments (31 % fewer such casts). Where such a variable meets another 32-bit value in a 64-bit computation it is widened with `(__int64)`. Agreement with the processor is unchanged.
- New README screenshots of the current interface (flat brand, About with the standards). They are taken by `scripts/screenshots.cjs`, which CI runs under xvfb when the workflow is started by hand, so they can be renewed with every release.
- The tooltips of the pseudocode views say what each is good for: C·SSA agrees with the processor far more often on x86-64 but shows more casts; the C view can compute something else when 32-bit values or partial registers are involved.
- The interface follows `docs/BRAND.md`: flat colour only. Shadows, blur behind dialogs, the glow around focused fields and the gradients are gone (separation comes from borders; a focused field gets an accent border).
- `windows-sys` 0.61 for the Windows debugger. With the `x86_64-pc-windows-gnu` toolchain this needs MinGW-w64 binutils and `-C dlltool` (README); the MSVC toolchain and CI are unaffected.
- UI dependencies: Electron 45, TypeScript 7, dagre 3, react-resizable-panels 4, React 19, Vite 8.
- `redb` 4.5, `miniz_oxide` 0.9, `zustand` 5.1.

### Fixed
- `LICENSE` is the unmodified Apache-2.0 text (its appendix heading was missing, so GitHub did not recognise the licence), and a `NOTICE` file names the copyright holder.
- Large files lost most of their strings: instruction noise in code sections used up the 250 000-string limit before it was filtered out, before the data sections were reached. The limit now counts only the strings that are kept.
- C·SSA on x86-64: `movsx` / `movzx` into a 16-bit register (`movsx dx, dl`) and `cbw` are written out instead of `__asm`; the rest of the register is kept. Against gcc's output (docs/VERIFICATION.md, "Compiler output") the functions that cannot be compared drop from 13 % to 11 %, with still no mismatch.
- `semver` is 7.8.6 everywhere (GHSA-rfgr-cjwv-66j6, ReDoS in range parsing, published 2026-12-15): the lockfile is updated and `package.json` overrides the version `app-builder-lib` pins (`~7.7.3`, which has no fix) with 7.8.6, a minor bump of the same API. No audit exception is needed.
- C·SSA on x86-64, found by comparing it with gcc's output (docs/VERIFICATION.md, "Compiler output"): a function whose result is computed in a loop is no longer written as `void`; `div` / `idiv` are recognised when other instructions sit between the `xor edx, edx` / `cdq` and the division, and a signed division after `xor edx, edx`; one-operand `mul` / `imul` (the high half is `__umulh` / `__mulh`), `cdqe` and `cwde` are written out; `cmovcc` / `setcc` work when the compiler changes a compared register in between.
- The welcome screen footer showed a hard-coded `v0.2.0`; it shows the running version.
- The dependency audit accepts, until 2027-01-31 and with the reasons in docs/PSB.md (PSB-EX-7, PSB-EX-8), three more build-time node-tar advisories and one glob advisory whose fixes are major versions the packaging tools do not accept.
- C·SSA on x86: 8- and 16-bit `add` / `sub` / `and` / `or` / `xor` change only their part of the register, `cdq` / `cqo` are written out, and the constant `-0x80000000` is printed with `LL` (in C it is an unsigned `int`). Of 3 000 random functions compared with the processor, 2 989 now agree.
- `serde_json` 1.0.157 (three advisories of 2026-12-06: stack overflow on untrusted input, unchecked `RawValue`, a non-UTF-8 error message).
- C·SSA on x86 writes `cmovcc` and `setcc` as `cond ? a : b` (after a `cmp` / `test` whose operands are unchanged), and a second conditional jump on the same compare finds its flags in the block before. Of 3 000 random functions compared with the processor, 1 548 now agree (446 before).
- C·SSA on x86-64 respects operand widths: 32-bit writes zero-extend, `movsx` keeps the sign, signed and unsigned shifts and compares use the operand's width, a shift by a register is masked as the processor does it, and `div` / `idiv` after their usual set-up are `/` and `%`. Variables are `__int64` and the casts show the widths (more of them than before; the C view is unchanged). Of the comparable random functions about 99 % now agree with the processor, up from about 29 %.
- x86 pseudocode (C view): `movsx` / `movsxd` keep the sign; `shr` is written as an unsigned shift; `div` and `idiv` are written as `/` and `%` instead of `__asm`; a 32-bit constant used as 64 bits is zero-extended; `sub r, r` is `= 0`; `js` / `jns` after `cmp` have a condition instead of `__flags_s`.
- A comparison of x86-64 pseudocode with the processor itself, which found these ([docs/VERIFICATION.md](docs/VERIFICATION.md#x86-64)). It does not pass yet: see the numbers and causes there.
- AArch64 pseudocode, found by the QEMU comparison: variables and parameters are `__int64` (they were `int`, which cut pointers and 64-bit values to 32 bits); unsigned comparisons and logical shifts cast to `uint64_t` (not `(unsigned)`, which cut the value); 64-bit constants carry `LL` and a product or bit operation of constants is written as one literal (C did it in `int`); narrow loads used in an expression are cast to `uint64_t`; values the passes know to be constant are written as constants; a signed comparison with an operand that C types as unsigned casts both sides to `__int64`; `subs` tests its result (it printed the comparison after the destination changed); `udiv` is unsigned; `ldrsb`/`ldrsh`/`ldrsw`, `sxtw`/`sxtb`/`sxth` and `ubfx`/`sbfx` are modelled.
- Pseudocode on every CPU, found by the QEMU comparison: a flag-setting result that only a branch reads no longer leaves a raw register in the condition (`if (rax == 0)`); an expression is no longer moved past an assignment to a variable it reads, and a copy is no longer propagated across one (both read the new value instead of the old); a load is not moved past a store through a chain of inlined values; `>>` of an `int` was arithmetic where the code shifts logically (now `(unsigned)x >> n`), an arithmetic shift, a signed comparison or a signed division of an expression C would type as unsigned (a literal like `0xffffffcc`, a 32-bit load, a logical shift) is cast to `int`; constants are folded in the CPU's width (32-bit); `udiv` divides unsigned. Thumb: `ldrsb`/`ldrsh` sign-extend, `sxtb`/`sxth`, `mla`/`mls` and pre-indexed `ldr`/`str` are right.
- GDB client, found by running it against a real `gdbserver` and QEMU: the target description is requested only after a thread is selected (`gdbserver` aborted otherwise), an exit reported as `W0;process:121` is understood (the debugger never noticed that the program had ended), and the stop is queried before breakpoints are set (QEMU never reported a stop otherwise).
- Thumb pseudocode: a short unconditional `b` jumped to the wrong place (it used the instruction's end instead of `pc`, the address plus 4), so an `if`/`else` lost its jump and ran both sides; registers `r4`–`r11` and `lr` are treated as saved across calls (before, the x86 set was used, which hid the argument register `r3` and showed saved registers); 32-bit functions return `int`; calls pass `r0`–`r3` (before, 32-bit code was assumed to push its arguments, as x86 does, so calls had none); arguments that arrive through a join are passed to the next call. AArch64 now treats `x19`–`x30` as the saved registers instead of `x3`, `x5`–`x7` (arguments).
- C·SSA pseudocode (all CPUs): an argument that is read only through a loop (`for (i = n; i; i--)`) is now a parameter of the function; before, the loop showed an undeclared variable and the signature had no argument. On Thumb `subs` followed by `bne` tests the result, not the old value.
- Raw images: the Cortex-M vector table and zero or erased words are no longer reported as functions.
- SVD files with addresses near the top of the address space, huge `dim` increments or registers below their peripheral no longer overflow the arithmetic (found by new tests that damage a valid file thousands of ways). New tests also damage Intel HEX and S-record files, feed random images to every CPU's analysis and pseudocode, and feed random text to the prototype parser, without a panic.

A release process with release candidates, an opt-in update check, the debugger on Linux ARM64, user types in AArch64 pseudocode, and CI that starts every packaged desktop app for real.

### Security
- The GDB client no longer trusts the server's sizes: a packet is at most 1 MiB and unpacks to at most 2 MiB (run-length encoding could multiply it by 113), noise without a packet is discarded, a target description may list at most 4096 registers of at most 8192 bits, and a description that never ends or sends empty parts is refused. A test runs a server that never stops talking.

## 0.9.0 — 2026-11-14

The desktop app for Linux and macOS, 32-bit PE function discovery, PE symbol names, and a measured benchmark against Ghidra.

### Added
- Desktop builds for Linux and macOS in the tag workflow, next to Windows: AppImage and `.deb` for x64 and ARM64, `.dmg` and `.zip` for Apple silicon and Intel. One publish job now collects every platform and hashes, signs and attests the whole release. CI builds every package and smoke-tests it (the packaged engine runs, the deb carries it, the macOS app verifies as signed); macOS stays ad-hoc signed until a Developer ID exists (PSB-EX-5).
- Ready-made signatures built into the engine: the MSVC x64 static CRT (4 664 signatures), the Rust standard library (580) and musl libc (1 023), generated from public toolchains by `scripts/build-sigpack.mjs` and re-measured by CI. On programs they were not built from they name 53 %, 85 % and 91 % of the relevant library functions at ≥99 % precision. Go needs no pack: its function table already names stripped Go binaries. See [docs/SIGNATURES.md](docs/SIGNATURES.md).
- `bench/`: a reproducible decompiler benchmark against Ghidra on real binaries (Go, Rust and Windows PE; ground truth from the Go pclntab, COFF symbols and PE exports), with the raw JSON committed. The first published run covers 13 binaries, 23 085 functions and 3 393 sampled decompilations; [docs/BENCHMARK.md](docs/BENCHMARK.md) has the numbers, the failures and the gaps it found.
- `paranoia mcp --redact-ips`: tool answers replace IPv4/IPv6 literals with `<ip#N>` and count them with string redactions in the disclosure ledger. `paranoia ledger` reports the combined count.
- AI assistant privacy: opt-in hiding of the file's strings (`<str#N len=L>`, `aRedactedN`) and IP-like numbers (`<ip#N>`), applied in the main process before the prompt leaves; every request and answer is recorded in a hash-chained `assistant-ledger.jsonl` in the app's data folder, and the request is withheld if it cannot be recorded.
- Function memory now carries the local struct and enum declarations a remembered function's typed variables need: recalling a known function restores `MY_STRUCT *` variables and their `->field` accesses instead of plain integers. A type the file already defines wins and old knowledge bases load unchanged. Function prototypes are not carried yet (the model has no user-set signature).
- [docs/CASE-STUDIES.md](docs/CASE-STUDIES.md): three reproducible walk-throughs — a stripped Go binary, an MSVC `/MT` binary and a real fzf version diff — with commands and SHA-256 hashes.

- PE images: the COFF symbol table GNU ld leaves in the file is read (bounds-checked), so GNU-linked Rust and MinGW programs get their function names: 84.2 % named on the Rust test binaries, from 5.6 %.
- 32-bit x86: functions that no call, export or symbol reaches are found by scanning uncovered code for prologues after padding and for addresses the base relocations point at, each candidate checked by decoding. `comctl32` (x86) goes from 380 to 1 913 functions; on five system DLLs the list agrees with Ghidra's at 97.8 % / 98.0 %. These functions are marked as found by a scan.
- `paranoia query FILE inventory` also lists tail calls (`tail_calls`).

### Changed
- Minimum Rust version 1.82 → 1.88 (gimli 0.32 → 0.34, required by the DWARF reader).
- Linux and macOS data folders documented; release, verification and signing docs updated for the new packages.

### Security
- macOS builds are ad-hoc signed and not notarised while there is no Developer ID; recorded as PSB-EX-5, with the Gatekeeper limitation stated in the README.

### Fixed
- The benchmark's Rust name matching scored correct names as wrong (escaped characters in mangled names); both tools' naming figures were understated. Go function names now follow the Go function table, so a function has one name stripped or not (a PE symbol table spelled them with `.abi0`).
- macOS showed "A JavaScript error occurred in the main process" (`TypeError: win.setTitleBarOverlay is not a function`) at start-up and on every theme change: the method is documented for Windows and Linux only, and the IPC handler called it unconditionally. `policy.titleBarOverlaySupported` now gates it.
- The title bar no longer covers the macOS traffic lights, and the command centre stays in the flow there so a narrow window cannot overlap the menus.

## 0.8.0 — 2026-11-12

### Added
- Command-line builds for Linux (x64 and ARM64, static, any distribution) and macOS (Apple Silicon and Intel), in every release next to the Windows files, covered by the same signed checksums and attestations.
- C·SSA (and so AArch64 pseudocode) uses the prototypes of called functions: the right number of arguments, no result for `void` functions, and parameter and variable types (`HANDLE v1`, `const char *a2`). A parameter a function passes on in another argument register is now recognised as a parameter.
- Go's function table is read, so stripped Go programs keep all their functions and names (ELF, PE and Mach-O; Go 1.2 to current). A stripped `gofmt` goes from 721 functions to 3 078.
- `paranoia query FILE inventory|function|xrefs`: one JSON answer per run, with the file's SHA-256, for other tools. See docs/QUERY.md.
- `paranoia mcp`: `compare_binaries`, and `recognize_functions` with `--memory`.
- Function memory. `paranoia diff A B` matches the functions of two binaries (identical bytes, same instructions, same imports/strings/constants, call graph, then fuzzy MinHash matching) and lists what changed, was added or removed. `paranoia memory learn/recall` keeps a local knowledge base of named functions and recognises them in other files, using the call graph as context; nothing leaves the machine. In the app: Analysis → Function memory and Analysis → Compare with another file, with the two versions of a function side by side. Measured on `gofmt` builds with names hidden: GOAMD64 v1 vs v3, 100 % of functions with 16+ instructions matched right by `diff`, 88.7 % recalled with no wrong names.
- `paranoia mcp`: an MCP server so AI agents can open binaries and read listings, pseudocode, graphs and cross references. It only reads files under `--root`, never opens a socket, and is read-only unless `--allow-writes` is given. Includes a `triage` tool (per function: calls and strings) that handles a 2 600-function DLL in about a second.
- `--redact-strings` hides the file's strings from the agent (numbered placeholders instead). `--ledger FILE` writes every answer to a hash-chained log before it's sent, and `paranoia ledger FILE` checks that log.
- `--workspace` shares names, comments and types between the MCP server and the desktop app.
- AArch64 pseudocode (experimental), built from the shared SSA form. On two Go binaries, 99.7 % of 5 720 functions call what the listing calls.
- Rename pseudocode variables: select one and press `N`.
- Function discovery from `.eh_frame_hdr` (ELF) and `LC_FUNCTION_STARTS` (Mach-O). A stripped GNU `ls` goes from 18 functions to 446.
- AArch64 calls and jumps through a register built with `adrp` + `add` are followed. A stripped Go darwin/arm64 binary goes from 1 function to 723.
- The release workflow also builds the command-line tool for Windows.

### Changed
- AI assistant: presets for llama.cpp, Jan, vLLM, OpenCode, Grok, Groq and Together; **Load models** reads the model list from the server; **Test** checks endpoint, key and model with a one-line prompt. Tested live against llama.cpp ([docs/ASSISTANT.md](docs/ASSISTANT.md)).
- The AI assistant no longer treats `*.localhost` names as local.
- Docs, README and code comments rewritten; the roadmap now has the direction and priorities.

### Security
- Only the app's own `index.html` gets the desktop bridge; before, any `file://` page did.
- The page can no longer add arbitrary paths to the recent-files list (which doubles as the file allow-list). It gets a fixed set of store methods.
- A save dialog allows one write; "show in folder" only works for files the user opened or saved.
- The debugger confirmation shows the program and its command-line arguments.
- External links only open for a short list of https hosts.
- `#![forbid(unsafe_code)]` in `paranoia-core`, `paranoia-cli` and `paranoia-db`. The remaining `unsafe` (debuggers, wasm ABI) has a `SAFETY` comment on every block, enforced by clippy. Address arithmetic in the debuggers no longer overflows.

### Fixed
- Declaration comments in 32-bit pseudocode named 64-bit registers (`rdx` instead of `edx`).
- Creating a `.pat` signature file could panic on x86 instructions whose first operand isn't an immediate.

## 0.7.0 — 2026-11-06

### Added
- Reading IDA `.sig` signature files (versions 5–10).
- PowerPC disassembly, 32- and 64-bit, both byte orders.
- Mixed ARM/Thumb images, with the instruction set tracked per address.
- A Linux x86-64 debugger on `ptrace`.
- Cloud models for the AI assistant: Claude, OpenAI, DeepSeek, Kimi, Gemini, Mistral, OpenRouter.
- An SSA form for x86/x64 functions, used by the C view, plus an experimental C·SSA view that generates C from it.

### Fixed
- Decoding no longer panics in debug builds when code crosses a 4 GiB address boundary.
- Changing the AI model server always asks first; assembler input is size-limited.

## 0.6.0 — 2026-11-04

### Added
- An x86/x64 assembler (`Edit → Assemble…`).
- 32-bit Windows debugging (WOW64).
- Plugins: a folder with `plugin.json` and one script adds commands to the Plugins menu.
- An optional AI assistant: explain a function, suggest a name, flag suspicious behaviour.
- PDB struct, union and enum types.
- New look: grey whale mark, menu bar with command centre, About dialog.

### Changed
- Pseudocode variables come from reaching definitions, so a register reused for unrelated values becomes separate variables.
- Pointer arithmetic on typed pointers follows C.
- DWARF and PDB types are kept out of the saved annotations (they had added 11 MB on one test file).

## 0.5.1 — 2026-10-29

A security release.

### Security
- Electron 38 → 44.9.3, which fixes more than 30 advisories, among them a context-isolation bypass.
- IPC requests must come from the app's own page; the engine only opens files the user chose; starting the debugger or a Python script needs a native confirmation.
- No `'unsafe-eval'` in the CSP; console scripts run in an isolated worker.
- Electron fuses: no `RunAsNode`, `NODE_OPTIONS` or `--inspect`; asar integrity enforced; DevTools off in packaged builds.
- Python scripts run from a fresh private folder with `-E`.
- Fuzzing found and fixed a crash on a truncated instruction at the end of RISC-V and MIPS code.
- CI actions pinned to commit hashes; dependency audits block releases.
- Releases now ship signed checksums, build provenance attestations and an SBOM.

### Fixed
- Arguments of calls using MSVC's `mov rax, rsp` prologue were shifted by one slot in pseudocode.
- Imports by ordinal are named `Ordinal_N`.

### Changed
- Local data moved to `%APPDATA%\Paranoia` (the old folder is moved automatically).

## 0.5.0 — 2026-10-25

### Added
- Decompiler v2 for x86/x64: variables with types, `switch` from jump tables, `while`/`for` loops.
- Better function boundaries from chained `.pdata` entries (about 90 % fewer false tail calls in kernel32).
- RISC-V and MIPS disassembly.
- FLIRT-style `.pat` signatures: read, write, and a built-in MSVC x64 library.
- Python scripting in your own interpreter, with common IDAPython calls.

## 0.4.0 — 2026-10-24

### Added
- Operand display as in IDA (`H`, `R`, `B`, `M`) and about 25 built-in Windows and POSIX enums applied to API arguments.
- Pseudocode substitutes values into expressions (`HeapFree(GetProcessHeap(), 0, p)`).
- DWARF names, globals and source lines.

## 0.3.0 — 2026-10-24

### Added
- A Windows x64 debugger.
- PDB symbols.
- Local C types, applicable to data.
- ARM32 and Thumb-2 disassembly.

## 0.2.0 — 2026-10-16

### Added
- Code and data in one listing, with auto names and item commands (`C` `D` `A` `U` `P`).
- Switch tables, an API prototype library, stack frames, the xrefs dialog, names window, call graph and navigation band.
- Instruction patches, undo/redo, a JavaScript script console.

## 0.1.1 — 2026-10-15

### Changed
- New app icon and wordmark.

## 0.1.0 — 2026-10-15

First release: PE, ELF and Mach-O loading; x86, x86-64 and AArch64 disassembly; graphs, pseudocode for x86/x64, cross references, patching, triage, light and dark themes.
