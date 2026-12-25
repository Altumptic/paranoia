<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/brand/lockup-dark.png" />
  <img src="assets/brand/lockup-light.png" width="420" alt="Terrako" />
</picture>

Offline reverse engineering of PE, ELF and Mach-O programs and firmware images, for malware analysts, incident responders and security engineers who cannot upload their samples to a cloud service.

An [Altumptic](https://altumptic.com/products/terrako) project · [analysis documentation](https://altumptic.com/docs/terrako-analysis) · [посібник українською](docs/GUIDE.uk.md) · [how it compares with Ghidra, IDA and Binary Ninja](https://altumptic.com/research/paranoia-ghidra-ida-binary-ninja-radare2-compared) · [Strata, the security standard](https://altumptic.com/standards)

[![CI](https://github.com/Altumptic/Terrako/actions/workflows/ci.yml/badge.svg)](https://github.com/Altumptic/Terrako/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/Altumptic/Terrako?label=release)](https://github.com/Altumptic/Terrako/releases/latest)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)
[![Channel](https://img.shields.io/badge/channel-early%200.y.z-orange)](SECURITY.md#supported-versions)

`PSB-C` · `EARLY` · `SIGNED` · `ATTESTED` · `SBOM` · `NO-TELEMETRY` · `LOCAL-FIRST` · `AUDIT:NONE` · `DISCLOSURE:OK` ([what these mean](docs/PSB.md); [standards self-assessment](docs/STANDARDS.md)). `SIGNED` means the checksums are signed (Sigstore); the Windows executables are not Authenticode-signed (see [Limits](#limits)).

</div>

Terrako (formerly Paranoia) does disassembly, control-flow graphs, decompilation, debugging and scripting, with keys and scripting names that IDA users will recognise. It remembers the functions you name and recognises them in the next file you open, and it compares two versions of a program function by function. It runs entirely on your machine: no account, no telemetry, no background network traffic. The engine is written in Rust and the same engine is used by the desktop app, the command-line tool, an MCP server for AI agents and a WebAssembly build (`crates/paranoia-wasm`, not released as a separate product).

**The name.** From the Latin *terra*, earth, and terracotta. Said with the stress on the second syllable (te-RRA-ko). The mark is a sun rising over layers of earth: the arcs are strata, the circle is the dawn, and a horizon line sits under it. The command-line tool, the release file names and the configuration folders still carry the old name for now; see [docs/RENAME.md](docs/RENAME.md). The rename was announced on 21 December 2026 in [note ALT-164](https://altumptic.com/research/phobia-wallet-lemonsees-paranoia-renamed-noro-glinko-terrako). Releases built before that date (v0.10.0 and earlier) are verified with `--repo Altumptic/paranoia` ([how](#check-a-download)).

**Get started:** download the file for your system from [Releases](https://github.com/Altumptic/Terrako/releases/latest), check it against `SHA256SUMS` ([how](#check-a-download)), then run it. Platform notes are in [Install](#install).

## Who it is for

- Analysts who work on samples they cannot upload: everything runs and is stored locally, and the only network paths are ones you start yourself ([Privacy](#privacy-and-security)).
- People who read decompiled code and want to know how far to trust it: pseudocode is executed and compared with the processor (x86-64) or QEMU (the other architectures), and the results, failures included, are in [docs/VERIFICATION.md](docs/VERIFICATION.md).
- People who meet the same code again: names, comments and struct types you set are kept per function and carried over to the next sample or version ([docs/FUNCTION-MEMORY.md](docs/FUNCTION-MEMORY.md)).

<p align="center">
  <img src="docs/screenshots/pseudocode-dark.png" alt="The As C tab: pseudocode of a function, with the function list on the left and a plain-language explanation on the right" width="49%" />
  <img src="docs/screenshots/graph-dark.png" alt="The Graph tab: control-flow graph of a function" width="49%" />
</p>
<p align="center">
  <img src="docs/screenshots/walkthrough-3-side-by-side.png" alt="Two versions of gzip compared: four functions changed, and the new lines of one of them are marked in green" width="49%" />
  <img src="docs/screenshots/overview-dark.png" alt="The About the file tab: what the file is, protections, entropy and main sections" width="49%" />
</p>
<p align="center">
  <img src="docs/screenshots/listing-light.png" alt="The Code tab (listing) in the light theme" width="49%" />
  <img src="docs/screenshots/overview-uk-light.png" alt="The same About the file tab with the interface in Ukrainian" width="49%" />
</p>
<p align="center"><sub>The packaged app on Linux with the <code>gzip</code> of Ubuntu 24.04, taken by <a href="scripts/screenshots.mjs"><code>scripts/screenshots.mjs</code></a>. The interface is Ukrainian on a Ukrainian system and English elsewhere; <b>Мова / Language</b> in the settings menu, at the right end of the header, changes it. Every command is in that menu, and the menu paths in these documents (for example Help → Check for updates) name its groups.</sub></p>

**See it at work:** [what did a security update change?](docs/WALKTHROUGH.md) takes a real Ubuntu fix for `gzip` and finds it in the program without the source, step by step, with the files and hashes to repeat it.

## Features

- **Formats:** PE/PE32+ (forwarders, TLS callbacks, `.pdata`, .NET detection), ELF (PIE, PLT/GOT, symbol versions), Mach-O (universal binaries, bind opcodes, chained fixups, export trie). Firmware and raw images: flat `.bin`, Intel HEX and S-record, with a Cortex-M vector table reader ([docs/FIRMWARE.md](docs/FIRMWARE.md)).
- **Architectures:** x86, x86-64, AArch64, ARM32/Thumb-2, RISC-V, MIPS, PowerPC.
- **Analysis:** functions from entry points, exports, symbols and unwind tables (so stripped ELF and Mach-O files keep their functions), Go's function table (stripped Go programs keep their functions and names), switch tables, cross references, auto names in the IDA style.
- **C++ classes:** names, bases and virtual tables from MSVC RTTI, also in stripped PE files; virtual functions are found and named after their class (a list in the app, `paranoia classes`, [docs/CPP.md](docs/CPP.md)). Itanium (GCC, Clang) classes too, also in stripped position-independent files. The pseudocode shows members and virtual calls of the classes it knows.
- **Function memory:** compare two binaries (what changed, was added or removed, both versions side by side) and keep a local database of the functions you named, so their names and comments carry over to new versions and related samples — together with the struct types their variables need. Nothing leaves your machine. See [docs/FUNCTION-MEMORY.md](docs/FUNCTION-MEMORY.md).
- **Decompiler:** x86 and x64, where C·SSA (built from the SSA form) is the default view and the older line-based C view is one click away. Both have typed variables, API constants, loops and `switch`, struct member access (`Y` on a variable), prototypes you set (`Y` on the function: return type, convention, parameter types and names) and types that follow calls. AArch64, ARM32, Thumb-2, RISC-V, MIPS and PowerPC use the same SSA form and C writer and are experimental (see [Limits](#limits)).
- **Measured:** a reproducible benchmark compares the decompiler, symbol recovery and call-name agreement with Ghidra on real binaries, includes the failures and commits the raw results ([docs/BENCHMARK.md](docs/BENCHMARK.md)).
- **Case studies:** three real walk-throughs — a stripped Go binary, an MSVC `/MT` binary and a version diff — with commands and hashes ([docs/CASE-STUDIES.md](docs/CASE-STUDIES.md)).
- **Editing:** rename, comments, bookmarks, define code/data/strings, create functions, local C types, undo and redo. Everything is saved per file hash.
- **Patching:** hex view, byte patches, NOP/invert/force-jump, an x86 assembler, save the patched file.
- **Debug info:** PDB and DWARF names and types, FLIRT signatures (`.sig` and `.pat`), and built-in signature packs for the MSVC static CRT, Rust std and musl libc ([docs/SIGNATURES.md](docs/SIGNATURES.md)).
- **Debugger:** local Windows (x64 and 32-bit), Linux x86-64 and Linux ARM64 programs. Not macOS or ARM32 locally. Any other target can be debugged through a GDB server (`gdbserver`, QEMU): [docs/REMOTE-DEBUGGING.md](docs/REMOTE-DEBUGGING.md).
- **Scripting:** Python in your own interpreter (`idc` and `idautils` work for common calls), JavaScript, plugins, and a headless batch mode.
- **AI:** an optional assistant in the app ([local or hosted model](docs/ASSISTANT.md): Ollama, LM Studio, llama.cpp, Claude, OpenAI, OpenCode and others), and `paranoia mcp` for agents such as Claude Code, which can hide the sample's strings and IP-like numbers from the model and keep a log of everything the agent was shown. The in-app assistant has the same opt-in redaction and keeps a local hash-chained disclosure ledger. See [docs/MCP.md](docs/MCP.md) and [docs/ASSISTANT.md](docs/ASSISTANT.md).

## Limits

- Do not trust pseudocode without the listing. It has been compared with running code on random functions only: C·SSA agrees with the processor on all of 20 000 hand-made integer functions, and of 810 000 functions compiled by gcc for nine targets (x86-64, AArch64, ARM, Thumb-2, RISC-V 64, MIPS in both byte orders, PowerPC 32 and 64 little-endian) none differ and 12 376 (1.5 %) could not be compared, because they use instructions still written as `__asm`. These functions have few parameters, and no floating point, calls between them, or classes; real programs have all of these. The older line-based x86 view, one click away, agrees on only 2 % of them (65 of 3 000) and 96 % could not be compared. CI repeats the comparisons on every push ([docs/VERIFICATION.md](docs/VERIFICATION.md)).
- Outside x86, pseudocode is experimental: scalar floating point is lifted on AArch64, ARM32, RISC-V, MIPS and PowerPC (compared with QEMU on random gcc-compiled functions, 0 mismatches; see VERIFICATION.md), vector instructions are followed only on whole AArch64 registers, other forms stay as text, jump tables are recovered in the shapes gcc writes, 64-bit values on 32-bit processors are shown as two halves, and calls to imported functions on MIPS and RISC-V often have no name. RISC-V 32, PowerPC 64 big-endian and MIPS 64 use the same code but have not been compared. None has been compared with real firmware.
- C++ classes: methods without symbols are named by their slot, members by their offset; there are no classes in stripped files other than PE and position-independent x86-64 and AArch64 ELF ([docs/CPP.md](docs/CPP.md)).
- On a 32-bit PE, functions that nothing calls are found by a scan for prologues and relocation targets, not from an unwind table, so that list is a heuristic. Against the functions Microsoft's public symbols name it finds 99.3 % on four system DLLs and 81.7 % on a fifth (`ole32`, whose misses are a table of a thousand tiny stubs), and it agrees with Ghidra's list at about 98 % in both directions. Public symbols do not name static functions, so extra functions are not counted as errors ([docs/BENCHMARK.md](docs/BENCHMARK.md)).
- The debugger runs local programs only: Windows (x64, 32-bit), Linux x86-64 and Linux ARM64 (the last one is new). There is no local macOS or ARM32 debugger. The GDB remote client is tested in CI against a fake server and was run by hand against a real `gdbserver` (x86-64) and QEMU (Cortex-M); other servers are untested.
- The desktop app is built for Windows (x64), Linux (x64 and ARM64) and macOS (arm64 and x64). The Linux and macOS packages first shipped in 0.9.0. CI starts each of them for real (Windows, Linux x64 and ARM64 under a virtual display, macOS Apple silicon): the app opens a file and a script checks the window, the packaged engine and the version. No one has used them by hand beyond that, so expect rough edges the Windows build no longer has; the Intel macOS package is built and checked but not started, because CI has no Intel runner. The command-line tool (with `diff`, function memory and the MCP server) is released for Windows, Linux and macOS.
- Firmware and raw images (`.bin`, Intel HEX, S-record) load when you give the CPU and, for a `.bin`, the base address; Cortex-M images get their handlers from the vector table and a guessed base, and for other CPUs `--arch auto` guesses from machine-code patterns (36 of 37 real files right, none wrong; MIPS, PowerPC, RISC-V, ARM and Thumb only on synthetic data). Functions in a raw x86-64 or AArch64 dump are found at 94.8–99.8 % on six of seven real dumps and 63.7 % on MinGW Rust. SVD files give peripheral and register names in ARM and Thumb listings. The base-address guess, the Cortex-M logic and SVD loading have been tested on synthetic data only, ([docs/FIRMWARE.md](docs/FIRMWARE.md), [docs/VERIFICATION.md](docs/VERIFICATION.md)).
- The Windows executables aren't Authenticode-signed yet (SmartScreen may warn), and the macOS app is signed ad-hoc rather than with a Developer ID, so it isn't notarised (Gatekeeper will warn). The checksums, Sigstore signature and attestations cover every platform.

The [roadmap](docs/ROADMAP.md) has the full list.

## Install

**Step 1:** download the file for your system from [Releases](https://github.com/Altumptic/Terrako/releases/latest) (a release marked pre-release is a candidate; the one marked Latest is the stable build). **Step 2:** check it against the signed checksums before running it ([Check a download](#check-a-download)). Every platform is covered by `SHA256SUMS`, its Sigstore signature and the GitHub attestations, even where the OS vendor signature is still missing.

### Windows

`Paranoia-Setup-<version>.exe` (installer) or `Paranoia-<version>-portable.exe`. They aren't Authenticode-signed yet, so SmartScreen may warn on first start.

### Linux

`Paranoia-<version>-linux-x86_64.AppImage` or `Paranoia-<version>-linux-amd64.deb` for x64, and `Paranoia-<version>-linux-arm64.AppImage` or `Paranoia-<version>-linux-arm64.deb` for ARM64. The AppImage is a single file: make it executable and run it. The deb installs the app and a `paranoia` launcher:

```bash
chmod +x Paranoia-<version>-linux-x86_64.AppImage
./Paranoia-<version>-linux-x86_64.AppImage

sudo apt install ./Paranoia-<version>-linux-amd64.deb
```

### macOS

`Paranoia-<version>-mac-arm64.dmg` for Apple Silicon and `Paranoia-<version>-mac-x64.dmg` for Intel Macs; `.zip` archives of the same apps are in the release too. The app is signed ad-hoc rather than with a Developer ID and is not notarised, so Gatekeeper blocks the first launch. After checking the checksum, clear the quarantine flag (the reliable way on every macOS version):

```bash
xattr -dr com.apple.quarantine /Applications/Paranoia.app
```

On macOS versions that still offer it, right-clicking the app in Finder and choosing **Open** has the same effect.

There is no Apple Developer ID yet; if one is added, later releases can be signed and notarised normally ([docs/SIGNING.md](docs/SIGNING.md)).

### Check a download

PowerShell:

```powershell
Get-FileHash .\Paranoia-<version>-portable.exe -Algorithm SHA256   # compare with SHA256SUMS
```

```bash
cosign verify-blob SHA256SUMS --bundle SHA256SUMS.sigstore.json \
  --certificate-identity-regexp '^https://github\.com/Altumptic/Terrako/\.github/workflows/ci\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
gh attestation verify Paranoia-<version>-portable.exe --repo Altumptic/Terrako
```

For v0.10.0 and earlier, built before the rename, write `Altumptic/paranoia` in both commands. More in [docs/VERIFY.md](docs/VERIFY.md).

The command-line tool for Linux and macOS is in the same release, as `paranoia-cli-<version>-<os>-<arch>.tar.gz` (Linux x64 and ARM64, macOS ARM64 and x64), checked the same way:

```bash
# <tag> includes the leading v, for example v0.9.0
tar -xzf paranoia-cli-<tag>-linux-x64.tar.gz
./paranoia-cli-<tag>-linux-x64/paranoia --version
```

On macOS, the CLI binary is quarantined too because it isn't notarised; `xattr -d com.apple.quarantine paranoia` clears that after you have checked the checksum.

## Privacy and security

The app makes no network connections on its own. Three things reach the network, and only when you start them: Help → Check for updates (one request to GitHub's release list; nothing is downloaded or installed), the AI assistant, after you point it at a server, and a GDB remote connection you confirm in a dialog. `paranoia mcp` serves over stdio (see the header of `crates/paranoia-cli/src/mcp.rs`). Your names, comments and recent files are stored in the app's data folder (or `PARANOIA_DATA_DIR`, if set) — `%APPDATA%\Paranoia` on Windows, `~/.config/Paranoia` on Linux, `~/Library/Application Support/Paranoia` on macOS — and nowhere else. When you ask the assistant, its request and answer are recorded in a hash-chained `assistant-ledger.jsonl` in that folder, and the file's strings and IP-like numbers can be hidden from the request.

The renderer is sandboxed, the engine runs in its own process and only opens files you chose, and starting the debugger or a Python script asks for confirmation first. The debugger runs the program you're analysing, so use a VM for malware. There has been no independent audit.

Details: [docs/SECURITY-DESIGN.md](docs/SECURITY-DESIGN.md). To report a vulnerability, see [SECURITY.md](SECURITY.md).

## Keys

| Key | Action | Key | Action |
| --- | --- | --- | --- |
| `Ctrl O` | Open file | `Space` | Listing / graph |
| `Ctrl K`, `G` | Go to address or name | `Tab`, `F5` | Pseudocode |
| `Esc`, `Alt ←` | Back | `Alt →` | Forward |
| `Enter` | Follow operand | `X` | Cross references |
| `N` | Rename | `;` | Comment |
| `Y` | Type a variable | `Alt M`, `Ctrl M` | Bookmark, list bookmarks |
| `P` | Create function | `Ctrl Z`, `Ctrl Y` | Undo, redo |
| `C` `D` `A` `U` | Code, data, string, undefine | ``Ctrl ` `` | Script console |
| `H` `R` `B` `M` | Hex/decimal, char, binary, enum | `1`–`6` | Switch view |
| `Alt B` `Alt T` `Alt I` | Search bytes, text, immediate | `Ctrl B`, `Ctrl J` | Sidebar, inspector |
| `F2` `F9` `F7` `F8` `F4` | Breakpoint, run, step into, step over, run to cursor | | |

## Command line

```bash
paranoia info sample.exe
paranoia functions sample.exe
paranoia functions fw.exe --no-gap-scan    # analysis options: also --no-signatures, --min-string 8
paranoia disasm sample.exe --at main -n 40
paranoia pseudo sample.exe main
paranoia xrefs sample.exe CreateFileW
paranoia strings --referenced sample.exe --json
paranoia script sample.exe analyse.py      # run a Python script without the app
paranoia sigapply app.exe libc.sig         # IDA .sig or .pat signatures
paranoia diff old.exe new.exe              # which functions changed between two versions
paranoia memory learn sample-a.exe         # remember the names you gave in the app
paranoia memory recall sample-b.exe        # recognise them in another file
paranoia mcp --root ./samples              # MCP server for AI agents
paranoia query sample.exe inventory        # JSON for other tools (docs/QUERY.md)
```

## Building

You need Rust 1.88+ and Node.js (CI uses 22). CI builds with Rust 1.94.1, pinned so that a new compiler's lints can't break a build on their own; the pin is moved on purpose.

```bash
cargo build --release -p paranoia-engine -p paranoia-cli
cargo test --workspace

cd apps/desktop
npm ci
npm run app:dev     # app with hot reload
npm run dist        # Windows installer and portable exe in apps/desktop/out/ (alias for dist:win)
npm run dist:linux  # AppImage and .deb, built on Linux
npm run dist:mac    # .dmg and .zip for the host architecture, built on macOS
```

On Windows the MSVC toolchain (Visual Studio Build Tools) works as usual. The `x86_64-pc-windows-gnu` toolchain also works, but `windows-sys` builds its import libraries with `dlltool`, and the copy inside the Rust toolchain needs an assembler that it does not ship: install MinGW-w64 binutils (`as` and `dlltool`) and point rustc at its `dlltool` with `-C dlltool=PATH` (for example `rustflags` for `x86_64-pc-windows-gnu` in `.cargo/config.toml`). If the checkout path has spaces in it and you still get `dlltool` errors, set `CARGO_TARGET_DIR` to a path without spaces.

The Linux and macOS packages are built by the release workflow on their own operating systems, one architecture per job; electron-builder does not cross-compile the desktop app. The Linux engine is static (musl), like the CLI, so it does not depend on the build machine's glibc. These platforms are new to the release pipeline: they first shipped in 0.9.0, and CI starts each package except the Intel macOS one.

```
crates/paranoia-core     the engine: loaders, disassemblers, analysis, decompiler
crates/paranoia-engine   engine process for the desktop app, workspace store, debugger
crates/paranoia-cli      the `paranoia` command
crates/paranoia-db       workspace store (redb)
crates/paranoia-wasm     the engine as WebAssembly
apps/desktop             React UI and Electron shell
```

See [CONTRIBUTING.md](CONTRIBUTING.md) before sending a pull request. Questions and bug reports: [SUPPORT.md](SUPPORT.md). Who decides what is merged: [GOVERNANCE.md](GOVERNANCE.md). Conduct: [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md). See also [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for how the pieces fit.

## License

[Apache-2.0](LICENSE)
