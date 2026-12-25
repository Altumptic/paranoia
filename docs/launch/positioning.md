Draft, not posted.

# Positioning

Re-check before posting: the release state (latest stable and pre-release), whether the release you link contains C·SSA as the default x86 view (it is the default on main since #64), and that every number still matches the cited file at the tagged commit.

## Audience

People who analyse binaries they are not allowed to, or do not want to, upload:

- incident responders working on a sample from a customer or a case
- malware analysts
- security engineers reviewing third-party or closed-source binaries, and firmware

What they share: samples carry customer data or case confidentiality, so a cloud service is not an option, and they want to see how far a tool's output can be trusted.

## The problem

Decompiler output looks plausible even when it computes something else, and tools rarely show how often that happens. Names and comments a team puts into one sample are lost on the next sample of the same family. Uploading a sample to get help is often not permitted.

## What Terrako is

A local-first reverse-engineering tool for PE, ELF and Mach-O, with a Rust engine shared by a desktop app, a command-line tool and an MCP server. Apache-2.0. Early release channel (0.y.z): only the latest release is supported. Source: [README.md](../../README.md), [SECURITY.md](../../SECURITY.md).

## Differentiators (three, measured)

1. **Local-first, no telemetry.** The app makes no network connection on its own. Three things reach the network and only when the user starts them: Help, Check for updates; the optional AI assistant; a GDB server connection for the debugger. Evidence: [docs/PSB.md](../PSB.md) (P2), [docs/SECURITY-DESIGN.md](../SECURITY-DESIGN.md), [docs/PRIVACY.md](../PRIVACY.md). The README names two of the three; PSB.md names all three. Use the PSB.md wording.
2. **Pseudocode checked against a CPU or QEMU.** Generated C for Thumb-2 and AArch64 is executed by an interpreter and compared with QEMU: 40 000 and 60 000 random functions agree. On x86-64 the same idea runs against the real CPU: the C-SSA view agrees on 20 000 random functions, and of 810 000 small functions compiled by gcc for nine processor targets, none differ and 12 376 (1.5 %) could not be compared; the older line-based view agrees on only 2 % of 3 000 (96 % could not be compared). CI runs the x86 comparisons on every push. Evidence: [docs/VERIFICATION.md](../VERIFICATION.md). The functions are small and made for the test, not whole programs.
3. **Function memory.** Names, comments, variable names and struct types you set in one file are recognised in other files, from a database on your own computer; two files can be compared function by function. Evidence: [docs/FUNCTION-MEMORY.md](../FUNCTION-MEMORY.md). The matching method is described there; no accuracy figure for it is used in this kit.

Supporting measured fact, usable with its limits: a published benchmark against Ghidra 12.2 on 13 binaries, with raw results committed and failures listed, where Terrako's coverage, naming and call-name agreement are in the same range as Ghidra's and Ghidra is ahead on Go call recall and Rust call precision ([docs/BENCHMARK.md](../BENCHMARK.md)). Coverage there means non-empty output, not correct output.

## What we do not claim

- **No audit.** There has been no independent audit. The label is AUDIT:NONE ([docs/PSB.md](../PSB.md), [README.md](../../README.md)).
- **Not IDA or Ghidra parity.** The benchmark is a small corpus (13 binaries) and says itself that its result is a narrower claim than "as good as IDA/Ghidra" ([docs/BENCHMARK.md](../BENCHMARK.md)). The IDA-like keys and scripting names are for familiarity, not equivalence.
- **x86 pseudocode must be read next to the listing.** The line-based view agrees with the CPU on only 2 % of random functions (96 % could not be compared); C-SSA on all of 20 000, but these are integer leaf functions without calls, stack variables, jump tables or string instructions, and 6 976 of 90 000 functions compiled by gcc for x86-64 could not be compared. C-SSA is the default x86 view on main (#64) and the line-based view is one click away; whether a given release has that default is in its CHANGELOG. Check [CHANGELOG.md](../../CHANGELOG.md) and [docs/VERIFICATION.md](../VERIFICATION.md) at the tagged commit.
- **Windows builds are not Authenticode-signed.** SmartScreen may warn (PSB-EX-1, [docs/SIGNING.md](../SIGNING.md)).
- **macOS builds are ad-hoc signed and not notarised.** Gatekeeper blocks the first launch (PSB-EX-5).
- **Linux and macOS packages are new.** They first shipped in 0.9.0; CI starts each one except the Intel macOS package. Nobody has used them by hand beyond that ([README.md](../../README.md) Limits).
- **Pseudocode outside x86 is experimental**: AArch64, ARM32, Thumb-2, RISC-V, MIPS and PowerPC, without floating point, not compared with real firmware.
- **The README speed sentence is not used**: no source file in the repository backs it.
- **A WebAssembly build exists as a crate** (`crates/paranoia-wasm`); it is not a released product. Do not advertise a browser version.
- "SIGNED" means signed checksums (Sigstore), not signed executables ([docs/PSB.md](../PSB.md)).

## Sources

- [../../README.md](../../README.md)
- [../PSB.md](../PSB.md)
- [../SECURITY-DESIGN.md](../SECURITY-DESIGN.md)
- [../PRIVACY.md](../PRIVACY.md)
- [../VERIFICATION.md](../VERIFICATION.md)
- [../BENCHMARK.md](../BENCHMARK.md)
- [../FUNCTION-MEMORY.md](../FUNCTION-MEMORY.md)
- [../SIGNING.md](../SIGNING.md)
- [../../SECURITY.md](../../SECURITY.md)
- [../../CHANGELOG.md](../../CHANGELOG.md)
