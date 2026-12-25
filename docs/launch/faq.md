Draft, not posted.

# FAQ

Re-check before posting: each answer against the files in its Sources list at the tagged commit; release file names; whether the release you link contains C·SSA as the default x86 view (on main since #64) for the x86 answer; whether the unsigned status has changed (see [docs/SIGNING.md](../SIGNING.md)).

## Is it as good as IDA or Ghidra?

No claim like that is made. The only comparison is a published benchmark against Ghidra 12.2 on 13 binaries (Go, Rust, system DLLs) on one machine. In it, coverage, naming and call-name agreement are in the same range, Ghidra is ahead on Go call recall and Rust call precision, and the benchmark says itself that the data supports a narrower claim than "as good as IDA or Ghidra". Coverage there means non-empty output, not correct output. There is no IDA comparison with measured numbers. Terrako uses keys and scripting names IDA users know, so the move is easier; that is familiarity, not equivalence. See [docs/BENCHMARK.md](../BENCHMARK.md).

## Can I trust the pseudocode?

Read it next to the listing. On Thumb-2 and AArch64 the generated C agrees with QEMU on 40 000 and 60 000 random functions of the supported instructions; on x86-64 the C-SSA view agrees with the CPU on 20 000 random functions, and of 810 000 small functions compiled by gcc for nine processor targets, none differ and 12 376 (1.5 %) could not be compared; the older line-based view agrees on only 2 % of 3 000 (96 % could not be compared). The functions are small, not whole programs. On main, C·SSA is the default x86 view and the line-based view is one click away; check that the release you use contains it. See [docs/VERIFICATION.md](../VERIFICATION.md).

## Is it safe to analyse malware with it?

Static analysis (loading, disassembly, graphs, decompilation) parses the file and does not execute it. The debugger runs the program you are analysing, asks for confirmation before every start, and should be used in a virtual machine. Starting a Python script also asks for confirmation. The renderer is sandboxed and the engine runs in its own process, but there has been no independent audit, so it is not a promise that a hostile file cannot exploit the parser. Use an isolated machine for samples you do not trust. See [README.md](../../README.md) (Privacy and security) and [docs/SECURITY-DESIGN.md](../SECURITY-DESIGN.md).

## Why does Windows SmartScreen warn?

The Windows installer and portable exe are not Authenticode-signed, so SmartScreen has no publisher to show and may warn on first start. That is a missing signature, not a verdict about the file. Verify the download instead: [docs/VERIFY.md](../VERIFY.md).

## Why are the Windows files unsigned?

Authenticode signing needs a certificate or a signing service and has not been set up; this is recorded as an open exception (PSB-EX-1) with an expiry in [docs/PSB.md](../PSB.md), and [docs/SIGNING.md](../SIGNING.md) says what is needed. Do not say anything about when it will be done unless the file says so. macOS apps are ad-hoc signed and not notarised for the same kind of reason (PSB-EX-5): there is no Apple Developer ID yet.

## What does AUDIT:NONE mean?

No independent security audit of Terrako has been done, and no audit is claimed. The label is there so nobody reads the other labels (signed checksums, attestations, SBOM, no telemetry) as an audit. See [docs/PSB.md](../PSB.md) and [docs/STANDARDS.md](../STANDARDS.md). The standards page is the project's own self-assessment, not a certification.

## What leaves my machine?

Nothing on its own: no account, no telemetry. Three things reach the network, and only when you start them: Help, Check for updates (one request to GitHub's release list; nothing is downloaded or installed); the optional AI assistant, after you point it at a server (the file's strings and IP-like numbers can be hidden from the request, and a local hash-chained ledger records what was sent); and a GDB remote connection you confirm in a dialog. `paranoia mcp` talks over stdio to the agent you run it with, with the same optional redaction and a ledger. Names, comments and function memory are stored in the app's data folder. See [docs/PSB.md](../PSB.md) (P2), [docs/SECURITY-DESIGN.md](../SECURITY-DESIGN.md), [docs/PRIVACY.md](../PRIVACY.md), [docs/MCP.md](../MCP.md), [docs/ASSISTANT.md](../ASSISTANT.md).

## How do I verify a download?

Each release has `SHA256SUMS`, a Sigstore signature over it (`SHA256SUMS.sigstore.json`), build attestations and two SBOMs. Check the hash of your file against `SHA256SUMS`, verify the signature with `cosign verify-blob`, and verify the file's attestation with `gh attestation verify`. The exact commands are in the release notes and in [docs/VERIFY.md](../VERIFY.md). Releases before v0.5.1 have none of these files.

## Why is it an "early" release?

Versions are 0.y.z; only the latest release is supported and minor versions may change behaviour ([SECURITY.md](../../SECURITY.md), [CHANGELOG.md](../../CHANGELOG.md)).

## Does it work on macOS and Linux?

Yes, with a caveat: the Linux and macOS packages are newer than the Windows one, CI starts each of them except the Intel macOS package, and nobody has used them by hand beyond that. Expect rough edges ([README.md](../../README.md) Limits).

## Sources

- [../BENCHMARK.md](../BENCHMARK.md)
- [../VERIFICATION.md](../VERIFICATION.md)
- [../SECURITY-DESIGN.md](../SECURITY-DESIGN.md)
- [../PSB.md](../PSB.md)
- [../STANDARDS.md](../STANDARDS.md)
- [../SIGNING.md](../SIGNING.md)
- [../VERIFY.md](../VERIFY.md)
- [../PRIVACY.md](../PRIVACY.md)
- [../MCP.md](../MCP.md)
- [../ASSISTANT.md](../ASSISTANT.md)
- [../../README.md](../../README.md)
- [../../SECURITY.md](../../SECURITY.md)
- [../../CHANGELOG.md](../../CHANGELOG.md)
