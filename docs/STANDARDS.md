# Standards

What Terrako does about the standards people ask about, and where it falls short. This is a self-assessment, not a certification: nobody outside the project has audited it, and none of the standards below can be "met" by code alone. The Altumptic Product Security Baseline (Strata 1.1, <https://altumptic.com/standards>) is tracked line by line in [PSB.md](PSB.md). Privacy and accessibility: [PRIVACY.md](PRIVACY.md). Reports (vulnerabilities, corrections, fake copies): security@altumptic.com; bugs: GitHub issues; see [SECURITY.md](../SECURITY.md#where-to-send-what).

Last reviewed: 2026-12-23. Like the Altumptic baseline itself, this page claims no certification and no independent audit.

## ISO/IEC 25010 (product quality)

| Characteristic | What there is | What is missing |
| --- | --- | --- |
| Functional correctness | Pseudocode is executed against the machine: AArch64 and Thumb agree with QEMU on tens of thousands of random functions, x86-64 C·SSA agrees with the processor on 20 000 random functions, and of 810 000 small functions compiled by gcc for nine processor targets, none differ and 12 376 (1.5 %) could not be compared ([VERIFICATION.md](VERIFICATION.md)). Real-binary tests (31) run on every push | The line-based x86 C view agrees on about a fifth of the random functions, so check x86 pseudocode against the listing; the comparison generates only integer leaf functions (no calls, floating point or string instructions) |
| Performance efficiency | Benchmarks against known binaries ([BENCHMARK.md](BENCHMARK.md)) | The frontend bundle has a size budget enforced in CI; no runtime performance budget |
| Compatibility | PE, ELF, Mach-O, firmware images; Windows, Linux (x64, ARM64) and macOS (x64, arm64) builds; a documented JSON-RPC and MCP interface ([MCP.md](MCP.md)) | Flatpak is unbuilt; the macOS builds are not notarised |
| Usability | Interface checked in the real app by `scripts/smoke-app.mjs` on every platform; screenshots in the README | No usability study, no accessibility audit |
| Reliability | Coverage-guided fuzzing (libFuzzer) of the executable, firmware and side-file parsers with analysis and decompilation, in CI on every push; six defects it found are fixed with regression tests ([FUZZING.md](FUZZING.md)). Randomised corruption tests of the file and debugger parsers; stored files carry a format number and a newer one is refused instead of read wrongly | No long-running soak test; the debugger, the GDB remote client and the MCP JSON-RPC are not fuzzed yet; the debugger is covered on Windows and Linux only |
| Security | See PSB.md and [SECURITY-DESIGN.md](SECURITY-DESIGN.md): no telemetry, local-first, signed checksums, build attestations, SBOM, dependency audit in CI | No independent audit or penetration test; Windows files are not Authenticode-signed (PSB-EX-1) |
| Maintainability | Rust with clippy `-D warnings`, a pinned toolchain, ARCHITECTURE.md, tests beside the code | No measured code-quality metric (ISO/IEC 5055 style); some files are very large |
| Portability | One engine, a sidecar process, a WebAssembly build of the engine (not released separately) | The desktop shell is Electron |

## Security process

- **Vulnerability handling (ISO/IEC 29147, 30111):** [SECURITY.md](../SECURITY.md) gives a private channel, response times (3 and 10 business days), a supported-versions table and credit. No bug bounty.
- **Secure development (ISO/IEC 27034 spirit):** reviewed pull requests are required on `main` (one code-owner approval, signed commits, linear history). The project has one maintainer, so in practice a second pair of eyes is not guaranteed: merges by the maintainer lift the admin enforcement for the merge and restore it, and each is a deliberate act. Dependency advisories fail CI unless accepted with a reason and an expiry date (PSB-EX-4, -6, -7, -8).
- **Supply chain:** pinned actions and toolchain, `cargo audit` and `npm audit` gates, signed `SHA256SUMS`, build provenance attestations ([VERIFY.md](VERIFY.md)).

## Law and regulation (EU and Ukraine)

What applies to Terrako as software, as we read it on 23 December 2026. This is the project's own reading, not legal advice and not reviewed by a lawyer. It covers the open-source tool as published; a paid edition or paid support would be a commercial activity and change the first row.

| Act | Applies? | What Terrako does about it |
| --- | --- | --- |
| EU Cyber Resilience Act, Regulation (EU) 2024/2847 | In part, and more if Altumptic sells it. Free and open-source software that is not supplied in the course of a commercial activity is outside its scope. Reporting of actively exploited vulnerabilities applies from 11 September 2026 and the main obligations from 11 December 2027 to manufacturers of products sold on the EU market | Already in place for the obligations most likely to apply: a disclosure policy with a private channel and response times ([SECURITY.md](../SECURITY.md)), an SBOM with every release, signed checksums and build attestations ([VERIFY.md](VERIFY.md)), a supported-versions table, security fixes named in release notes, no default network access. Not in place: a formal conformity assessment, a technical file, the EU declaration of conformity and CE marking, a 24-hour reporting procedure to ENISA. None of these is claimed |
| GDPR, Regulation (EU) 2016/679 | Not to Altumptic for the tool itself: Terrako collects nothing about its users (no account, no telemetry, no background traffic; [PRIVACY.md](PRIVACY.md)). An analyst who opens files that hold personal data is the controller of that processing | Data stays on the analyst's machine. The AI features that can send data to a hosted model are off until set up, show what is sent, can hide strings and IP-like numbers, and keep a local ledger of what was disclosed ([ASSISTANT.md](ASSISTANT.md), [MCP.md](MCP.md)); choosing a hosted provider is the analyst's decision |
| Law of Ukraine "On Personal Data Protection" (No. 2297-VI) | Same reading as GDPR | Same |
| Directive 2009/24/EC on the legal protection of computer programs (Art. 6), and Ukraine's copyright law | To the analyst: decompilation without the rights holder's consent is allowed only within the limits these laws set (interoperability, among others); analysing malicious code for defence is a separate question of national law | The tool does not decide what may be analysed. Strata's "authorised scope only" principle ([altumptic.com/standards](https://altumptic.com/standards)) and the code of conduct apply to the project's own work |
| Law of Ukraine "On the Basic Principles of Ensuring Cybersecurity of Ukraine" (No. 2163-VIII) | Not to the tool: its duties fall on operators of critical infrastructure and state bodies | An operator using Terrako gets a tool that works offline and leaves no data with Altumptic |
| European Accessibility Act, Directive (EU) 2019/882 | No: it covers listed products and services (computers and operating systems, banking, e-commerce, e-books and others), not developer tools | Accessibility work is voluntary and measured where it can be ([PRIVACY.md](PRIVACY.md#accessibility)) |
| EU dual-use export rules, Regulation (EU) 2021/821 | Not assessed | Terrako is an analysis tool: it does not deliver or run intrusion software. An export question would need a proper assessment |

## Not claimed

ISO/IEC 27001 (an organisation's management system), ISO/IEC 15408 (Common Criteria) and ISO 9001 are not claimed and not planned. A certification would need an accountable organisation and an independent assessor.

## To close the gaps

In order of value: x86 pseudocode correctness ([ROADMAP.md](ROADMAP.md)), a wider comparison generator, an independent review of the file parsers and the debugger, code signing certificates, a second maintainer for review.
