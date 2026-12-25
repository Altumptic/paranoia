Draft, not posted.

# Messaging

Re-check before posting: the version number, the platform list at the release you link, and that the x86 sentence matches the tagged commit (C·SSA is the default x86 view on main since #64; check that the release you link contains it).

## One-liner

Terrako is a local-first reverse-engineering tool for PE, ELF and Mach-O that does not upload your sample file. The optional AI assistant is off until you choose a server, and sends decompiled text only to that server.

## 30 words

Terrako is an open-source reverse-engineering tool for PE, ELF and Mach-O. It runs on your machine, has no telemetry, and publishes how often its pseudocode disagrees with a real processor.

## 100 words

Terrako is an Apache-2.0 reverse-engineering tool for PE, ELF and Mach-O, made for people who cannot upload samples. It disassembles, draws control-flow graphs, decompiles, debugs and scripts, and it remembers the functions you name so the next related file starts with your names. It runs on your machine with no telemetry. Its pseudocode is checked against QEMU and a real CPU, and the failures are published: of 810 000 small functions compiled by gcc for nine processor targets, none differ and 12 376 (1.5 %) could not be compared. It is an early release, has no independent audit, and the Windows builds are not signed.

## Tweet-length (under 280 characters)

Terrako: open-source, local-first reverse engineering for PE, ELF, Mach-O. No telemetry; samples are not uploaded (optional AI assistant: off by default, sends decompiled text to a server you pick). Early release, no audit. github.com/Altumptic/Terrako

## Vocabulary

Use:
- "local-first", "runs on your machine", "does not upload your sample file" (never bare "nothing is uploaded": the optional AI assistant and MCP send decompiled text to the model server you choose)
- "measured", "checked against", "agrees on N of M", with the file that says so
- "early release", "experimental" (for AArch64 and Thumb-2 pseudocode)
- "no independent audit", "checksums are signed (Sigstore)"
- "keys and scripting names IDA users will recognise" (familiarity only)

Avoid:
- fastest, best, most accurate, replaces IDA or Ghidra, alternative to IDA, parity
- audited, certified, secure, safe, and the words listed in [docs/PSB.md](../PSB.md)
- "signed" without saying what is signed (checksums, not Windows executables)
- "decompiler you can trust": say what was compared and what was not
- "browser version" (not released)
- the README speed sentence (no source)
- anything about competitors beyond the published benchmark's own numbers

## Sources

- [../../README.md](../../README.md)
- [../PSB.md](../PSB.md)
- [../VERIFICATION.md](../VERIFICATION.md)
- [../BENCHMARK.md](../BENCHMARK.md)
- [../../.github/release-notes.md](../../.github/release-notes.md)
