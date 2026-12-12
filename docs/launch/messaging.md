Draft, not posted.

# Messaging

Re-check before posting: the version number, the platform list at the release you link, and that the x86 sentence matches the state of PR #64.

## One-liner

Paranoia is a local-first reverse-engineering tool for PE, ELF and Mach-O that never uploads your sample.

## 30 words

Paranoia is an open-source reverse-engineering tool for PE, ELF and Mach-O. It runs on your machine, has no telemetry, and publishes how often its pseudocode disagrees with a real processor.

## 100 words

Paranoia is an Apache-2.0 reverse-engineering tool for PE, ELF and Mach-O, made for people who cannot upload samples. It disassembles, draws control-flow graphs, decompiles, debugs and scripts, and it remembers the functions you name so the next related file starts with your names. It runs on your machine with no telemetry. Its pseudocode is checked against QEMU and a real CPU, and the failures are published: on a hostile random x86-64 test the older view agrees with the processor on about a fifth of functions. It is an early release, has no independent audit, and the Windows builds are not signed.

## Tweet-length (under 280 characters)

Paranoia: open-source, local-first reverse engineering for PE, ELF and Mach-O. No telemetry, no upload. Pseudocode is checked against QEMU and a real CPU, failures published. Early release, no audit, Windows builds unsigned. github.com/Altumptic/paranoia

## Vocabulary

Use:
- "local-first", "runs on your machine", "nothing is uploaded"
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
