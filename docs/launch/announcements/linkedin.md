Draft, not posted.

# LinkedIn

Re-check before posting: post from a personal or company page the owner controls; the release link; the numbers against [docs/VERIFICATION.md](../../VERIFICATION.md); the x86 sentence against `docs/VERIFICATION.md` and the `CHANGELOG.md` of the tagged commit (C·SSA has been the default x86 view on main since #64; check that the release you link contains it). Do not tag people or companies without their agreement.

## Post (draft)

Many of us analyse binaries we cannot send to anyone: customer samples, case evidence, closed-source firmware. Terrako is an open-source (Apache-2.0) reverse-engineering tool for that situation. It reads PE, ELF and Mach-O, runs on your machine, and has no telemetry. It does not upload the sample file; the optional AI assistant is off until you choose a server and then sends decompiled text only to that server.

What we tried to do differently is show how far the output can be trusted. The pseudocode is compared with a processor: generated C is executed and checked against QEMU (Thumb-2 and AArch64) or the real CPU (x86-64). Thumb-2 agrees on 40 000 random functions, AArch64 on 60 000. On x86-64 the default view agrees on 20 000 random functions. Of 810 000 small functions compiled by gcc for nine processor targets, none differ and 12 376 (1.5 %) could not be compared. Whole programs are harder than these functions. The failures are in the repository.

Limits, up front: it is an early release, there is no independent audit, it is not a replacement for IDA or Ghidra, Windows builds are not Authenticode-signed, and macOS builds are not notarised. Checksums are signed with Sigstore and files have build attestations.

Code, write-up and downloads: https://github.com/Altumptic/Terrako

Feedback from people who do this work is what I am after, especially about where the comparison is wrong.

## Sources

- [../../VERIFICATION.md](../../VERIFICATION.md)
- [../../VERIFY.md](../../VERIFY.md)
- [../../PSB.md](../../PSB.md)
- [../../../README.md](../../../README.md)
