Draft, not posted.

# Mastodon

Re-check before posting: the character limit of the instance you post from (it differs between instances), the release link, the x86 sentence against `docs/VERIFICATION.md` and the `CHANGELOG.md` of the tagged commit (C·SSA has been the default x86 view on main since #64; check that the release you link contains it), and that hashtags are ones you want. Alt text for any image is required.

## Post 1 (main)

Paranoia is an open-source (Apache-2.0) reverse-engineering tool for PE, ELF and Mach-O. It runs on your machine, has no telemetry, and does not upload sample files. The optional AI assistant is off by default and sends decompiled text only to a server you choose.

Its pseudocode is checked against QEMU and a real CPU, and the failures are published: on a hostile random x86-64 test the older view agrees with the processor on 19 % of functions.

Early release. No independent audit. Windows builds unsigned.

https://github.com/Altumptic/paranoia

#reverseengineering #malwareanalysis #infosec #opensource

## Reply 1

How the check works: random functions are assembled, run on QEMU (Thumb-2, AArch64) or on the CPU (x86-64), and the generated C is executed by an interpreter and compared. Thumb-2: 40 000 functions agree. AArch64: 60 000. x86-64 C-SSA view: 99.6 % of 3 000 integer leaf functions. Not a statement about compiled programs. docs/VERIFICATION.md

## Reply 2

Download checks: SHA256SUMS is signed with Sigstore and files carry build attestations. docs/VERIFY.md has the commands. Windows files are not Authenticode-signed and macOS apps are not notarised, so verify before you run.

## Image alt text (if a screenshot from docs/screenshots is attached)

Paranoia's pseudocode view for a function of gzip, dark theme. (Describe what the image shows when you pick it; take it from the current README screenshots.)

## Sources

- [../../VERIFICATION.md](../../VERIFICATION.md)
- [../../VERIFY.md](../../VERIFY.md)
- [../../PSB.md](../../PSB.md)
- [../../../README.md](../../../README.md)
