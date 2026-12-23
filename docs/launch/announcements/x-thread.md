Draft, not posted.

# X thread

Re-check before posting: character limits for the account type, the release link, the numbers against [docs/VERIFICATION.md](../../VERIFICATION.md), the x86 sentence against `docs/VERIFICATION.md` and the `CHANGELOG.md` of the tagged commit (C·SSA has been the default x86 view on main since #64; check that the release you link contains it). Note that a link card may fetch the repository's preview image; the social preview is an owner action in [checklist.md](../checklist.md).

1/ Terrako: open-source reverse engineering for PE, ELF, Mach-O. Runs on your machine, no telemetry, sample files are not uploaded. The optional AI assistant is off by default; if on, it sends decompiled text to the server you choose. Early release. github.com/Altumptic/Terrako

2/ Decompiler output can look right and compute something else. So we run it: random functions go to QEMU (Thumb-2, AArch64) or the real CPU (x86-64), and the generated C is executed and compared.

3/ Results from docs/VERIFICATION.md. Thumb-2: 40 000 random functions agree. AArch64: 60 000 agree. x86-64: 20 000 agree; of 90 000 compiled by gcc, 83 024 agree, 0 differ, 6 976 could not be compared.

4/ Read those with the limits: the functions are random leaf functions with a limited instruction set. No calls, no stack variables, no jump tables. They say little about compiled programs. CI repeats the x86 check on every push.

5/ Also in the repo: function memory (names, comments and types you set are recognised in the next file, from a local database) and a benchmark against Ghidra 12.2 on 13 binaries with failures listed. Ghidra is ahead on some of them.

6/ What we do not claim: no independent audit, not IDA or Ghidra parity, Windows builds not Authenticode-signed, macOS builds not notarised. Checksums are Sigstore-signed; commands in docs/VERIFY.md.

## Sources

- [../../VERIFICATION.md](../../VERIFICATION.md)
- [../../BENCHMARK.md](../../BENCHMARK.md)
- [../../FUNCTION-MEMORY.md](../../FUNCTION-MEMORY.md)
- [../../VERIFY.md](../../VERIFY.md)
- [../../PSB.md](../../PSB.md)
