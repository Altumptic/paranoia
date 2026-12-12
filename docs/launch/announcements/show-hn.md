Draft, not posted.

# Show HN

Re-check before posting: read the current Show HN guidelines and the site rules on Hacker News yourself (not copied here, so they cannot be wrong); the release you link exists and its assets verify; the x86 sentence matches the tagged commit (C·SSA is the default x86 view on main since #64; check that the release you link contains it); the numbers still match [docs/VERIFICATION.md](../../VERIFICATION.md). The owner posts and answers comments; no one else does it for them.

## Title

Show HN: Paranoia, a local-first reverse-engineering tool that checks its decompiler against a CPU

(Alternative, shorter: "Show HN: Paranoia, local-first reverse engineering for PE, ELF and Mach-O". Check the title length limit on the site before posting.)

## URL

https://github.com/Altumptic/paranoia

## First comment

I work on Paranoia, an Apache-2.0 reverse-engineering tool for PE, ELF and Mach-O with a Rust engine behind a desktop app, a CLI and an MCP server. It is for the case where you cannot upload the sample. It makes no network connection on its own; the update check, the optional AI assistant and a GDB server connection happen only when you start them. The assistant (and MCP) send the decompiled text of the functions you ask about to the model server you choose; the sample file itself is not uploaded.

The part I would like feedback on is how the pseudocode is tested. Generated C is parsed and run by a small interpreter and compared with the machine: QEMU for Thumb-2 (Cortex-M) and AArch64, the real CPU for x86-64. Thumb-2 agrees on 40 000 random functions and AArch64 on 60 000. x86-64 does not pass: on 3 000 random functions the older line-based view agrees with the processor on 19 %, and the C-SSA view on 99.6 %. The test functions are hostile leaf functions without calls or floating point, so this says little about compiled programs. The x86 comparison is not run in CI yet. The write-up with the failures is in docs/VERIFICATION.md.

Other things, with their limits:
- Function memory: names, comments and types you set are recognised in the next file, from a database on your machine. Matching is by fingerprint (docs/FUNCTION-MEMORY.md).
- A benchmark against Ghidra 12.2 on 13 binaries, raw results committed, failures listed. On that small corpus the numbers are in the same range, and Ghidra is ahead on some (docs/BENCHMARK.md). I do not claim parity with IDA or Ghidra.
- There is no independent audit. Windows builds are not Authenticode-signed (SmartScreen warns); macOS builds are ad-hoc signed and not notarised. Checksums are signed with Sigstore and files have build attestations, see docs/VERIFY.md.
- It is an early release: only the latest version is supported, and the Linux and macOS packages are new.

Happy to answer questions about the method, and to hear where the comparison is wrong.

## Do not

- Ask for upvotes, or ask anyone to comment.
- Reply to criticism with claims that are not in the repository.

## Sources

- [../../../README.md](../../../README.md)
- [../../VERIFICATION.md](../../VERIFICATION.md)
- [../../BENCHMARK.md](../../BENCHMARK.md)
- [../../FUNCTION-MEMORY.md](../../FUNCTION-MEMORY.md)
- [../../VERIFY.md](../../VERIFY.md)
- [../../PSB.md](../../PSB.md)
