Draft, not posted.

# r/ReverseEngineering

Re-check before posting: the subreddit's rules and its limits on self-promotion must be read on the subreddit itself before posting. They are not recorded here and must not be guessed. If the rules do not allow a post about your own tool, or require a certain format, do not post. Also check the release you link, and the x86 sentence against `docs/VERIFICATION.md` and the `CHANGELOG.md` of the tagged commit (C·SSA has been the default x86 view on main since #64; check that the release you link contains it).

## Title (draft)

Terrako: open-source reverse-engineering tool that runs its pseudocode against QEMU and a real CPU (write-up of the x86-64 failures)

## Body (draft)

Link post to https://github.com/Altumptic/Terrako/blob/main/docs/VERIFICATION.md, or a text post with this:

Terrako is an Apache-2.0 tool for PE, ELF and Mach-O (Rust engine, desktop app, CLI, MCP server). It does not upload your sample file and makes no network connection unless you start the update check, the AI assistant or a GDB connection. The assistant (off until you choose a server) and the MCP server send decompiled text of the functions you ask about to the model server you choose.

The write-up is about checking decompiler output. A generator makes random functions, they are run on QEMU (Thumb-2 on Cortex-M, AArch64) or on the real CPU (x86-64), and the generated C is executed by an interpreter and compared. Results: Thumb-2 40 000 functions agree, AArch64 60 000 agree, x86-64 C-SSA view 20 000 agree and, of 810 000 small functions compiled by gcc for nine processor targets, none differ and 12 376 (1.5 %) could not be compared; the older line-based view agrees on only 2 % of 3 000 (96 % could not be compared). The functions are leaf functions with a limited instruction set, so this is not a statement about real programs. The page lists what the comparison found and fixed and what it does not cover.

Limits: no independent audit, not IDA or Ghidra parity, pseudocode outside x86 is experimental, Windows builds are unsigned, macOS builds are not notarised.

I would like to hear which constructs should be in the generator next.

## Sources

- [../../VERIFICATION.md](../../VERIFICATION.md)
- [../../../README.md](../../../README.md)
- [../../PSB.md](../../PSB.md)
