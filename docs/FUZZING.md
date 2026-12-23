# Fuzzing

Terrako opens files that were made to break analysis tools. The parsers and the passes that run on what they produce are fuzzed with [libFuzzer](https://llvm.org/docs/LibFuzzer.html) through [cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz): inputs are mutated under coverage guidance, and any panic, any input that takes longer than 10 seconds and any run over 3 GB of memory is a finding.

## Targets

| Target | Input | What runs on it |
| --- | --- | --- |
| `load` | A PE, ELF or Mach-O file | Loading, full analysis, the listing and graph at the entry point, cross references, search, both pseudocode views, stack frames and address details of the first functions, `.pat` export |
| `raw` | A firmware or raw image (flat `.bin`, Intel HEX, S-record); the first byte picks one of the eleven CPUs | CPU and base guess, loading with that CPU, analysis, listing, graph, pseudocode |
| `sidecar` | A file loaded next to a binary; the first byte picks PDB, FLIRT `.sig`, `.pat`, CMSIS-SVD or C declarations | Parsing it and applying it to a small x86-64 image, then pseudocode and listing |

The targets live in [`fuzz/`](../fuzz), a crate outside the workspace (it needs a nightly toolchain). [`fuzz/seeds.mjs`](../fuzz/seeds.mjs) writes a starting corpus from the host's own executables and from small files it makes itself; nothing is downloaded and no binary is committed.

## Running

```bash
rustup toolchain install nightly
cargo install cargo-fuzz --locked
node fuzz/seeds.mjs fuzz/corpus
cd fuzz
cargo +nightly fuzz run -O -s none load corpus/load -- -timeout=10 -rss_limit_mb=3072 -max_len=131072
```

`-s none` turns off AddressSanitizer. The analysis engine forbids `unsafe` code (`#![forbid(unsafe_code)]` in `paranoia-core`), so the sanitizer finds little that a panic would not, and it makes each run several times slower (a 3-second input took 30 seconds under it). A finding is written to `fuzz/artifacts/<target>/`; replay it with `cargo +nightly fuzz run -O -s none <target> <file>`.

CI runs each target for three minutes on every push (the `fuzz` job in [`.github/workflows/ci.yml`](../.github/workflows/ci.yml)) and keeps the input when it fails.

## What it found

The first campaign ran the three targets on 23 December 2026, 4 CPU cores, about two and a half hours in all; a second ran each target for 40 minutes after the fixes (`load` and `sidecar` found nothing, `raw` the last row of the table). Every finding below was fixed, has a regression test, and the fix was checked against the SSA, C and C·SSA text of 19 000 functions from nine binaries (GNU `ls`, coreutils `true`, gcc and clang ELF, Go programs for Linux x64 and ARM64, Windows x64 and x86 and macOS ARM64), which is byte-identical before and after.

| Found by | Input | Effect | Fix |
| --- | --- | --- | --- |
| `raw` | A Thumb image with 64 KiB of zeros, which decode as 32 768 `movs r0, r0` in one block | The SSA view took 158 s: dead-code removal made one pass over the function per removed definition | A worklist over use counts: 0.16 s, same result |
| `raw` (its regression test) | The same image, C·SSA view | Stack overflow, the engine aborted: single-use values were written in place without a depth limit, 32 768 levels deep | Values nest at most 32 levels; deeper chains get a variable |
| `load` | A corrupt ELF with functions of 2 300 blocks | 200 s in pseudocode: the if/else/do-while structuring and the loop recovery rescanned the whole function for each candidate | Gotos counted once per pass, the back edge compared without building text: 3 s. GNU `ls` decompiles in 4.5 s instead of 11.4 s |
| `sidecar` | A `.pat` line with a non-ASCII pattern | Panic (a slice inside a character) | Non-ASCII patterns are refused with an error |
| `sidecar` | C declarations with a no-break space | Panic; the comment stripper also turned each byte of a non-ASCII character into a character of its own | Characters kept whole; the field split takes the whole separator |
| `load` | A universal Mach-O header whose architecture count reads four billion | 8 s in the CLI and 90 s in the fuzzer before the load failed | A count that does not fit in the file is refused at once |
| `raw` (second campaign, 40 min per target) | A Thumb image whose 64 KiB function gives about 3 000 variables | 10 s under the fuzzer's instrumentation, 1.1 s in a release build: the C view checked each variable against the whole text of the body | The body's words are split once: 0.15 s, same text |

## Limits

- Coverage-guided fuzzing finds what its targets reach. The debugger, the GDB remote protocol client, the MCP server's JSON-RPC and the desktop app's IPC are not fuzzed yet.
- The targets cap what they do per input (four functions decompiled, inputs up to 128 KiB), so a slow path that needs a larger file or a function further in is not reached.
- A clean campaign shows that these runs found nothing more, not that nothing is left. Nobody outside the project has reviewed the parsers ([STANDARDS.md](STANDARDS.md)).
