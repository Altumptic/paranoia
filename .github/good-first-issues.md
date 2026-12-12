# Good first issues (drafts)

These are drafts for the maintainer to file. They are not filed. Each one comes from a gap checked in the repository on 2026-12-12 (commit `58595f1`). Suggested labels: `good first issue`, plus `documentation`, `tests` or `tooling`. Sizes are rough: S is under an hour, M is an afternoon.

Before filing, re-check that the gap still exists: another change may have closed it.

## 1. Fix six broken heading anchors in the docs

- **Why it matters:** links from `docs/PRIVACY.md` and `docs/PSB.md` to `SECURITY-DESIGN.md` use anchors that do not exist, so the reader lands at the top of the page. The headings in `docs/SECURITY-DESIGN.md` are `Data stored`, `AI assistant`, `MCP server` and `OS permissions`; the links say `#data-inventory`, `#ai-assistant-optional`, `#mcp-server-paranoia-mcp` and `#operating-system-permissions`.
- **Files:** `docs/PRIVACY.md` (line 11), `docs/PSB.md` (lines 32, 33 twice, 70, 80), `docs/SECURITY-DESIGN.md`.
- **Acceptance test:** every `SECURITY-DESIGN.md#...` link in `docs/` points at a heading that exists (open each one on GitHub, or run the check from issue 2). Link text may keep the old names.
- **Size:** S

## 2. Add a relative-link and anchor checker for the Markdown files

- **Why it matters:** issue 1 went unnoticed because nothing checks links. CI runs `node --test scripts/release.test.mjs scripts/flatpak-manifest.test.mjs` and no link check.
- **Files:** new `scripts/check-links.mjs` and `scripts/check-links.test.mjs` (follow `scripts/flatpak-manifest.test.mjs`), `.github/workflows/ci.yml` (the step that runs the node tests).
- **Acceptance test:** `node scripts/check-links.mjs` exits 0 on the repository, and non-zero on a fixture with a missing file or a missing anchor. It reads files only and makes no network request (external `https://` links are skipped).
- **Size:** M

## 3. Replace stale version examples in docs/VERIFY.md

- **Why it matters:** the commands a reader copies mention `Paranoia-0.5.1-portable.exe` (lines 44 and 80) and `paranoia-v0.6.0-npm.cdx.json` (line 96), while the current release is v0.10.0-rc.1. A copy-paste fails with "file not found".
- **Files:** `docs/VERIFY.md`.
- **Acceptance test:** the examples use a `<version>` placeholder or the current file names, and one sentence says that file names carry the version of the release you downloaded. The statements about which releases have which files (v0.5.1, v0.6.0) stay as they are.
- **Size:** S

## 4. Unit tests for jump-table recovery (`switch.rs`)

- **Why it matters:** `crates/paranoia-core/src/switch.rs` (137 lines) has no `#[test]`; it is exercised only by `switch_tables_and_data_listing` in `real_binaries.rs`, which needs a real binary on the host. Its doc comment lists three table shapes.
- **Files:** `crates/paranoia-core/src/switch.rs`, `crates/paranoia-core/src/analysis.rs` (the `CodeSource` trait to implement for a test).
- **Acceptance test:** `cargo test -p paranoia-core switch` runs at least one test per documented shape (absolute table, MSVC x64, GCC/Clang PIC) using hand-assembled bytes and a small in-memory `CodeSource`, plus one test that returns `None` for a jump that is not a table. No binary file is added to the repository.
- **Size:** M

## 5. Unit tests for stack frame recovery (`frame.rs`)

- **Why it matters:** `crates/paranoia-core/src/frame.rs` (141 lines, `Binary::frame`) has no `#[test]`.
- **Files:** `crates/paranoia-core/src/frame.rs`, the test helpers other modules use for small synthetic binaries (look at the tests in `crates/paranoia-core/src/pseudo_structs.rs`).
- **Acceptance test:** `cargo test -p paranoia-core frame` covers a function with an `rbp`-based frame, one that addresses locals through `rsp`, and an address that is not a function (returns `None`), each with expected variable offsets written in the test.
- **Size:** M

## 6. Unit tests for undo and redo of annotations (`nav.rs`)

- **Why it matters:** `crates/paranoia-core/src/nav.rs` has no `#[test]`, yet it holds `checkpoint`, `undo`, `redo` and `history` that every rename and comment depends on.
- **Files:** `crates/paranoia-core/src/nav.rs`, `crates/paranoia-core/src/lib.rs` (`Annotations`).
- **Acceptance test:** `cargo test -p paranoia-core nav` shows that after a checkpoint, a change, `undo` and `redo` the annotations are back where they were; `history()` counts match; `undo` with nothing to undo returns `None`; a new change after an undo drops the redo stack.
- **Size:** S to M

## 7. Unit tests for the ELF loader's refusal of damaged input

- **Why it matters:** CONTRIBUTING.md says every size and offset in a file can be hostile. `crates/paranoia-core/src/loader/elf.rs` (222 lines) and `loader/mod.rs` have no `#[test]`; hostile input is covered only by the mutation test `corrupted` in `real_binaries.rs`, which needs host binaries.
- **Files:** `crates/paranoia-core/src/loader/elf.rs`, `crates/paranoia-core/src/loader/mod.rs`.
- **Acceptance test:** `cargo test -p paranoia-core loader` feeds a truncated ELF header, a section table that points past the end of the file, and a program header with an enormous size, all built in the test from byte arrays. Each returns an error or an empty result and does not panic.
- **Size:** M

## 8. Smoke tests for the CLI subcommands

- **Why it matters:** `crates/paranoia-cli` has no `tests` directory and `main.rs` has no `#[test]`, so nothing checks that `paranoia info`, `sections`, `strings` or `functions` run and print what the README shows.
- **Files:** new `crates/paranoia-cli/tests/cli.rs`, `crates/paranoia-cli/src/main.rs` (the `Cmd` enum, `Info` at line 63).
- **Acceptance test:** `cargo test -p paranoia-cli` runs the built binary with `info` and `sections` on a tiny ELF or PE written by the test to a temporary directory, and checks exit code 0 and one expected line of output; a missing file gives a non-zero exit code and a message on stderr. Use only the standard library and dependencies already in the workspace.
- **Size:** M

## 9. A one-command release verifier

- **Why it matters:** checking a download takes three commands spread over `docs/VERIFY.md` and the release notes. A script that checks the SHA-256 against `SHA256SUMS` and prints the exact `cosign` and `gh attestation verify` commands for the file would make it easier to do.
- **Files:** new `scripts/verify-release.mjs` and test, `docs/VERIFY.md` (one short paragraph), `scripts/flatpak-manifest.mjs` (it already has `parseSums` to reuse).
- **Acceptance test:** `node scripts/verify-release.mjs <file> <SHA256SUMS>` prints OK and exits 0 on a matching file, exits non-zero on a mismatch or a file that is not listed, and prints the follow-up commands. It does not download anything and does not run `cosign` itself.
- **Size:** M

## 10. A "report a bad decompilation" section in the docs

- **Why it matters:** the README and `docs/VERIFICATION.md` say x86 pseudocode does not yet agree with the processor in every case, but no page tells a reader how to report one well. The new issue form `.github/ISSUE_TEMPLATE/decompiler_output.yml` asks for a hash, an address, expected and actual text.
- **Files:** `docs/VERIFICATION.md` (a short section at the end), `.github/ISSUE_TEMPLATE/decompiler_output.yml`.
- **Acceptance test:** the section says what to put in each field of the form, shows how to copy an address and the pseudocode from the app and from `paranoia pseudo <file> <address>`, and repeats that live malware and secrets must not be attached. It adds no performance or agreement figure that is not already in the file.
- **Size:** S
