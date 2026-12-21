# Cross-OS validation matrix

Paranoia targets Windows (x64), Linux (x64, ARM64) and macOS (Apple Silicon, Intel). This page records honestly what CI verifies automatically versus what still requires manual testing on physical hardware.

Status key: ✅ automated in CI · ⚠️ partial / emulated · ❌ manual only

## Automated CI coverage

| Platform | Engine unit & clippy | Host mutation fuzz (500 iters) | CLI smoke (`info`, `triage`, `query`, `mcp`, `memory sync`) | Packaged desktop launch (`smoke-app.mjs`) | Package integrity | Vendor code signature |
| --- | --- | --- | --- | --- | --- | --- |
| Windows x64 | ✅ `windows-latest` | ✅ | ✅ | ✅ (`win-unpacked`, Triage + views + Preferences) | ✅ NSIS + portable exist | ⚠️ wired behind secrets (PSB-EX-1) |
| Linux x64 | ✅ `ubuntu-latest` | ✅ | ✅ | ✅ (`xvfb-run --no-sandbox`) | ✅ `.deb` install + `.AppImage --appimage-extract` + Flatpak CI | ➖ N/A (Sigstore + attestations) |
| Linux ARM64 | ✅ `ubuntu-24.04-arm` | ✅ | ✅ | ✅ (`xvfb-run --no-sandbox`) | ✅ `.deb` install + `.AppImage --appimage-extract` | ➖ N/A (Sigstore + attestations) |
| macOS ARM64 | ✅ `macos-latest` | ✅ | ✅ | ✅ (`mac-arm64`) | ✅ `.dmg` mount + `codesign --verify --deep --strict` + `.zip` | ⚠️ ad-hoc signed; Developer ID wired (PSB-EX-5) |
| macOS x64 | ⚠️ built on Apple Silicon | ❌ no Intel runner | ⚠️ built, not executed | ❌ no Intel runner | ✅ `.dmg` mount + `codesign --verify --deep --strict` + `file` x86_64 check | ⚠️ ad-hoc signed; Developer ID wired (PSB-EX-5) |

Additional Linux-only automated suites run on every push/PR:
- `thumb-qemu` & `aarch64` pseudocode vs QEMU (`ubuntu-latest`)
- `x86-native`: x86-64 C·SSA pseudocode vs host CPU (`ubuntu-latest`)
- `gcc-native`: C·SSA pseudocode vs `gcc -O1/-O2/-Os` output (`ubuntu-latest`)
- `packaging.yml`: generator unit tests (`ubuntu-latest`), `winget validate` (`windows-latest`), `ruby -c` on Formula & Cask (`macos-latest`), `bash -n` on AUR `PKGBUILD`s (`ubuntu-latest`)

## Manual QA checklist (before each final release)

Complete these checks on real hardware for each final `vX.Y.Z` release and record results in the release notes:

### Windows x64 (physical or clean VM)
- [ ] Verify `SHA256SUMS` + Sigstore signature (`docs/VERIFY.md`)
- [ ] Install via `Paranoia-Setup-<version>.exe` (and test `winget` once published)
- [ ] Confirm SmartScreen behaviour (expected warning until Authenticode is active)
- [ ] Open a PE binary, verify Triage, Disassembly, Graph, Pseudocode, Hex, Preferences and local debugger (x64 & WOW64)

### Linux (Debian/Ubuntu, Arch, Wayland & X11)
- [ ] Install `.deb` (`sudo apt install ./Paranoia-*.deb`) and run `.AppImage` on both X11 and Wayland
- [ ] Test Flatpak sandbox file picker portal and optional network override (`packaging/flatpak/README.md`)
- [ ] Validate AUR `paranoia-bin` and `paranoia-cli-bin` with `makepkg -si` and `namcap` (confirm both coexist cleanly)
- [ ] Test local `ptrace` debugger on x86-64 / ARM64

### macOS (Apple Silicon & Intel)
- [ ] Mount `.dmg`, drag to `/Applications`, clear quarantine after checksum verification (`xattr -dr com.apple.quarantine /Applications/Paranoia.app`)
- [ ] Verify app launches on a real Intel Mac (CI cannot execute x86_64 macOS binaries)
- [ ] Verify CLI tarball binary runs (`paranoia --version`, `paranoia mcp --root ...`)
- [ ] Once Developer ID + notarisation are configured, verify `spctl --assess --type execute /Applications/Paranoia.app` passes without quarantine clearing
