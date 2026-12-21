# AUR packages

Generates `PKGBUILD` and `.SRCINFO` files for two Arch User Repository packages from a final release's verified `SHA256SUMS` ([VERIFY.md](../../docs/VERIFY.md)):

- `paranoia-bin` — Linux desktop app (repackages the CI `.deb` for `x86_64` and `aarch64`, exposes `/usr/bin/paranoia-desktop` so it never conflicts with the CLI)
- `paranoia-cli-bin` — static musl CLI and MCP server (zero runtime dependencies, installs `/usr/bin/paranoia`)

## Generate

```bash
node scripts/aur-pkgbuild.mjs --tag v0.10.0 --sums SHA256SUMS --date 2026-12-01 --out build/aur
```

## Validate on Arch Linux

```bash
cd build/aur/paranoia-bin
makepkg -si
namcap PKGBUILD paranoia-bin-*.pkg.tar.zst

cd ../paranoia-cli-bin
makepkg -si
namcap PKGBUILD paranoia-cli-bin-*.pkg.tar.zst
```

## Publish to AUR

After registering the packages with an SSH key on `aur.archlinux.org`:

```bash
# In a clone of ssh://aur@aur.archlinux.org/paranoia-bin.git
cp build/aur/paranoia-bin/PKGBUILD build/aur/paranoia-bin/.SRCINFO .
makepkg --printsrcinfo > .SRCINFO
git add PKGBUILD .SRCINFO && git commit -m "Update to 0.10.0" && git push
```

Repeat for `paranoia-cli-bin`.
