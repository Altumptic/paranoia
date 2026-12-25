# Homebrew Formula & Cask

Generates a Homebrew tap bundle from a final release's verified `SHA256SUMS` ([VERIFY.md](../../docs/VERIFY.md)):

- `Formula/paranoia.rb` — CLI & MCP server (`paranoia-cli-v<version>-{macos,linux}-{arm64,x64}.tar.gz`)
- `Casks/paranoia.rb` — macOS desktop app (`Paranoia-<version>-mac-{arm64,x64}.dmg`)

## Generate

```bash
node scripts/homebrew-manifest.mjs --tag v0.10.0 --sums SHA256SUMS --date 2026-12-01 --out build/homebrew
```

## Validate

On macOS (or anywhere Ruby is installed):

```bash
ruby -c build/homebrew/Formula/paranoia.rb
ruby -c build/homebrew/Casks/paranoia.rb
brew style build/homebrew/Formula/paranoia.rb build/homebrew/Casks/paranoia.rb
```

## Publish to tap (`Altumptic/homebrew-tap`)

Copy `Formula/paranoia.rb` and `Casks/paranoia.rb` into the `Altumptic/homebrew-tap` repository. Users install with:

```bash
brew tap Altumptic/tap
brew install paranoia                    # CLI & MCP server (macOS / Linux)
brew install --cask paranoia             # Desktop app (macOS)
```

Until the macOS app is signed with a Developer ID and notarised ([SIGNING.md](../../docs/SIGNING.md)), Homebrew's official `homebrew-cask` repository will not accept it (Gatekeeper policy); use the tap and pass `--no-quarantine` or clear the quarantine flag after checking `SHA256SUMS`. The CLI formula can be submitted to `homebrew-core` once the repository meets its notability and build-from-source requirements.
