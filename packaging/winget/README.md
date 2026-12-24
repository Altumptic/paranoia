# WinGet manifests

Generates WinGet 1.6.0 multi-file manifests for both packages from a final release's verified `SHA256SUMS` ([VERIFY.md](../../docs/VERIFY.md)):

- `Altumptic.Paranoia` — Windows desktop app (`Paranoia-Setup-<version>.exe`, NSIS user-scope installer)
- `Altumptic.Paranoia.CLI` — Windows command-line tool and MCP server (`paranoia-cli-v<version>-windows-x64.exe`, portable)

## Generate

```bash
node scripts/winget-manifest.mjs --tag v0.10.0 --sums SHA256SUMS --date 2026-12-01 --out build/winget
```

Output matches the `microsoft/winget-pkgs` directory layout:

```
build/winget/manifests/a/Altumptic/Paranoia/<version>/
  Altumptic.Paranoia.yaml
  Altumptic.Paranoia.installer.yaml
  Altumptic.Paranoia.locale.en-US.yaml
build/winget/manifests/a/Altumptic/Paranoia/CLI/<version>/
  Altumptic.Paranoia.CLI.yaml
  Altumptic.Paranoia.CLI.installer.yaml
  Altumptic.Paranoia.CLI.locale.en-US.yaml
```

## Validate

On Windows:

```powershell
winget validate --manifest build/winget/manifests/a/Altumptic/Paranoia/0.10.0
winget validate --manifest build/winget/manifests/a/Altumptic/Paranoia/CLI/0.10.0
```

## Submit to winget-pkgs

1. Fork `microsoft/winget-pkgs`, copy `build/winget/manifests/a/Altumptic/...` into your fork, and open a pull request.
2. Note: until the Windows executables carry an Authenticode signature ([SIGNING.md](../../docs/SIGNING.md)), SmartScreen may still warn during first launch; WinGet's automated validation checks the SHA-256 hash and runs malware scanning.
3. Subsequent releases can also be submitted via `wingetcreate update` using the release URL.
