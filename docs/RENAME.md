# Renaming: what stays Paranoia for now

The product is called **Terrako** (formerly Paranoia) from 21 December 2026. Names that people, scripts and the release pipeline depend on have not been renamed. Each of them is waiting for a decision by the owner; there is no date, and nothing here promises one. Until a decision is made and announced in the CHANGELOG, they keep working as before.

| Identifier | Where it shows |
| --- | --- |
| The `paranoia` command and the crate names (`paranoia-core`, `paranoia-engine`, `paranoia-cli`, `paranoia-db`, `paranoia-wasm`) | Command line, MCP configuration, `cargo build -p …` |
| Release file names: `Paranoia-<version>-*`, `Paranoia-Setup-<version>.exe`, the portable executable, `paranoia-cli-v*`, the SBOM names | Releases, [VERIFY.md](VERIFY.md) |
| The application id (`app.paranoia.desktop`) and the Flatpak id `app.paranoia.Paranoia` with its file names | Packaging |
| `/Applications/Paranoia.app` | macOS install path |
| The data and configuration folders: `%APPDATA%\Paranoia`, `~/.config/Paranoia`, `~/Library/Application Support/Paranoia`, and the plugins folder inside them | [PLUGINS.md](PLUGINS.md), [MCP.md](MCP.md), [PRIVACY.md](PRIVACY.md) |
| Plugin API and namespace identifiers | [PLUGINS.md](PLUGINS.md) |
| Environment variables (`PARANOIA_*`) | [CONTRIBUTING.md](../CONTRIBUTING.md) |
| The update feed | Help → Check for updates |
| The GitHub repository `Altumptic/paranoia`, git tags, and the signing identity (`.github/workflows/ci.yml` on `refs/tags/v…`) | Verification commands, [VERIFY.md](VERIFY.md) |

Past CHANGELOG entries and release notes keep the name they were published under. Builds up to 21 December 2026 are verified with `--repo Altumptic/paranoia`; see [RELEASING.md](RELEASING.md).

The rename was announced by Altumptic on 21 December 2026 in [note ALT-164](https://altumptic.com/research/phobia-wallet-lemonsees-paranoia-renamed-noro-glinko-terrako). The GitHub repository is now `Altumptic/Terrako`; the old address redirects, but build provenance records the repository name at build time, so a release built before the rename verifies with `--repo Altumptic/paranoia` and fails with `--repo Altumptic/Terrako`. No release has been built under the new name yet, so this document does not say how one will verify.
