# Renaming: what stays Paranoia for now

The product is called **Terrako** (formerly Paranoia) from 21 December 2026. Names that people, scripts and the release pipeline depend on have not been renamed. Each of them is waiting for a decision by the owner; there is no date, and nothing here promises one. Until a decision is made and announced in the CHANGELOG, they keep working as before.

| Identifier | Where it shows |
| --- | --- |
| The `paranoia` command and the crate names (`paranoia-core`, `paranoia-engine`, `paranoia-cli`, `paranoia-db`, `paranoia-wasm`) | Command line, MCP configuration, `cargo build -p …` |
| The application id (`app.paranoia.desktop`) and the Flatpak id `app.paranoia.Paranoia` with its file names | Packaging |
| `/Applications/Paranoia.app` | macOS install path |
| The data and configuration folders: `%APPDATA%\Paranoia`, `~/.config/Paranoia`, `~/Library/Application Support/Paranoia`, and the plugins folder inside them | [PLUGINS.md](PLUGINS.md), [MCP.md](MCP.md), [PRIVACY.md](PRIVACY.md) |
| Plugin API and namespace identifiers | [PLUGINS.md](PLUGINS.md) |
| Environment variables (`PARANOIA_*`) | [CONTRIBUTING.md](../CONTRIBUTING.md) |

**Renamed:** release file names. Decided on 26 December 2026: releases after v0.11.0 use `Terrako-*` and `terrako-cli-*`. Published files keep their names, and the installed app, its id and folders do not change.

Past CHANGELOG entries and release notes keep the name they were published under.

The rename was announced by Altumptic on 21 December 2026 in [note ALT-164](https://altumptic.com/research/phobia-wallet-lemonsees-paranoia-renamed-noro-glinko-terrako). The GitHub repository is now `Altumptic/Terrako`; the old address redirects, but signatures and build provenance record the repository name at build time. v0.10.0 and earlier verify with `Altumptic/paranoia`, v0.11.0 and later with `Altumptic/Terrako`. Checked on the v0.11.0 files: the signature names `https://github.com/Altumptic/Terrako/.github/workflows/ci.yml@refs/tags/v0.11.0` ([VERIFY.md](VERIFY.md)).
